/**
 * ADR-0230 (security review #798): the stored `mcp_tools.kind` for a tool on an SAP business server is 'write',
 * whatever the upstream's `readOnlyHint` (or an admin's POST) says, unless an admin confirmed the tool as a read on the
 * server's read allow-list (`sap_business_read_tools`, behind a settings_relax step-up). Every reader of the column (the
 * execution re-check, policy simulation, orchestration, autonomy, the builder) agrees with the proxy. Unmarking leaves
 * the stored kinds as they are (the stricter reading) until the next manifest sync restores the upstream's hints. A leaf
 * module (it imports only the schema and the canonical JSON), so the evaluator, the proxy and the routes can share it
 * without an import cycle.
 */
import { createHash } from "node:crypto";
import { and, eq, inArray, mcpServers, mcpTools, sapBusinessReadTools, type Db } from "@regulait/db";
import { canonicalJson } from "@regulait/shared";

export function sapStoredToolKind(systemClass: string | null | undefined, kind: "read" | "write", confirmedRead = false): "read" | "write" {
  if (systemClass !== "sap_business") return kind;
  return confirmedRead ? "read" : "write";
}

/**
 * The server's system class. With `lock`, the row is read FOR SHARE (code review #798): a manifest sync then waits for
 * a mark in progress (which holds the row FOR UPDATE) and stores the kinds the mark set, instead of racing it.
 */
export async function serverSystemClass(db: Db, serverId: string, opts: { lock?: boolean } = {}): Promise<string | null> {
  const q = db.select({ systemClass: mcpServers.systemClass }).from(mcpServers).where(eq(mcpServers.id, serverId));
  const [row] = opts.lock ? await q.for("share") : await q;
  return row?.systemClass ?? null;
}

/** What an admin confirms when allow-listing a read: the tool's description and input schema, canonically hashed. */
export function sapToolDefinitionDigest(def: { description: string | null | undefined; inputSchema: unknown }): string {
  return createHash("sha256")
    .update(canonicalJson({ description: def.description ?? null, inputSchema: def.inputSchema ?? null }), "utf8")
    .digest("hex");
}

/** The server's confirmed reads, by tool name, with the digest each was confirmed at. Empty unless confirmed. */
export async function sapConfirmedReads(db: Db, serverId: string, toolNames?: readonly string[]): Promise<Map<string, string>> {
  if (toolNames && toolNames.length === 0) return new Map();
  const rows = await db
    .select({ name: mcpTools.name, digest: sapBusinessReadTools.definitionDigest })
    .from(sapBusinessReadTools)
    .innerJoin(mcpTools, eq(mcpTools.id, sapBusinessReadTools.toolId))
    .where(toolNames ? and(eq(mcpTools.serverId, serverId), inArray(mcpTools.name, [...toolNames])) : eq(mcpTools.serverId, serverId));
  return new Map(rows.map((r) => [r.name, r.digest]));
}

/** One tool's kind on a server as every reader must see it: the stored or hinted kind, under the SAP rule. */
export async function sapEffectiveToolKind(
  db: Db,
  serverId: string,
  toolName: string,
  systemClass: string | null | undefined,
  kind: "read" | "write",
): Promise<"read" | "write"> {
  if (systemClass !== "sap_business") return kind;
  return sapStoredToolKind(systemClass, kind, (await sapConfirmedReads(db, serverId, [toolName])).has(toolName));
}
