/**
 * ADR-0363 (E44 follow-up) — customer sensitivity labels on MCP results, end to end through the proxy route.
 *
 *   - pure: `labelMcpValue` reads `blob` and image/audio `data` anywhere in a result, decides with the org policy and
 *     replaces `redact` payloads; a result with no payload reads nothing;
 *   - tools/call: the strict default withholds a result carrying an unmapped label (audited with ids only); a mapping
 *     allows or redacts; an unlabelled file passes with no label audit row; an encrypted file and a payload that is not
 *     base64 are withheld; a PDF sent as an image is still read; a label mapped to a compliance profile raises the
 *     result's PII mode;
 *   - resources/read: the same gate on the protocol path.
 * Everything here is prefixed e44m- (shared database, fileParallelism off).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import { strToU8, zipSync } from "fflate";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  auditLog,
  asc,
  complianceProfiles,
  createDb,
  eq,
  orgSettings,
  ORG_SETTINGS_ID,
  runMigrations,
  sensitivityLabelDefinitions,
  type Db,
} from "@regulait/db";
import { DEFAULT_LABEL_POLICY, MCP_PROTOCOL_METHODS } from "@regulait/shared";
import { buildApp } from "./app.js";
import { MCP_LABEL_REDACTED_MARKER, MCP_LABEL_WITHHELD_MARKER, labelMcpValue, mcpCarriesFile } from "./mcp-labels.js";
import { upsertLabelDefinitions, type LoadedLabelPolicy } from "./sensitivity-labels.js";
import { relaxStepUpAround } from "./testing/step-up-posture.js";
import { relaxGovernanceGatesForTest } from "./testing/governance-gates.js";
import { relaxStrictAdmissionForTest } from "./testing/strict-admission.js";
import { removeEgressAllowEntry } from "./testing/egress-allow-cleanup.js";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) throw new Error("DATABASE_URL must be set for gateway integration tests");
const migrationsFolder = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../../packages/db/migrations");

const BOOT = "e44m-bootstrap-token";
const AUTH = { authorization: `Bearer ${BOOT}` };
const TENANT = "e44d0000-0000-4000-8000-000000000001";
const GEN = "e44d0000-0000-4000-8000-0000000000b1";
const CONF = "e44d0000-0000-4000-8000-0000000000b2";
const HC = "e44d0000-0000-4000-8000-0000000000b3";
const PHI = "e44d0000-0000-4000-8000-0000000000b4";
const DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

// memoised: a zip carries its build time, so two builds of the same label differ byte for byte
const docxCache = new Map<string, string>();
const docx = (labelId: string): string => {
  const hit = docxCache.get(labelId);
  if (hit) return hit;
  const built = buildDocx(labelId);
  docxCache.set(labelId, built);
  return built;
};
const buildDocx = (labelId: string) =>
  Buffer.from(
    zipSync({
      "[Content_Types].xml": strToU8("<Types/>"),
      "docMetadata/LabelInfo.xml": strToU8(
        `<?xml version="1.0"?><clbl:labelList xmlns:clbl="http://schemas.microsoft.com/office/2020/mipLabelMetadata"><clbl:label id="{${labelId}}" enabled="1" method="Standard" siteId="{${TENANT}}" removed="0"/></clbl:labelList>`,
      ),
    }),
  ).toString("base64");
const PLAIN_PDF = Buffer.from("%PDF-1.4\n%nothing labelled here\n%%EOF").toString("base64");
const LABELLED_PDF = (labelId: string) =>
  Buffer.from(`%PDF-1.4\n1 0 obj << /MSIP_Label_${labelId}_Enabled (true) /MSIP_Label_${labelId}_SiteId (${TENANT}) >> endobj\n%%EOF`).toString("base64");
const ENCRYPTED = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0, 0, 0]).toString("base64");

/** what each tool returns, by name */
const RESULTS: Record<string, () => { content: unknown[] }> = {
  gen_doc: () => ({ content: [{ type: "resource", resource: { uri: "file:///e44m/gen.docx", mimeType: DOCX, blob: docx(GEN) } }] }),
  conf_doc: () => ({
    content: [
      { type: "text", text: "the export follows" },
      { type: "resource", resource: { uri: "file:///e44m/conf.docx", mimeType: DOCX, blob: docx(CONF) } },
    ],
  }),
  hc_doc: () => ({ content: [{ type: "resource", resource: { uri: "file:///e44m/hc.docx", mimeType: DOCX, blob: docx(HC) } }] }),
  plain_pdf: () => ({ content: [{ type: "resource", resource: { uri: "file:///e44m/plain.pdf", mimeType: "application/pdf", blob: PLAIN_PDF } }] }),
  encrypted: () => ({ content: [{ type: "resource", resource: { uri: "file:///e44m/secret.docx", mimeType: DOCX, blob: ENCRYPTED } }] }),
  pdf_as_image: () => ({ content: [{ type: "image", mimeType: "image/png", data: LABELLED_PDF(HC) }] }),
  phi_with_pii: () => ({
    content: [
      { type: "text", text: "patient contact jane.doe@example.com" },
      { type: "resource", resource: { uri: "file:///e44m/phi.docx", mimeType: DOCX, blob: docx(PHI) } },
    ],
  }),
  text_pii: () => ({ content: [{ type: "text", text: "patient contact jane.doe@example.com" }] }),
};

async function startUpstream() {
  const build = () => {
    const server = new McpServer({ name: "e44m-upstream", version: "0.0.1" });
    for (const [name, result] of Object.entries(RESULTS)) {
      server.registerTool(name, { description: name, inputSchema: {}, annotations: { readOnlyHint: true } }, async () => result() as never);
    }
    server.registerResource("hc", "file:///e44m/hc.docx", { mimeType: DOCX }, async (uri) => ({
      contents: [{ uri: uri.href, mimeType: DOCX, blob: docx(HC) }],
    }));
    server.registerResource("gen", "file:///e44m/gen.docx", { mimeType: DOCX }, async (uri) => ({
      contents: [{ uri: uri.href, mimeType: DOCX, blob: docx(GEN) }],
    }));
    return server;
  };
  const httpServer = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      void (async () => {
        const parsed = body ? JSON.parse(body) : undefined;
        const server = build();
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        await server.connect(transport);
        await transport.handleRequest(req, res, parsed);
      })().catch(() => {
        if (!res.headersSent) res.writeHead(500).end();
      });
    });
  });
  await new Promise<void>((r) => httpServer.listen(0, "127.0.0.1", r));
  const a = httpServer.address();
  if (typeof a !== "object" || !a) throw new Error("no address");
  return {
    url: `http://127.0.0.1:${a.port}/`,
    close: () =>
      new Promise<void>((r) => {
        httpServer.closeAllConnections();
        httpServer.close(() => r());
      }),
  };
}

let db: Db;
let app: ReturnType<typeof buildApp>;
let gatewayUrl: string;
let upstream: Awaited<ReturnType<typeof startUpstream>>;
let serverId: string;
let userId: string;
let client: Client;
let restoreGates: () => Promise<void> = async () => {};
let restoreAdmission: (() => Promise<void>) | undefined;
let loopbackAllowHostId: string | undefined;
let priorMethods: string[] = [];
let priorPii: string | undefined;
const defId: Record<string, string> = {};

const mapLabel = (labelId: string, body: Record<string, unknown>) =>
  app.inject({ method: "PUT", headers: AUTH, url: `/v1/sensitivity-labels/${defId[labelId]}/rule`, payload: body });

const labelAudits = async () =>
  (await db.select().from(auditLog).where(eq(auditLog.userId, userId)).orderBy(asc(auditLog.at))).filter(
    (r) => (r.detail as { phase?: string }).phase === "sensitivity_label",
  );

const call = async (name: string) => (await client.callTool({ name, arguments: {} })) as { content: Array<Record<string, unknown>>; isError?: boolean };

beforeAll(async () => {
  db = createDb(DATABASE_URL);
  await runMigrations(db, migrationsFolder);
  restoreAdmission = await relaxStrictAdmissionForTest(db);
  app = buildApp(db, { bootstrapToken: BOOT, dataKey: "d".repeat(64) });
  restoreGates = await relaxGovernanceGatesForTest(db, { requireMcpAttribution: false });
  const [org] = await db.select().from(orgSettings).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  priorMethods = (org?.mcpProtocolMethods ?? []) as string[];
  priorPii = org?.defaultPiiMode;
  // the org PII floor is off for this suite: every mode but off withholds a binary blob it cannot scan (B3S-04), which
  // would hide what the label gate released, and the cascade case shows a label RAISING the floor; restored after
  await db.update(orgSettings).set({ mcpProtocolMethods: [...MCP_PROTOCOL_METHODS] as never, defaultPiiMode: "none" }).where(eq(orgSettings.id, ORG_SETTINGS_ID));
  upstream = await startUpstream();
  gatewayUrl = await app.listen({ port: 0, host: "127.0.0.1" });
  const allow = await relaxStepUpAround(db, () =>
    app.inject({
      method: "POST",
      headers: AUTH,
      url: "/v1/egress-allow-hosts",
      payload: { host: "127.0.0.1", allowPrivateRanges: true, allowPlaintextHttp: true, note: "e44m suite: local MCP double" },
    }),
  );
  expect(allow.statusCode, allow.body).toBe(201);
  loopbackAllowHostId = allow.json().id;
  const s = await app.inject({ method: "POST", headers: AUTH, url: "/v1/servers", payload: { name: `e44m-${Date.now()}`, url: upstream.url } });
  expect(s.statusCode, s.body).toBe(201);
  serverId = s.json().id;
  const u = await app.inject({ method: "POST", headers: AUTH, url: "/v1/users", payload: { email: `e44m-${randomUUID().slice(0, 8)}@example.com`, displayName: "e44m" } });
  userId = u.json().id;
  for (const toolName of [...Object.keys(RESULTS), "mcp:resources"]) {
    const g = await app.inject({ method: "POST", headers: AUTH, url: "/v1/grants/tools", payload: { userId, serverId, toolName } });
    expect(g.statusCode, g.body).toBe(201);
  }
  const key = await app.inject({ method: "POST", headers: AUTH, url: `/v1/users/${userId}/keys`, payload: { name: "e44m" } });
  client = new Client({ name: "e44m-client", version: "0.0.1" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${gatewayUrl}/mcp/${serverId}`), { requestInit: { headers: { authorization: `Bearer ${key.json().token}` } } }),
  );

  await upsertLabelDefinitions(db, {
    tenantId: TENANT,
    sourceId: null,
    definitions: [
      { provider: "microsoft_purview", labelId: GEN, name: "e44m General", parentLabelId: null, rank: 1, active: true },
      { provider: "microsoft_purview", labelId: CONF, name: "e44m Confidential", parentLabelId: null, rank: 5, active: true },
      { provider: "microsoft_purview", labelId: HC, name: "e44m Highly Confidential", parentLabelId: null, rank: 9, active: true },
      { provider: "microsoft_purview", labelId: PHI, name: "e44m PHI", parentLabelId: HC, rank: 8, active: true },
    ],
  });
  for (const d of await db.select().from(sensitivityLabelDefinitions).where(eq(sensitivityLabelDefinitions.tenantId, TENANT))) defId[d.labelId] = d.id;
});

afterAll(async () => {
  const loopback = await removeEgressAllowEntry(app, AUTH, { id: loopbackAllowHostId });
  try {
    await client?.close();
    if (db) {
      await db.delete(sensitivityLabelDefinitions).where(eq(sensitivityLabelDefinitions.tenantId, TENANT));
      await db.delete(complianceProfiles).where(eq(complianceProfiles.tag, "e44m-phi"));
      await db
        .update(orgSettings)
        .set({ mcpProtocolMethods: priorMethods as never, ...(priorPii ? { defaultPiiMode: priorPii as never } : {}) })
        .where(eq(orgSettings.id, ORG_SETTINGS_ID));
    }
    await restoreGates();
    await restoreAdmission?.();
    app?.server.closeAllConnections();
    await app?.close();
  } finally {
    await upstream?.close();
    loopback.assertRemoved();
  }
});

describe("ADR-0363 E44: labelMcpValue (pure)", () => {
  const policy = (over: Partial<LoadedLabelPolicy> = {}): LoadedLabelPolicy => ({ ...DEFAULT_LABEL_POLICY, complianceTags: new Map(), ...over });

  it("a result with no payload reads nothing", () => {
    const v = { content: [{ type: "text", text: "hello" }], structuredContent: { n: 1 } };
    expect(mcpCarriesFile(v)).toBe(false);
    expect(labelMcpValue(v, policy())).toMatchObject({ action: "allow", items: [] });
  });

  it("reads a blob anywhere and an image block's data; redacts only the payload it decided", () => {
    const v = {
      content: [
        { type: "text", text: "keep" },
        { type: "image", mimeType: "image/png", data: PLAIN_PDF },
        { type: "resource", resource: { uri: "file:///x.docx", mimeType: DOCX, blob: docx(CONF) } },
      ],
    };
    const out = labelMcpValue(
      v,
      policy({ trustedTenantIds: [TENANT], rules: [{ provider: "microsoft_purview", labelId: CONF, action: "redact", sensitivity: "confidential" }] }),
    );
    expect(out.action).toBe("redact");
    expect(out.sensitivity).toBe("confidential");
    expect(out.items.map((i) => [i.path, i.read])).toEqual([
      ["$.content[1].data", "none"],
      ["$.content[2].resource.blob", "labels"],
    ]);
    expect(out.value).toEqual({
      content: [
        { type: "text", text: "keep" },
        { type: "image", mimeType: "image/png", data: PLAIN_PDF },
        { type: "resource", resource: { uri: "file:///x.docx", mimeType: "text/plain", text: MCP_LABEL_REDACTED_MARKER } },
      ],
    });
    // the input is never mutated
    expect((v.content[2] as { resource: { blob: string } }).resource.blob).toBe(docx(CONF));
  });

  it("strict defaults: unmapped, protected, not base64 and too deep all block", () => {
    expect(labelMcpValue({ blob: docx(GEN) }, policy()).action).toBe("block");
    expect(labelMcpValue({ blob: ENCRYPTED }, policy()).action).toBe("block");
    expect(labelMcpValue({ blob: "not base64!" }, policy())).toMatchObject({ action: "block", items: [{ read: "unreadable" }] });
    let deep: unknown = { text: "bottom" };
    for (let i = 0; i < 70; i++) deep = { next: deep };
    expect(mcpCarriesFile(deep)).toBe(true);
    expect(labelMcpValue(deep, policy()).action).toBe("block");
  });
});

describe("ADR-0363 E44: labels on MCP tool results", () => {
  it("strict default: a result carrying an unmapped label is withheld, audited with ids only", async () => {
    const r = await call("hc_doc");
    expect(r.isError).toBe(true);
    expect(r.content).toEqual([{ type: "text", text: MCP_LABEL_WITHHELD_MARKER }]);
    const row = (await labelAudits()).at(-1)!;
    expect(row).toMatchObject({ effect: "deny", ruleId: "sensitivity-label-blocked", serverId, toolName: "hc_doc" });
    const labels = (row.detail as { method: string; sensitivityLabels: { payloads: Array<{ path: string; reasons: unknown[] }> } });
    expect(labels.method).toBe("tools/call");
    expect(labels.sensitivityLabels.payloads).toEqual([
      expect.objectContaining({ path: "$.content[0].resource.blob", reasons: [{ kind: "unmapped", provider: "microsoft_purview", labelId: HC, untrustedTenant: false }] }),
    ]);
    expect(JSON.stringify(row.detail)).not.toContain(docx(HC).slice(0, 40));
  });

  it("an unlabelled file passes untouched and writes no label audit row", async () => {
    const before = (await labelAudits()).length;
    const r = await call("plain_pdf");
    expect(r.isError).toBeFalsy();
    expect(r.content).toEqual(RESULTS.plain_pdf!().content);
    expect((await labelAudits()).length).toBe(before);
  });

  it("a mapping allows General and redacts Confidential to a marker", async () => {
    expect((await mapLabel(GEN, { action: "allow", sensitivity: "internal" })).statusCode).toBe(200);
    expect((await mapLabel(CONF, { action: "redact", sensitivity: "confidential" })).statusCode).toBe(200);
    const gen = await call("gen_doc");
    expect(gen.isError).toBeFalsy();
    expect(gen.content).toEqual(RESULTS.gen_doc!().content);
    const conf = await call("conf_doc");
    expect(conf.isError).toBeFalsy();
    expect(conf.content).toEqual([
      { type: "text", text: "the export follows" },
      { type: "resource", resource: { uri: "file:///e44m/conf.docx", mimeType: "text/plain", text: MCP_LABEL_REDACTED_MARKER } },
    ]);
    expect((await labelAudits()).at(-1)).toMatchObject({ effect: "allow", ruleId: "sensitivity-label-read", toolName: "conf_doc" });
  });

  it("an encrypted file is withheld (the SDK client refuses a blob that is not base64 before it reaches us)", async () => {
    const r = await call("encrypted");
    expect(r.content).toEqual([{ type: "text", text: MCP_LABEL_WITHHELD_MARKER }]);
    const enc = (await labelAudits()).at(-1)!;
    expect((enc.detail as { sensitivityLabels: { payloads: Array<{ read: string }> } }).sensitivityLabels.payloads[0]!.read).toBe("protected");
  });

  it("the bytes are sniffed, not the declared type: a labelled PDF sent as an image is read and withheld", async () => {
    const r = await call("pdf_as_image");
    expect(r.content).toEqual([{ type: "text", text: MCP_LABEL_WITHHELD_MARKER }]);
  });

  it("a label mapped to a compliance profile raises the result's PII mode", async () => {
    // with the org floor off, the same PII passes without a label ...
    const plain = await call("text_pii");
    expect(plain.isError).toBeFalsy();
    const [profile] = await db.insert(complianceProfiles).values({ tag: "e44m-phi", piiMode: "block" }).returning();
    expect((await mapLabel(PHI, { action: "allow", sensitivity: "restricted", complianceProfileId: profile!.id })).statusCode).toBe(200);
    // ... and is withheld when the result carries the PHI label, whose profile blocks PII
    const r = await call("phi_with_pii");
    expect(r.isError).toBe(true);
    expect(JSON.stringify(r.content)).not.toContain("jane.doe@example.com");
    expect((await labelAudits()).at(-1)!.detail).toMatchObject({ sensitivityLabels: { action: "allow", complianceTags: ["e44m-phi"] } });
    const piiRow = (await db.select().from(auditLog).where(eq(auditLog.userId, userId)).orderBy(asc(auditLog.at))).filter((x) => x.ruleId === "pii-blocked").at(-1);
    expect(piiRow).toMatchObject({ effect: "deny", toolName: "phi_with_pii" });
    expect((piiRow!.detail as { pii: { mode: string } }).pii.mode).toBe("block");
  });
});

describe("ADR-0363 E44: labels on resources/read", () => {
  it("withholds a resource body whose label blocks, and releases one that is allowed", async () => {
    expect((await mapLabel(HC, { action: "block", sensitivity: "restricted" })).statusCode).toBe(200);
    await expect(client.readResource({ uri: "file:///e44m/hc.docx" })).rejects.toThrow();
    const row = (await labelAudits()).at(-1)!;
    expect(row).toMatchObject({ effect: "deny", ruleId: "sensitivity-label-blocked", toolName: "mcp:resources" });
    expect((row.detail as { method: string }).method).toBe("resources/read");
    const gen = await client.readResource({ uri: "file:///e44m/gen.docx" });
    expect(gen.contents).toEqual([{ uri: "file:///e44m/gen.docx", mimeType: DOCX, blob: docx(GEN) }]);
  });
});
