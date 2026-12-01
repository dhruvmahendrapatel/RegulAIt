/**
 * ADR-0347 slice 2 — the agent memory model. The SPA mirrors the shared vocabularies (it does not import
 * @regulait/shared at runtime), so these tests import the shared source and fail on drift.
 */
import { describe, expect, it } from "vitest";
import * as m from "./agentMemoryModel";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const shared = async (file: string): Promise<Any> => import(/* @vite-ignore */ new URL(`../../../../../../packages/shared/src/${file}`, import.meta.url).pathname);

describe("the mirrored vocabularies match @regulait/shared", () => {
  it("statuses, stores and the hold period", async () => {
    const s = await shared("agent-memory-quarantine.ts");
    expect(m.AGENT_MEMORY_QUARANTINE_STATUSES).toEqual(s.AGENT_MEMORY_QUARANTINE_STATUSES);
    expect(m.AGENT_MEMORY_STORES).toEqual(s.AGENT_MEMORY_STORES);
    expect(m.QUARANTINE_HOLD_HOURS).toBe(s.AGENT_MEMORY_QUARANTINE_HOLD_HOURS);
  });
  it("every status has a label, a tone and a sentence; every store a label", () => {
    for (const st of m.AGENT_MEMORY_QUARANTINE_STATUSES) expect(m.STATUS_LABEL[st] && m.STATUS_TONE[st] && m.STATUS_HELP[st]).toBeTruthy();
    for (const st of m.AGENT_MEMORY_STORES) expect(m.STORE_LABEL[st]).toBeTruthy();
  });
});

describe("URLs", () => {
  it("lists findings by status and store, paged by the cursor", () => {
    expect(m.findingsUrl({ status: "held", store: "" })).toBe("/v1/agent-memory/quarantine?limit=50&status=held");
    expect(m.findingsUrl({ status: "", store: "project_context" }, "2026-12-01T00:00:00.000Z")).toBe(
      "/v1/agent-memory/quarantine?limit=50&store=project_context&before=2026-12-01T00%3A00%3A00.000Z",
    );
  });
  it("scopes stored memory by project or agent only when the id is whole", () => {
    const id = "11111111-1111-4111-8111-111111111111";
    expect(m.itemsUrl({ store: "project_context", scopeId: ` ${id} `, includeExpired: false })).toBe(
      `/v1/agent-memory/items?store=project_context&limit=50&includeExpired=false&projectId=${id}`,
    );
    expect(m.itemsUrl({ store: "builder_agent_memory", scopeId: id, includeExpired: true })).toContain(`includeExpired=true&agentId=${id}`);
    expect(m.itemsUrl({ store: "project_context", scopeId: "abc", includeExpired: false })).not.toContain("projectId");
    expect(m.scopeError({ store: "project_context", scopeId: "abc", includeExpired: false })).toMatch(/full project ID/);
    expect(m.scopeError({ store: "builder_agent_memory", scopeId: "", includeExpired: false })).toBeNull();
  });
  it("decisions and item actions", () => {
    expect(m.releaseUrl("q1")).toBe("/v1/agent-memory/quarantine/q1/release");
    expect(m.purgeFindingUrl("q1")).toBe("/v1/agent-memory/quarantine/q1/purge");
    expect(m.expireItemUrl("builder_agent_memory", "i1")).toBe("/v1/agent-memory/items/builder_agent_memory/i1/expire");
    expect(m.purgeItemUrl("project_context", "i1")).toBe("/v1/agent-memory/items/project_context/i1/purge");
  });
});

describe("words", () => {
  it("names the scan's detectors, sums counts, and keeps an unknown code", () => {
    expect(
      m.hitsSentence([
        { detector: "pii", category: "email", count: 1 },
        { detector: "pii", category: "phone", count: 1 },
        { detector: "prompt_injection", category: "override", count: 1 },
      ]),
    ).toBe("Personal data (2), Instruction to an agent");
    expect(m.hitsSentence([{ detector: "new_one", category: "x", count: 1 }])).toBe("new_one");
    expect(m.hitsSentence([])).toBe("—");
  });
  it("previews the first non-blank line", () => {
    expect(m.preview("\n  \nfirst line\nsecond")).toBe("first line");
    expect(m.preview("x".repeat(200), 10)).toBe(`${"x".repeat(9)}…`);
  });
  it("a disabled event says why, from the gateway's lifecycle or the status", () => {
    const f = { status: "released", lifecycle: { state: "released", transitions: [{ event: "release", to: "released", allowed: false, reason: "already decided" }] } } as unknown as m.Finding;
    expect(m.whyNot(f, "release")).toBe("already decided");
    expect(m.whyNot(f, "purge")).toBe(m.STATUS_HELP.released);
    const held = { status: "held", lifecycle: { state: "held", transitions: [{ event: "release", to: "released", allowed: true }] } } as unknown as m.Finding;
    expect(m.whyNot(held, "release")).toBeNull();
  });
});
