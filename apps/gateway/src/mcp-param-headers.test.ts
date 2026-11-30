/**
 * ADR-0311 decision 4, slice 3 — the `Mcp-Param-*` header rules of `mcp-param-headers.ts`, without a database.
 * The route-level cases (400 / -32020, the audit row, no governed call) are in `mcp-modern.test.ts`.
 */
import { describe, expect, it } from "vitest";
import { checkParamHeaders, paramHeadersOf, scanParamHeaderDeclarations } from "./mcp-param-headers.js";

const schema = {
  type: "object",
  properties: {
    region: { type: "string", "x-mcp-header": "Region" },
    count: { type: "integer", "x-mcp-header": "Count" },
    dryRun: { type: "boolean", "x-mcp-header": "Dry-Run" },
    nested: { type: "object", properties: { tenant: { type: "string", "x-mcp-header": "Tenant" } } },
    note: { type: "string" },
  },
};

const h = (pairs: Record<string, string>) => Object.entries(pairs).map(([name, value]) => ({ name, value }));
const call = (args: unknown, headers: Record<string, string>, inputSchema: unknown = schema) =>
  checkParamHeaders({ method: "tools/call", inputSchema, args, headers: h(headers) });
const b64 = (s: string) => `=?base64?${Buffer.from(s, "utf8").toString("base64")}?=`;

describe("scanParamHeaderDeclarations", () => {
  it("collects declarations along the properties chain at any depth", () => {
    const scan = scanParamHeaderDeclarations(schema);
    expect(scan.valid).toBe(true);
    if (!scan.valid) return;
    expect(scan.declarations.map((d) => [d.path.join("."), d.headerName, d.type])).toEqual([
      ["region", "Region", "string"],
      ["count", "Count", "integer"],
      ["dryRun", "Dry-Run", "boolean"],
      ["nested.tenant", "Tenant", "string"],
    ]);
  });

  it.each([
    ["under items", { type: "object", properties: { a: { type: "array", items: { type: "string", "x-mcp-header": "A" } } } }],
    ["under anyOf", { type: "object", anyOf: [{ properties: { a: { type: "string", "x-mcp-header": "A" } } }] }],
    ["under $defs", { type: "object", $defs: { x: { type: "string", "x-mcp-header": "A" } } }],
    ["on the root", { type: "object", "x-mcp-header": "Root" }],
    ["on a number", { type: "object", properties: { a: { type: "number", "x-mcp-header": "A" } } }],
    ["on an object", { type: "object", properties: { a: { type: "object", "x-mcp-header": "A" } } }],
    ["with no type", { type: "object", properties: { a: { "x-mcp-header": "A" } } }],
    ["empty", { type: "object", properties: { a: { type: "string", "x-mcp-header": "" } } }],
    ["not a token", { type: "object", properties: { a: { type: "string", "x-mcp-header": "A B" } } }],
    ["not a string", { type: "object", properties: { a: { type: "string", "x-mcp-header": 7 } } }],
    [
      "repeated case-insensitively",
      { type: "object", properties: { a: { type: "string", "x-mcp-header": "Id" }, b: { type: "string", "x-mcp-header": "ID" } } },
    ],
  ])("refuses a declaration %s", (_label, s) => {
    expect(scanParamHeaderDeclarations(s).valid).toBe(false);
  });
});

describe("checkParamHeaders", () => {
  it("passes matching headers, case-insensitive names, numeric equality and Base64 values", () => {
    expect(
      call(
        { region: "eu-west", count: 42, dryRun: false, nested: { tenant: "Zürich team" } },
        { "mcp-param-region": "eu-west", "Mcp-Param-Count": "42.0", "MCP-PARAM-DRY-RUN": "false", "Mcp-Param-Tenant": b64("Zürich team") },
      ),
    ).toBeUndefined();
  });

  it("passes a call with no declared arguments and no headers, and a tool with no stored definition", () => {
    expect(call({ note: "x" }, {})).toBeUndefined();
    expect(checkParamHeaders({ method: "tools/call", inputSchema: undefined, args: { region: "eu" }, headers: [] })).toBeUndefined();
  });

  it.each([
    ["a missing header", { region: "eu" }, {}, "param-header-missing"],
    ["a disagreeing header", { region: "eu" }, { "mcp-param-region": "us" }, "param-header-mismatch"],
    ["a disagreeing number", { count: 42 }, { "mcp-param-count": "43" }, "param-header-mismatch"],
    ["a boolean spelled otherwise", { dryRun: true }, { "mcp-param-dry-run": "TRUE" }, "param-header-mismatch"],
    ["a header the body leaves out", {}, { "mcp-param-region": "eu" }, "param-header-unexpected"],
    ["a header for a null argument", { region: null }, { "mcp-param-region": "eu" }, "param-header-unexpected"],
    ["an undeclared header", { region: "eu" }, { "mcp-param-region": "eu", "mcp-param-other": "x" }, "param-header-undeclared"],
    ["a bad Base64 sentinel", { region: "eu" }, { "mcp-param-region": "=?base64?ZX!=?=" }, "param-header-invalid-encoding"],
    ["Base64 that is not UTF-8", { region: "eu" }, { "mcp-param-region": "=?base64?/w==?=" }, "param-header-invalid-encoding"],
    ["a plain non-ASCII value", { region: "zü" }, { "mcp-param-region": "zü" }, "param-header-invalid-characters"],
    ["an object where a primitive is declared", { region: { a: 1 } }, {}, "param-header-unrepresentable"],
    ["an unsafe integer", { count: 2 ** 60 }, { "mcp-param-count": String(2 ** 60) }, "param-header-unrepresentable"],
  ])("refuses %s", (_label, args, headers, cell) => {
    const r = call(args, headers as Record<string, string>);
    expect(r?.cell).toBe(cell);
  });

  it("refuses a repeated header (Node would join the two values)", () => {
    const r = checkParamHeaders({
      method: "tools/call",
      inputSchema: schema,
      args: { region: "eu" },
      headers: [
        { name: "Mcp-Param-Region", value: "eu" },
        { name: "mcp-param-region", value: "us" },
      ],
    });
    expect(r).toMatchObject({ cell: "param-header-duplicate", header: "Mcp-Param-region" });
  });

  it("refuses any header on a tool whose declarations are invalid, and the tool even without one", () => {
    const bad = { type: "object", properties: { a: { type: "number", "x-mcp-header": "A" } } };
    expect(call({ a: 1 }, { "mcp-param-a": "1" }, bad)?.cell).toBe("param-header-declaration-invalid");
    expect(call({}, {}, bad)?.cell).toBe("param-header-declaration-invalid");
  });

  it("refuses an Mcp-Param header on any method other than tools/call", () => {
    for (const method of ["tools/list", "resources/read", "server/discover", undefined]) {
      expect(checkParamHeaders({ method, inputSchema: undefined, args: undefined, headers: h({ "Mcp-Param-Region": "eu" }) })?.cell).toBe("param-header-undeclared");
      expect(checkParamHeaders({ method, inputSchema: undefined, args: undefined, headers: [] })).toBeUndefined();
    }
  });

  it("names the header, never a value", () => {
    const r = call({ region: "secret-eu" }, { "mcp-param-region": "secret-us" });
    expect(r?.message).not.toMatch(/secret/);
    expect(r?.header).toBe("Mcp-Param-Region");
  });
});

describe("paramHeadersOf", () => {
  it("keeps only Mcp-Param headers from the raw list, repeats included", () => {
    expect(paramHeadersOf(["Host", "x", "Mcp-Param-A", "1", "mcp-param-a", "2", "Mcp-Method", "tools/call"])).toEqual([
      { name: "Mcp-Param-A", value: "1" },
      { name: "mcp-param-a", value: "2" },
    ]);
  });
});
