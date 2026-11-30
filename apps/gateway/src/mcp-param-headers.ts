/**
 * ADR-0311 decision 4 (slice 3) — `Mcp-Param-*` header validation on the MCP 2026-07-28 path.
 *
 * The 2026-07-28 Streamable HTTP transport (SEP-2243) lets a tool mark primitive `inputSchema` properties with an
 * `x-mcp-header` name. A client then mirrors each such argument into an `Mcp-Param-{Name}` request header, so that
 * intermediaries can route on it without reading the body. A header that disagrees with the body would let a router
 * act on a value the governed call never saw, so the server MUST reject the disagreement (`-32020`, HTTP 400).
 *
 * Open source first (ADR-0176): the official v2 SDK (`@modelcontextprotocol/server` 2.4.0) has this check
 * (`scanXMcpHeaderDeclarations` / `validateMcpParamHeaders` in its bundled core-internal), but it runs it only for its
 * high-level `McpServer`, and neither function is exported. The gateway serves the revision with the low-level
 * `Server` (`mcp-modern.ts`), so the same rules are written here, following the SDK's scan and comparison exactly.
 * Re-check when the SDK exports them: this module should then call the SDK and keep only the stricter rules below.
 *
 * Secure by default (ADR-0180): where the SDK lets something pass, this module refuses it.
 * - A tool whose declarations are invalid (including the `number`-typed case the SDK still checks) is not callable on
 *   this path: conforming clients exclude it, and its headers cannot be trusted by anyone routing on them.
 * - A repeated `Mcp-Param-*` header is refused (Node joins repeats with ", ", which could hide a second value).
 * - An `Mcp-Param-*` header the tool does not declare, or one sent on any method other than `tools/call`, is refused.
 * - A header for an argument the body leaves out (or sets to null) is refused; a conforming client never sends one.
 * - A declared argument whose value cannot be mirrored (an object, an array, a non-finite or unsafe number) is refused.
 * - A plain header value must be visible ASCII; anything else must use the Base64 sentinel, which must be canonical
 *   Base64 of valid UTF-8.
 *
 * Refusal messages and audit rows name the header and the rule, never a header or argument value.
 */

export const MCP_PARAM_HEADER_PREFIX = "mcp-param-";
const X_MCP_HEADER_KEY = "x-mcp-header";
/** RFC 9110 §5.1 token */
const RFC9110_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PERMITTED_TYPES = new Set(["string", "integer", "boolean"]);
/** subschema keywords outside the `properties`-only chain: an `x-mcp-header` under any of them is invalid */
const NON_REACHABLE = [
  "items",
  "prefixItems",
  "contains",
  "additionalProperties",
  "unevaluatedProperties",
  "unevaluatedItems",
  "propertyNames",
  "patternProperties",
  "dependentSchemas",
  "oneOf",
  "anyOf",
  "allOf",
  "not",
  "if",
  "then",
  "else",
  "$defs",
  "definitions",
] as const;
const OBJECT_VALUED = new Set(["patternProperties", "dependentSchemas", "$defs", "definitions"]);
const BASE64_PREFIX = "=?base64?";
const BASE64_SUFFIX = "?=";
const BASE64_CANONICAL = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const CANONICAL_DECIMAL = /^-?\d+(\.\d+)?$/;
/** visible ASCII and space: what a plain (non-sentinel) header value may carry */
const PLAIN_VALUE = /^[\x20-\x7e]*$/;

export interface ParamHeaderDeclaration {
  path: string[];
  headerName: string;
  type: string;
}

export type DeclarationScan = { valid: true; declarations: ParamHeaderDeclaration[] } | { valid: false; reason: string };

const pathName = (path: readonly string[]) => (path.length === 0 ? "<root>" : path.join("."));

/**
 * Every `x-mcp-header` declaration of a tool's `inputSchema`, or the first constraint it breaks. The walk follows
 * `properties` at any depth; every subschema position outside that chain is visited too, and a declaration found
 * there invalidates the schema.
 */
export function scanParamHeaderDeclarations(inputSchema: unknown): DeclarationScan {
  const declarations: ParamHeaderDeclaration[] = [];
  const seen = new Map<string, string>();
  const visit = (node: unknown, path: string[], reachable: boolean): string | undefined => {
    if (node === null || typeof node !== "object" || Array.isArray(node)) return undefined;
    const schema = node as Record<string, unknown>;
    if (X_MCP_HEADER_KEY in schema) {
      if (!reachable || path.length === 0) {
        return `${pathName(path)}: x-mcp-header is only permitted on properties reachable through 'properties' keys`;
      }
      const raw = schema[X_MCP_HEADER_KEY];
      if (typeof raw !== "string" || raw.length === 0) return `${pathName(path)}: x-mcp-header must be a non-empty string`;
      if (!RFC9110_TOKEN.test(raw)) return `${pathName(path)}: x-mcp-header is not a valid RFC 9110 token`;
      const type = typeof schema.type === "string" ? schema.type : undefined;
      if (type === undefined || !PERMITTED_TYPES.has(type)) {
        return `${pathName(path)}: x-mcp-header is only permitted on string, integer or boolean properties`;
      }
      const lower = raw.toLowerCase();
      if (seen.has(lower)) return `x-mcp-header '${raw}' is not case-insensitively unique`;
      seen.set(lower, raw);
      declarations.push({ path, headerName: raw, type });
    }
    const properties = schema.properties;
    if (properties !== null && typeof properties === "object" && !Array.isArray(properties)) {
      for (const [key, child] of Object.entries(properties as Record<string, unknown>)) {
        const fault = visit(child, [...path, key], reachable);
        if (fault !== undefined) return fault;
      }
    }
    for (const k of NON_REACHABLE) {
      const sub = schema[k];
      if (sub === undefined) continue;
      const branches = Array.isArray(sub)
        ? sub
        : sub !== null && typeof sub === "object" && OBJECT_VALUED.has(k)
          ? Object.values(sub as Record<string, unknown>)
          : [sub];
      for (const branch of branches) {
        const fault = visit(branch, [...path, `<${k}>`], false);
        if (fault !== undefined) return fault;
      }
    }
    return undefined;
  };
  const fault = visit(inputSchema, [], true);
  return fault === undefined ? { valid: true, declarations } : { valid: false, reason: fault };
}

/** the `Mcp-Param-*` headers of a request, from Node's raw header list so that repeats stay visible */
export function paramHeadersOf(rawHeaders: readonly string[]): Array<{ name: string; value: string }> {
  const out: Array<{ name: string; value: string }> = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = rawHeaders[i]!;
    if (name.toLowerCase().startsWith(MCP_PARAM_HEADER_PREFIX)) out.push({ name, value: rawHeaders[i + 1]! });
  }
  return out;
}

export type ParamHeaderCell =
  | "param-header-declaration-invalid"
  | "param-header-duplicate"
  | "param-header-undeclared"
  | "param-header-missing"
  | "param-header-unexpected"
  | "param-header-unrepresentable"
  | "param-header-invalid-characters"
  | "param-header-invalid-encoding"
  | "param-header-mismatch";

export interface ParamHeaderRejection {
  cell: ParamHeaderCell;
  /** the header concerned (as `Mcp-Param-{Name}`), bounded; absent for a refused tool definition */
  header?: string;
  /** names the rule and the header, never a value */
  message: string;
}

/** the canonical spelling of a header name, bounded for messages and audit rows */
const headerLabel = (suffix: string) => `Mcp-Param-${suffix}`.slice(0, 200);

/** a primitive argument as its header string, or undefined when it cannot be mirrored */
function primitiveToString(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return undefined;
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) return undefined;
    return String(value);
  }
  return undefined;
}

/** a header value decoded, or the rule it breaks (characters outside visible ASCII, or a bad Base64 sentinel) */
function decodeValue(value: string): { ok: true; value: string } | { ok: false; cell: "param-header-invalid-characters" | "param-header-invalid-encoding" } {
  if (!PLAIN_VALUE.test(value)) return { ok: false, cell: "param-header-invalid-characters" };
  if (!(value.startsWith(BASE64_PREFIX) && value.endsWith(BASE64_SUFFIX) && value.length >= BASE64_PREFIX.length + BASE64_SUFFIX.length)) {
    return { ok: true, value };
  }
  const b64 = value.slice(BASE64_PREFIX.length, value.length - BASE64_SUFFIX.length);
  if (!BASE64_CANONICAL.test(b64)) return { ok: false, cell: "param-header-invalid-encoding" };
  try {
    return { ok: true, value: new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(b64, "base64")) };
  } catch {
    return { ok: false, cell: "param-header-invalid-encoding" };
  }
}

function valueAtPath(root: unknown, path: readonly string[]): unknown {
  let node = root;
  for (const key of path) {
    if (node === null || typeof node !== "object" || Array.isArray(node)) return undefined;
    node = Object.prototype.hasOwnProperty.call(node, key) ? (node as Record<string, unknown>)[key] : undefined;
  }
  return node;
}

const reject = (cell: ParamHeaderCell, message: string, header?: string): ParamHeaderRejection => ({
  cell,
  message,
  ...(header !== undefined ? { header } : {}),
});

/**
 * Check one 2026-07-28 request's `Mcp-Param-*` headers. `method` is the body's method; for `tools/call`,
 * `inputSchema` is the named tool's stored definition (undefined when the gateway has none: such a call declares
 * nothing) and `args` the body's `arguments`. Returns undefined when the request passes.
 */
export function checkParamHeaders(input: {
  method: unknown;
  inputSchema: unknown;
  args: unknown;
  headers: ReadonlyArray<{ name: string; value: string }>;
}): ParamHeaderRejection | undefined {
  const { method, inputSchema, args, headers } = input;
  /** lower-cased suffix -> the suffix as sent and the value */
  const byLower = new Map<string, { suffix: string; value: string }>();
  for (const h of headers) {
    const suffix = h.name.slice(MCP_PARAM_HEADER_PREFIX.length);
    const lower = suffix.toLowerCase();
    if (byLower.has(lower)) return reject("param-header-duplicate", `the ${headerLabel(suffix)} header is sent more than once`, headerLabel(suffix));
    byLower.set(lower, { suffix, value: h.value });
  }
  if (method !== "tools/call") {
    const [first] = byLower.values();
    if (first === undefined) return undefined;
    return reject("param-header-undeclared", `the ${headerLabel(first.suffix)} header is only defined for tools/call`, headerLabel(first.suffix));
  }
  let declarations: ParamHeaderDeclaration[] = [];
  if (inputSchema !== undefined && inputSchema !== null) {
    const scan = scanParamHeaderDeclarations(inputSchema);
    if (!scan.valid) {
      return reject("param-header-declaration-invalid", `the tool's x-mcp-header declarations are invalid, so it cannot be called on this protocol revision (${scan.reason.slice(0, 300)})`);
    }
    declarations = scan.declarations;
  }
  const declared = new Set(declarations.map((d) => d.headerName.toLowerCase()));
  for (const [lower, { suffix }] of byLower) {
    if (!declared.has(lower)) return reject("param-header-undeclared", `the ${headerLabel(suffix)} header is not declared by the tool`, headerLabel(suffix));
  }
  for (const decl of declarations) {
    const header = headerLabel(decl.headerName);
    const raw = byLower.get(decl.headerName.toLowerCase())?.value;
    const bodyValue = valueAtPath(args, decl.path);
    if (bodyValue === undefined || bodyValue === null) {
      if (raw !== undefined) return reject("param-header-unexpected", `the ${header} header is sent but the body carries no ${pathName(decl.path)}`, header);
      continue;
    }
    const bodyString = primitiveToString(bodyValue);
    if (bodyString === undefined) return reject("param-header-unrepresentable", `the body's ${pathName(decl.path)} cannot be mirrored in the ${header} header`, header);
    if (raw === undefined) return reject("param-header-missing", `the body carries ${pathName(decl.path)} but the ${header} header is absent`, header);
    const decoded = decodeValue(raw);
    if (!decoded.ok) {
      return reject(decoded.cell, decoded.cell === "param-header-invalid-encoding" ? `the ${header} header carries an invalid Base64 sentinel value` : `the ${header} header carries characters that must be Base64-encoded`, header);
    }
    const equal =
      (decl.type === "integer" || decl.type === "number") && typeof bodyValue === "number" && CANONICAL_DECIMAL.test(decoded.value)
        ? Number(decoded.value) === bodyValue
        : decoded.value === bodyString;
    if (!equal) return reject("param-header-mismatch", `the ${header} header and the body's ${pathName(decl.path)} disagree`, header);
  }
  return undefined;
}
