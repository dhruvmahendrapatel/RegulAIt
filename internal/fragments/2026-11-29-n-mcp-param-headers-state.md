<!-- fold: state-recap -->
**2026-11-29 - MCP 2026-07-28, slice 3: `Mcp-Param-*` header validation ([ADR-0311](../decisions/0311-mcp-2026-07-28-conformance.md) decision 4; lane N-MCP).**
The 2026-07-28 path on `POST /mcp/:serverId` now checks `Mcp-Param-*` headers before the SDK sees the request:
- a `tools/call` is held to the named tool's stored `x-mcp-header` declarations (the `mcp_tools` row), following the
  v2 SDK's own scan and comparison, which the SDK runs only for its high-level `McpServer` and does not export;
- stricter than the SDK: invalid declarations, repeated, undeclared or unexpected headers, unmirrorable arguments,
  non-ASCII plain values, and any `Mcp-Param-*` header on another method are refused;
- a refusal is HTTP 400 / `-32020` with `data.cell`, and one `mcp-param-header-refused` deny row naming the header,
  never a value; nothing is dispatched or connected.
