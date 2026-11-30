<!-- fold: state-recap -->
**2026-11-30 - MCP stored tool definitions ([ADR-0311](../decisions/0311-mcp-2026-07-28-conformance.md); lane N-MCP).**
A stdio server's stored manifest now keeps `outputSchema`, `title` and every annotation:
- the manifest sync writes the whole served definition to `mcp_tools.definition` (pending migration
  `mcp_tool_definition`), only for tools admission and definition pinning let through;
- the stored manifest serves it whole, while the row's name, description, input schema and stored kind
  (`readOnlyHint`) still win; a row synced before the column serves its columns until its next sync.
- admission now reads every field of a tool definition (`mcp-admission/4`: `title`, `outputSchema`, annotations,
  `_meta` and any unknown key), so a directive hidden outside the description holds the server under `enforce`.
