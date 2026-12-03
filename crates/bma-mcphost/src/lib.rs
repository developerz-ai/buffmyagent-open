//! Stdio MCP server hosting on the helper. A stub until slice `105/09` fills it: it registers
//! `mcp.resolve`, `mcp.list`, `mcp.call`, `mcp.stop` with the daemon and answers `X_HELPER_UNSUPPORTED`.

bma_capability::unsupported!(
    "bma-mcphost",
    ["mcp.resolve", "mcp.list", "mcp.call", "mcp.stop"]
);
