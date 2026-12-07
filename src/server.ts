// shownform-mcp entry point: env config, then a stdio transport.
// stderr only — stdout is the protocol channel.
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createShownformMcpServer, loadConfigFromEnv, type ShownformMcpConfig } from "./index.js";

let cfg: ShownformMcpConfig;
try {
  cfg = loadConfigFromEnv();
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
}

const server = createShownformMcpServer(cfg);
await server.connect(new StdioServerTransport());
