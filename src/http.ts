// Streamable HTTP MCP handler over Web Standard Request/Response.
// Stateless JSON-RPC mode: each HTTP POST carries no server-side session
// state and instantiates a fresh McpServer bound to the caller's Bearer
// agent key and fetcher.

import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { createShownformMcpServer, type ShownformMcpConfig } from "./index.js";

const MCP_HTTP_MAX_BODY_BYTES = 1024 * 1024;

/**
 * Handle one remote MCP Streamable HTTP POST request using Web Standards.
 * Authentication, scope/key checks, rate limiting, and origin checks run
 * in the API route before this handler is called.
 */
export async function handleMcpHttpRequest(
  req: Request,
  cfg: ShownformMcpConfig,
  parsedBody?: unknown,
): Promise<Response> {
  const server = createShownformMcpServer(cfg);
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
    maxRequestBodySize: MCP_HTTP_MAX_BODY_BYTES,
  });
  try {
    await server.connect(transport);
    return await transport.handleRequest(
      req,
      parsedBody !== undefined ? { parsedBody } : undefined,
    );
  } finally {
    await transport.close().catch(() => {});
    await server.close().catch(() => {});
  }
}
