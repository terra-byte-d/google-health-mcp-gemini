#!/usr/bin/env node
import cors from "cors";
import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { SERVER_NAME, SERVER_VERSION } from "./constants.js";
import { runCliCommand } from "./cli/commands.js";
import { registerGoogleHealthPrompts } from "./prompts/google-health-prompts.js";
import { registerGoogleHealthResources } from "./resources/google-health-resources.js";
import { installClientSafeToolSchemas } from "./services/client-safe-json-schema.js";
import { getConfig } from "./services/config.js";
import { sanitizeServerLog } from "./services/redaction.js";
import { registerGoogleHealthTools } from "./tools/google-health-tools.js";
import { getRemoteContext, isRemoteMode } from "./remote/request-context.js";
import { resolveRemoteActiveScopeFamilies } from "./remote/scopes.js";
import { runRemote } from "./remote/server.js";

function createServer(remote = false): McpServer {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION
  });

  const activeScopeFamilies = remote
    ? resolveRemoteActiveScopeFamilies(getConfig().scopes, getRemoteContext()?.scope)
    : undefined;

  registerGoogleHealthTools(server, { remote, activeScopeFamilies });
  registerGoogleHealthResources(server, { remote, activeScopeFamilies });
  registerGoogleHealthPrompts(server, { remote });
  installClientSafeToolSchemas(server);
  return server;
}

async function runStdio(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

async function runHttp(): Promise<void> {
  const app = express();
  const host = process.env.GOOGLE_HEALTH_MCP_HOST ?? "127.0.0.1";
  const port = Number(process.env.GOOGLE_HEALTH_MCP_PORT ?? 3000);
  const allowedOrigin = process.env.GOOGLE_HEALTH_MCP_ALLOWED_ORIGIN ?? `http://${host}:${port}`;

  app.use(express.json({ limit: "1mb" }));
  app.use(cors({ origin: allowedOrigin }));

  app.get("/health", (_req, res) => {
    res.json({ ok: true, name: SERVER_NAME, version: SERVER_VERSION });
  });

  app.post("/mcp", async (req, res) => {
    const server = createServer();
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true
    });

    res.on("close", () => {
      transport.close().catch(() => undefined);
      server.close().catch(() => undefined);
    });

    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      console.error("MCP HTTP request failed:", sanitizeServerLog(error));
      if (!res.headersSent) {
        res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal server error" }, id: null });
      }
    }
  });

  app.use((err: unknown, req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const httpErr = (err && typeof err === "object" ? err : {}) as { status?: unknown; type?: unknown };
    const status = typeof httpErr.status === "number" && httpErr.status >= 400 && httpErr.status < 600 ? httpErr.status : 500;
    const isParseErr = err instanceof SyntaxError || httpErr.type === "entity.parse.failed" || httpErr.type === "entity.too.large";
    if (isParseErr) {
      console.warn(`Rejected malformed HTTP request on ${req.method} ${req.path} (HTTP ${status})`);
    } else {
      console.error("Unhandled HTTP error:", sanitizeServerLog(err));
    }
    if (!res.headersSent) {
      res.status(status).json({ jsonrpc: "2.0", error: { code: status === 400 ? -32700 : -32603, message: status === 400 ? "Parse error" : "Internal server error" }, id: null });
    }
  });

  app.listen(port, host, () => {
    console.error(`${SERVER_NAME} HTTP transport listening on http://${host}:${port}/mcp`);
  });
}

const args = new Set(process.argv.slice(2));
let cliResult: number | undefined;

try {
  cliResult = await runCliCommand(process.argv.slice(2));
} catch (error) {
  console.error(`Error: ${(error as Error).message}`);
  process.exitCode = 1;
}

if (cliResult !== undefined) {
  process.exitCode = cliResult;
} else if (process.exitCode === undefined) {
  const transport = process.env.GOOGLE_HEALTH_MCP_TRANSPORT ?? (args.has("--http") ? "http" : "stdio");

  if (transport === "remote" || args.has("--remote") || isRemoteMode()) {
    process.env.GOOGLE_HEALTH_MCP_TRANSPORT = "remote";
    await runRemote(() => createServer(true));
  } else if (transport === "http") {
    await runHttp();
  } else {
    await runStdio();
  }
}
