import cors from "cors";
import express, { type Request, type Response } from "express";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { GOOGLE_HEALTH_AUTH_URL, GOOGLE_HEALTH_TOKEN_URL, SERVER_NAME, SERVER_VERSION } from "../constants.js";
import { getConfig } from "../services/config.js";
import { createRemoteOAuth, parseAllowedEmails } from "./oauth.js";
import { Sealer } from "./sealed.js";

/**
 * Remote, multi-user Streamable HTTP MCP server (for Cloud Run or any container host).
 *
 * Env:
 *   GOOGLE_HEALTH_CLIENT_ID / GOOGLE_HEALTH_CLIENT_SECRET  OAuth 2.0 "Web application" client from Google Cloud Console
 *   MCP_TOKEN_SECRET        >=32 chars; encrypts the tokens handed to MCP clients (comma-separate to rotate)
 *   MCP_PUBLIC_URL          optional fixed https base URL; otherwise derived from the request
 *   MCP_ALLOWED_EMAILS      optional comma list of emails and/or @domains allowed to sign in
 *   PORT                    set by Cloud Run (default 8080)
 */
export async function runRemote(createServer: () => McpServer): Promise<void> {
  const env = process.env;
  const config = getConfig();
  const sealer = new Sealer((env.MCP_TOKEN_SECRET ?? "").split(","));
  const publicUrl = env.MCP_PUBLIC_URL?.trim().replace(/\/+$/, "") || undefined;
  const allowedEmails = parseAllowedEmails(env.MCP_ALLOWED_EMAILS);

  const { router, requireBearer } = createRemoteOAuth({
    config,
    sealer,
    publicUrl,
    allowedEmails,
    googleAuthUrl: env.GOOGLE_OAUTH_AUTH_URL_OVERRIDE || GOOGLE_HEALTH_AUTH_URL,
    googleTokenUrl: env.GOOGLE_OAUTH_TOKEN_URL_OVERRIDE || GOOGLE_HEALTH_TOKEN_URL
  });

  const app = express();
  app.set("trust proxy", true); // Cloud Run terminates TLS; honour X-Forwarded-Proto/Host.
  app.disable("x-powered-by");
  app.use(
    cors({
      origin: true,
      exposedHeaders: ["Mcp-Session-Id", "WWW-Authenticate"],
      allowedHeaders: ["Authorization", "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-ID"]
    })
  );

  app.get("/health", (_req, res) => {
    res.json({ ok: true, name: SERVER_NAME, version: SERVER_VERSION, transport: "remote" });
  });
  app.get("/", (req, res) => {
    const base = publicUrl ?? `${req.protocol}://${req.get("host")}`;
    res.type("text/plain").send(`${SERVER_NAME} ${SERVER_VERSION}\nMCP endpoint: ${base}/mcp\n`);
  });

  app.use(router);

  app.post("/mcp", requireBearer, express.json({ limit: "1mb" }), async (req: Request, res: Response) => {
    const server = createServer();
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined, // stateless: every request is self-contained, so any instance can serve it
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
      console.error("MCP HTTP request failed:", error);
      if (!res.headersSent) {
        res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal server error" }, id: null });
      }
    }
  });

  // Stateless server: no server-initiated SSE stream and no sessions to delete.
  const methodNotAllowed = (_req: Request, res: Response) => {
    res.status(405).set("Allow", "POST").json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed." }, id: null });
  };
  app.get("/mcp", requireBearer, methodNotAllowed);
  app.delete("/mcp", requireBearer, methodNotAllowed);

  const port = Number(env.PORT ?? env.GOOGLE_HEALTH_MCP_PORT ?? 8080);
  const host = env.GOOGLE_HEALTH_MCP_HOST ?? "0.0.0.0";
  app.listen(port, host, () => {
    console.error(`${SERVER_NAME} remote MCP listening on ${host}:${port} (endpoint /mcp)`);
    if (allowedEmails.length === 0) {
      console.error("WARNING: MCP_ALLOWED_EMAILS is empty — any Google account that can pass your OAuth consent screen can connect.");
    }
  });
}
