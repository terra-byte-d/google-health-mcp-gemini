import cors from "cors";
import express, { type NextFunction, type Request, type Response } from "express";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { GOOGLE_HEALTH_AUTH_URL, GOOGLE_HEALTH_TOKEN_URL, SERVER_NAME, SERVER_VERSION } from "../constants.js";
import { getConfig } from "../services/config.js";
import { sanitizeServerLog } from "../services/redaction.js";
import {
  createRemoteOAuth,
  escapeHtml,
  parseAllowedEmails,
  parseAllowedRedirectUris,
  resolveSafeBaseUrl
} from "./oauth.js";
import { Sealer } from "./sealed.js";

/**
 * Remote, personal Streamable HTTP MCP server (for Cloud Run or any container host).
 *
 * Env:
 *   GOOGLE_HEALTH_CLIENT_ID / GOOGLE_HEALTH_CLIENT_SECRET  OAuth 2.0 "Web application" client from Google Cloud Console
 *   MCP_TOKEN_SECRET        >=32 chars; encrypts the tokens handed to MCP clients (comma-separate to rotate)
 *   MCP_PUBLIC_URL          recommended fixed https base URL; otherwise derived safely from the request
 *   MCP_ALLOWED_EMAILS      required comma list of allowed Google account emails (fail-closed)
 *   PORT                    set by Cloud Run (default 8080)
 */
export async function runRemote(createServer: () => McpServer): Promise<void> {
  const env = process.env;
  const config = getConfig();
  const sealer = new Sealer((env.MCP_TOKEN_SECRET ?? "").split(","));
  const publicUrl = env.MCP_PUBLIC_URL?.trim().replace(/\/+$/, "") || undefined;
  const allowedEmails = parseAllowedEmails(env.MCP_ALLOWED_EMAILS);
  if (allowedEmails.length === 0) {
    throw new Error("MCP_ALLOWED_EMAILS is required in remote mode and cannot be empty (fail-closed).");
  }
  const allowedRedirectUriPatterns = parseAllowedRedirectUris(env.MCP_ALLOWED_REDIRECT_URIS);
  const allowLocalhostRedirect = (env.MCP_ALLOW_LOCALHOST_REDIRECT ?? "").toLowerCase() === "true";
  const allowInsecureTestUrls = (env.GOOGLE_OAUTH_ALLOW_INSECURE_TEST_URLS ?? "").toLowerCase() === "true";
  const corsOrigins = parseCorsOrigins(env.MCP_CORS_ORIGINS);

  const { router, requireBearer } = createRemoteOAuth({
    config,
    sealer,
    publicUrl,
    allowedEmails,
    allowedRedirectUriPatterns,
    allowLocalhostRedirect,
    allowInsecureTestUrls,
    googleAuthUrl: env.GOOGLE_OAUTH_AUTH_URL_OVERRIDE || GOOGLE_HEALTH_AUTH_URL,
    googleTokenUrl: env.GOOGLE_OAUTH_TOKEN_URL_OVERRIDE || GOOGLE_HEALTH_TOKEN_URL
  });

  const app = express();
  app.set("trust proxy", true); // Cloud Run terminates TLS; honour X-Forwarded-Proto/Host.
  app.disable("x-powered-by");
  app.use(
    cors({
      origin: corsOrigins.length > 0 ? corsOrigins : false,
      exposedHeaders: ["Mcp-Session-Id", "WWW-Authenticate"],
      allowedHeaders: ["Authorization", "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-ID"]
    })
  );

  app.get("/health", (_req, res) => {
    res.json({ ok: true, name: SERVER_NAME, version: SERVER_VERSION, transport: "remote" });
  });

  const page = (title: string, body: string) =>
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${title}</title>` +
    `<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;line-height:1.6;color:#222">` +
    `<h1 style="font-size:1.4rem">${title}</h1>${body}` +
    `<p style="margin-top:2rem;font-size:.9rem"><a href="/">Home</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a></p></body></html>`;

  app.get("/", (req, res) => {
    const base = escapeHtml(resolveSafeBaseUrl(req, publicUrl));
    res.type("html").send(page("Google Health MCP", `
      <p>A private, self-hosted <a href="https://modelcontextprotocol.io">Model Context Protocol</a> server that lets an AI assistant
      read the owner's Google Health (Fitbit / Pixel Watch) data after the owner signs in with Google.</p>
      <p>MCP endpoint: <code>${base}/mcp</code></p>
      <p>Access is limited to accounts explicitly allowed by the operator.</p>`));
  });

  app.get("/privacy", (_req, res) => {
    res.type("html").send(page("Privacy policy", `
      <p>This server is operated privately for personal use.</p>
      <h2 style="font-size:1.1rem">What it accesses</h2>
      <p>After you sign in with Google and grant permission, it reads the Google Health data you approved
      (for example sleep and health metrics) <strong>read-only</strong>, and your email address to check you are an allowed user.</p>
      <h2 style="font-size:1.1rem">How data is used</h2>
      <p>Data is fetched only when your AI assistant asks for it, and is returned only to that assistant on your behalf.
      It is not sold, shared with third parties, used for advertising, or used to train models by this server.</p>
      <h2 style="font-size:1.1rem">Storage</h2>
      <p>The server keeps no database. Health data is not stored. Google access tokens are kept only in encrypted form
      inside the tokens issued to your assistant. Standard request logs may be kept by Google Cloud.</p>
      <h2 style="font-size:1.1rem">Your control</h2>
      <p>You can revoke access at any time at <a href="https://myaccount.google.com/permissions">myaccount.google.com/permissions</a>
      or by disconnecting the connector in your assistant.</p>
      <p>Use of information received from Google APIs adheres to the
      <a href="https://developers.google.com/terms/api-services-user-data-policy">Google API Services User Data Policy</a>, including the Limited Use requirements.</p>`));
  });

  app.get("/terms", (_req, res) => {
    res.type("html").send(page("Terms of service", `
      <p>This is a private, personal-use service provided as-is, without warranty.</p>
      <p>It provides general fitness and wellness context only and is <strong>not medical advice</strong>.
      Consult a qualified clinician about any health concern.</p>
      <p>Access may be changed or withdrawn at any time by the operator.</p>`));
  });

  app.use(router);

  app.post("/mcp", requireBearer, express.json({ limit: "1mb" }), async (req: Request, res: Response) => {
    normalizeMcpAcceptHeader(req);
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

  const methodNotAllowed = (_req: Request, res: Response) => {
    res.status(405).set("Allow", "POST").json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed." }, id: null });
  };
  app.get("/mcp", requireBearer, methodNotAllowed);
  app.delete("/mcp", requireBearer, methodNotAllowed);

  // Terminal Express error middleware: never emit raw body-parser SyntaxError snippets or stack traces.
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const httpErr = (err && typeof err === "object" ? err : {}) as { status?: unknown; type?: unknown };
    const status = typeof httpErr.status === "number" && httpErr.status >= 400 && httpErr.status < 600
      ? httpErr.status
      : 500;
    const errType = typeof httpErr.type === "string" ? httpErr.type : undefined;
    const isBodyParserError =
      err instanceof SyntaxError ||
      errType === "entity.parse.failed" ||
      errType === "entity.too.large" ||
      errType === "charset.unsupported" ||
      errType === "encoding.unsupported";

    if (isBodyParserError) {
      console.warn(`Rejected malformed HTTP request on ${req.method} ${req.path} (${errType ?? `HTTP ${status}`})`);
    } else {
      console.error(`Unhandled HTTP error on ${req.method} ${req.path}:`, sanitizeServerLog(err));
    }

    if (res.headersSent) {
      res.end();
      return;
    }

    if (req.path.startsWith("/mcp")) {
      const code = status === 400 ? -32700 : status === 413 ? -32600 : -32603;
      const message = status === 400 ? "Parse error" : status === 413 ? "Payload too large" : "Internal server error";
      res.status(status).json({ jsonrpc: "2.0", error: { code, message }, id: null });
      return;
    }

    const oauthCode = status >= 500 ? "server_error" : "invalid_request";
    const description = status === 413
      ? "Request payload too large."
      : status === 400
        ? "Malformed request body."
        : "Internal server error.";
    res.status(status).json({ error: oauthCode, error_description: description });
  });

  const port = Number(env.PORT ?? env.GOOGLE_HEALTH_MCP_PORT ?? 8080);
  const host = env.GOOGLE_HEALTH_MCP_HOST ?? "0.0.0.0";
  app.listen(port, host, () => {
    console.error(`${SERVER_NAME} remote MCP listening on ${host}:${port} (endpoint /mcp)`);
  });
}

function parseCorsOrigins(value: string | undefined): string[] {
  return (value ?? "").split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);
}

function normalizeMcpAcceptHeader(req: Request): void {
  const accept = (req.headers.accept ?? "").toLowerCase();
  if (!accept || accept.includes("*/*") || (accept.includes("application/json") && !accept.includes("text/event-stream"))) {
    const normalized = "application/json, text/event-stream";
    req.headers.accept = normalized;
    let updated = false;
    for (let i = 0; i < req.rawHeaders.length - 1; i += 2) {
      if (req.rawHeaders[i].toLowerCase() === "accept") {
        req.rawHeaders[i + 1] = normalized;
        updated = true;
      }
    }
    if (!updated) {
      req.rawHeaders.push("Accept", normalized);
    }
  }
}
