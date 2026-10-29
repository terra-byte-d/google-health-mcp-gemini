import express, { type Request, type Response, type NextFunction, type Router } from "express";
import { GOOGLE_HEALTH_AUTH_URL, GOOGLE_HEALTH_TOKEN_URL, SERVER_NAME, SERVER_VERSION } from "../constants.js";
import type { GoogleHealthConfig } from "../types.js";
import { runWithRemoteContext } from "./request-context.js";
import { nowSeconds, randomToken, s256, Sealer, type SealedPayload } from "./sealed.js";

/**
 * Remote OAuth 2.1 layer (MCP authorization spec, 2025-06-18).
 *
 * This server is both the MCP *resource server* and an OAuth *authorization server*
 * that delegates the actual login to Google:
 *
 *   MCP client ──/authorize──▶ this server ──▶ Google consent (your OAuth 2.0 Web client)
 *   Google ──/oauth/callback──▶ this server ──code──▶ MCP client ──/token──▶ this server
 *
 * Google tokens never leave the server in plaintext: the MCP client receives sealed
 * (AES-256-GCM) access/refresh tokens that only this server can open. Dynamic client
 * registration (RFC 7591) is supported so Claude, Claude Code, MCP Inspector, etc.
 * can connect with just the server URL.
 */

const ACCESS_TOKEN_SKEW_SECONDS = 60;
const AUTHZ_TTL_SECONDS = 10 * 60;
const CODE_TTL_SECONDS = 5 * 60;
const IDENTITY_SCOPES = ["openid", "email"];

export interface RemoteOAuthOptions {
  config: GoogleHealthConfig;
  sealer: Sealer;
  /** Fixed public base URL (e.g. https://google-health-mcp-xxxx.a.run.app). Derived from the request if omitted. */
  publicUrl?: string;
  /** Lower-cased emails and/or "@domain" entries. Empty = any Google account that can complete consent. */
  allowedEmails: string[];
  /** Overridable for tests. */
  googleAuthUrl?: string;
  googleTokenUrl?: string;
}

interface ClientRecord extends SealedPayload {
  typ: "client";
  redirect_uris: string[];
  client_name?: string;
}

interface AuthzState extends SealedPayload {
  typ: "authz";
  client_id: string;
  redirect_uri: string;
  state?: string;
  code_challenge: string;
  google_verifier: string;
  resource?: string;
}

interface GoogleGrant {
  access_token: string;
  refresh_token?: string;
  expires_at: number;
  scope?: string;
}

interface AuthCode extends SealedPayload {
  typ: "code";
  jti: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  email?: string;
  google: GoogleGrant;
}

interface AccessToken extends SealedPayload {
  typ: "access";
  gat: string;
  email?: string;
  scope?: string;
}

interface RefreshToken extends SealedPayload {
  typ: "refresh";
  grt: string;
  email?: string;
  client_id: string;
  scope?: string;
}

export function parseAllowedEmails(value: string | undefined): string[] {
  return (value ?? "").split(/[\s,]+/).map((v) => v.trim().toLowerCase()).filter(Boolean);
}

export function isEmailAllowed(email: string | undefined, allowed: string[]): boolean {
  if (allowed.length === 0) return true;
  if (!email) return false;
  const e = email.toLowerCase();
  return allowed.some((rule) => (rule.startsWith("@") ? e.endsWith(rule) : e === rule));
}

export function createRemoteOAuth(options: RemoteOAuthOptions) {
  const { config, sealer, allowedEmails } = options;
  const googleAuthUrl = options.googleAuthUrl ?? GOOGLE_HEALTH_AUTH_URL;
  const googleTokenUrl = options.googleTokenUrl ?? GOOGLE_HEALTH_TOKEN_URL;
  const usedCodes = new Map<string, number>();

  const baseUrl = (req: Request): string =>
    options.publicUrl ?? `${req.protocol}://${req.get("host")}`;
  const callbackUrl = (req: Request): string => `${baseUrl(req)}/oauth/callback`;
  const resourceMetadataUrl = (req: Request): string => `${baseUrl(req)}/.well-known/oauth-protected-resource`;

  const router: Router = express.Router();
  router.use(express.urlencoded({ extended: false, limit: "64kb" }));

  // ---------- Discovery ----------

  const protectedResource = (req: Request, res: Response) => {
    res.json({
      resource: `${baseUrl(req)}/mcp`,
      authorization_servers: [baseUrl(req)],
      bearer_methods_supported: ["header"],
      scopes_supported: config.scopes,
      resource_name: "Google Health MCP"
    });
  };
  router.get("/.well-known/oauth-protected-resource", protectedResource);
  router.get("/.well-known/oauth-protected-resource/mcp", protectedResource);

  const authorizationServer = (req: Request, res: Response) => {
    const base = baseUrl(req);
    res.json({
      issuer: base,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      registration_endpoint: `${base}/register`,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      scopes_supported: config.scopes,
      service_documentation: "https://github.com/davidmosiah/google-health-mcp"
    });
  };
  router.get("/.well-known/oauth-authorization-server", authorizationServer);
  router.get("/.well-known/openid-configuration", authorizationServer);

  // ---------- Dynamic client registration (RFC 7591), stateless ----------

  router.post("/register", express.json({ limit: "64kb" }), (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.filter((u): u is string => typeof u === "string") : [];
    if (redirectUris.length === 0 || redirectUris.length > 10) {
      return oauthError(res, 400, "invalid_redirect_uri", "Provide 1-10 redirect_uris.");
    }
    const bad = redirectUris.find((u) => !isAcceptableRedirectUri(u));
    if (bad) return oauthError(res, 400, "invalid_redirect_uri", `Redirect URI not allowed: ${bad}. Use https, or http on localhost.`);

    const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 120) : undefined;
    const clientId = sealer.seal({ typ: "client", redirect_uris: redirectUris, client_name: clientName } satisfies ClientRecord);
    res.status(201).json({
      client_id: clientId,
      client_id_issued_at: nowSeconds(),
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none"
    });
  });

  // ---------- Authorization endpoint ----------

  router.get("/authorize", (req: Request, res: Response) => {
    const q = req.query as Record<string, string | undefined>;
    const client = sealer.unseal<ClientRecord>(q.client_id, "client");
    if (!client) return htmlError(res, 400, "Unknown client_id. Re-add the connector so the client registers again.");
    const redirectUri = q.redirect_uri ?? (client.redirect_uris.length === 1 ? client.redirect_uris[0] : undefined);
    if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
      return htmlError(res, 400, "redirect_uri does not match the registered client.");
    }
    // From here on errors go back to the client's redirect_uri.
    if (q.response_type !== "code") return redirectError(res, redirectUri, q.state, "unsupported_response_type", "Only response_type=code is supported.");
    if (!q.code_challenge || (q.code_challenge_method ?? "plain") !== "S256") {
      return redirectError(res, redirectUri, q.state, "invalid_request", "PKCE with code_challenge_method=S256 is required.");
    }

    const googleVerifier = randomToken(48);
    const authz: AuthzState = {
      typ: "authz",
      exp: nowSeconds() + AUTHZ_TTL_SECONDS,
      client_id: q.client_id!,
      redirect_uri: redirectUri,
      state: q.state,
      code_challenge: q.code_challenge,
      google_verifier: googleVerifier,
      resource: q.resource
    };

    const params = new URLSearchParams({
      client_id: config.clientId,
      redirect_uri: callbackUrl(req),
      response_type: "code",
      scope: [...new Set([...IDENTITY_SCOPES, ...config.scopes])].join(" "),
      access_type: "offline",
      include_granted_scopes: "true",
      prompt: "consent",
      code_challenge: s256(googleVerifier),
      code_challenge_method: "S256",
      state: sealer.seal(authz)
    });
    res.redirect(302, `${googleAuthUrl}?${params.toString()}`);
  });

  // ---------- Google redirects back here ----------

  router.get("/oauth/callback", async (req: Request, res: Response) => {
    const q = req.query as Record<string, string | undefined>;
    const authz = sealer.unseal<AuthzState>(q.state, "authz");
    if (!authz) return htmlError(res, 400, "This sign-in link has expired or is invalid. Start the connection again from your MCP client.");
    if (q.error) return redirectError(res, authz.redirect_uri, authz.state, "access_denied", `Google returned: ${q.error}`);
    if (!q.code) return redirectError(res, authz.redirect_uri, authz.state, "server_error", "Google did not return an authorization code.");

    let tokens: Record<string, unknown>;
    try {
      tokens = await googleTokenRequest(googleTokenUrl, {
        client_id: config.clientId,
        client_secret: config.clientSecret,
        grant_type: "authorization_code",
        code: q.code,
        redirect_uri: callbackUrl(req),
        code_verifier: authz.google_verifier
      });
    } catch (error) {
      console.error("Google code exchange failed:", (error as Error).message);
      return redirectError(res, authz.redirect_uri, authz.state, "server_error", "Google token exchange failed.");
    }

    const email = emailFromIdToken(tokens.id_token);
    if (!isEmailAllowed(email, allowedEmails)) {
      console.warn(`Blocked sign-in for ${email ?? "unknown email"} (not in MCP_ALLOWED_EMAILS).`);
      return htmlError(res, 403, `The Google account ${email ?? ""} is not allowed to use this server.`);
    }

    const code: AuthCode = {
      typ: "code",
      exp: nowSeconds() + CODE_TTL_SECONDS,
      jti: randomToken(16),
      client_id: authz.client_id,
      redirect_uri: authz.redirect_uri,
      code_challenge: authz.code_challenge,
      email,
      google: toGrant(tokens)
    };
    const target = new URL(authz.redirect_uri);
    target.searchParams.set("code", sealer.seal(code));
    if (authz.state !== undefined) target.searchParams.set("state", authz.state);
    target.searchParams.set("iss", baseUrl(req));
    res.redirect(302, target.toString());
  });

  // ---------- Token endpoint ----------

  router.post("/token", express.json({ limit: "64kb" }), async (req: Request, res: Response) => {
    res.set("Cache-Control", "no-store");
    const body = (req.body ?? {}) as Record<string, string | undefined>;
    const clientId = body.client_id ?? basicClientId(req);

    if (body.grant_type === "authorization_code") {
      const code = sealer.unseal<AuthCode>(body.code, "code");
      if (!code) return oauthError(res, 400, "invalid_grant", "Authorization code is invalid or expired.");
      pruneUsedCodes(usedCodes);
      if (usedCodes.has(code.jti)) return oauthError(res, 400, "invalid_grant", "Authorization code was already used.");
      if (clientId && clientId !== code.client_id) return oauthError(res, 400, "invalid_grant", "client_id mismatch.");
      if (body.redirect_uri && body.redirect_uri !== code.redirect_uri) return oauthError(res, 400, "invalid_grant", "redirect_uri mismatch.");
      if (!body.code_verifier || s256(body.code_verifier) !== code.code_challenge) {
        return oauthError(res, 400, "invalid_grant", "PKCE verification failed.");
      }
      usedCodes.set(code.jti, code.exp ?? nowSeconds() + CODE_TTL_SECONDS);
      return res.json(issueTokens(sealer, code.google, code.email, code.client_id));
    }

    if (body.grant_type === "refresh_token") {
      const refresh = sealer.unseal<RefreshToken>(body.refresh_token, "refresh");
      if (!refresh) return oauthError(res, 400, "invalid_grant", "Refresh token is invalid.");
      if (clientId && clientId !== refresh.client_id) return oauthError(res, 400, "invalid_grant", "client_id mismatch.");
      if (!isEmailAllowed(refresh.email, allowedEmails)) return oauthError(res, 400, "invalid_grant", "Account is no longer allowed.");
      try {
        const tokens = await googleTokenRequest(googleTokenUrl, {
          client_id: config.clientId,
          client_secret: config.clientSecret,
          grant_type: "refresh_token",
          refresh_token: refresh.grt
        });
        const grant = toGrant(tokens);
        grant.refresh_token ??= refresh.grt;
        grant.scope ??= refresh.scope;
        return res.json(issueTokens(sealer, grant, refresh.email, refresh.client_id));
      } catch (error) {
        console.warn("Google refresh failed:", (error as Error).message);
        return oauthError(res, 400, "invalid_grant", "Google refused to refresh this grant. Reconnect the server.");
      }
    }

    return oauthError(res, 400, "unsupported_grant_type", "Use authorization_code or refresh_token.");
  });

  // ---------- Bearer middleware for /mcp ----------

  const requireBearer = (req: Request, res: Response, next: NextFunction) => {
    const header = req.get("authorization") ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    const token = match ? sealer.unseal<AccessToken>(match[1].trim(), "access") : null;
    if (!token || !isEmailAllowed(token.email, allowedEmails)) {
      const error = match ? `, error="invalid_token", error_description="Access token is invalid or expired"` : "";
      res.set("WWW-Authenticate", `Bearer resource_metadata="${resourceMetadataUrl(req)}"${error}`);
      return res.status(401).json({ jsonrpc: "2.0", error: { code: -32001, message: "Unauthorized" }, id: null });
    }
    runWithRemoteContext(
      { googleAccessToken: token.gat, expiresAt: token.exp ?? nowSeconds(), email: token.email, scope: token.scope },
      () => next()
    );
  };

  return { router, requireBearer };
}

// ---------- helpers ----------

function issueTokens(sealer: Sealer, grant: GoogleGrant, email: string | undefined, clientId: string) {
  const exp = Math.max(nowSeconds() + 60, grant.expires_at - ACCESS_TOKEN_SKEW_SECONDS);
  const access: AccessToken = { typ: "access", exp, gat: grant.access_token, email, scope: grant.scope };
  const response: Record<string, unknown> = {
    access_token: sealer.seal(access),
    token_type: "Bearer",
    expires_in: exp - nowSeconds(),
    scope: grant.scope
  };
  if (grant.refresh_token) {
    const refresh: RefreshToken = { typ: "refresh", grt: grant.refresh_token, email, client_id: clientId, scope: grant.scope };
    response.refresh_token = sealer.seal(refresh);
  }
  return response;
}

function toGrant(tokens: Record<string, unknown>): GoogleGrant {
  const expiresIn = typeof tokens.expires_in === "number" ? tokens.expires_in : 3600;
  return {
    access_token: String(tokens.access_token ?? ""),
    refresh_token: typeof tokens.refresh_token === "string" ? tokens.refresh_token : undefined,
    expires_at: nowSeconds() + expiresIn,
    scope: typeof tokens.scope === "string" ? tokens.scope : undefined
  };
}

async function googleTokenRequest(url: string, form: Record<string, string>): Promise<Record<string, unknown>> {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
      "User-Agent": `${SERVER_NAME}/${SERVER_VERSION}`
    },
    body: new URLSearchParams(form).toString()
  });
  const text = await response.text();
  let data: Record<string, unknown> = {};
  try {
    data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    // Non-JSON error body.
  }
  if (!response.ok || typeof data.access_token !== "string") {
    throw new Error(`HTTP ${response.status} ${String(data.error ?? "")} ${String(data.error_description ?? "")}`.trim());
  }
  return data;
}

/** The id_token comes straight from Google's token endpoint over TLS, so reading its claims is safe here. */
function emailFromIdToken(idToken: unknown): string | undefined {
  if (typeof idToken !== "string") return undefined;
  try {
    const payload = JSON.parse(Buffer.from(idToken.split(".")[1] ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
    if (typeof payload.email !== "string") return undefined;
    if (payload.email_verified === false) return undefined;
    return payload.email.toLowerCase();
  } catch {
    return undefined;
  }
}

function isAcceptableRedirectUri(uri: string): boolean {
  try {
    const url = new URL(uri);
    if (url.hash) return false;
    if (url.protocol === "https:") return true;
    if (url.protocol === "http:") return ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    return false;
  } catch {
    return false;
  }
}

function basicClientId(req: Request): string | undefined {
  const header = req.get("authorization") ?? "";
  const match = /^Basic\s+(.+)$/i.exec(header);
  if (!match) return undefined;
  const decoded = Buffer.from(match[1], "base64").toString("utf8");
  const idx = decoded.indexOf(":");
  return decodeURIComponent(idx === -1 ? decoded : decoded.slice(0, idx));
}

function pruneUsedCodes(used: Map<string, number>): void {
  const now = nowSeconds();
  for (const [jti, exp] of used) if (exp < now) used.delete(jti);
}

function oauthError(res: Response, status: number, error: string, description: string) {
  return res.status(status).json({ error, error_description: description });
}

function redirectError(res: Response, redirectUri: string, state: string | undefined, error: string, description: string) {
  const url = new URL(redirectUri);
  url.searchParams.set("error", error);
  url.searchParams.set("error_description", description);
  if (state !== undefined) url.searchParams.set("state", state);
  return res.redirect(302, url.toString());
}

function htmlError(res: Response, status: number, message: string) {
  const safe = message.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  return res
    .status(status)
    .type("html")
    .send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Google Health MCP</title><body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem"><h1 style="font-size:1.25rem">Couldn't connect</h1><p>${safe}</p></body>`);
}
