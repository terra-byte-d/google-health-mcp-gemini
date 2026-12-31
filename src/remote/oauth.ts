import { timingSafeEqual } from "node:crypto";
import express, { type Request, type Response, type NextFunction, type Router } from "express";
import { GOOGLE_HEALTH_AUTH_URL, GOOGLE_HEALTH_TOKEN_URL, SERVER_NAME, SERVER_VERSION } from "../constants.js";
import { sanitizeServerLog } from "../services/redaction.js";
import type { GoogleHealthConfig } from "../types.js";
import { runWithRemoteContext } from "./request-context.js";
import { nowSeconds, randomToken, s256, Sealer, type SealedPayload } from "./sealed.js";

/**
 * Remote OAuth 2.1 layer (MCP authorization spec, 2025-06-18 / 2025-11-25).
 *
 * This server is both the MCP resource server and an OAuth authorization server
 * that delegates login to Google. Google tokens never leave the server in plaintext:
 * MCP clients receive AES-256-GCM sealed tokens that only this server can open.
 */

const ACCESS_TOKEN_SKEW_SECONDS = 60;
const AUTHZ_TTL_SECONDS = 10 * 60;
const CODE_TTL_SECONDS = 60;
const MAX_USED_CODES = 256;
const MAX_REDIRECT_URIS = 16;
const IDENTITY_SCOPES = ["openid", "email"];
const GOOGLE_ISSUERS = new Set(["https://accounts.google.com", "accounts.google.com"]);
const TOKEN_AUTH_METHODS = ["none", "client_secret_post", "client_secret_basic"] as const;

type TokenAuthMethod = (typeof TOKEN_AUTH_METHODS)[number];

export const DEFAULT_ALLOWED_REDIRECT_URI_PATTERNS: readonly string[] = [
  "https://oauth-redirect.googleusercontent.com/r/*",
  "https://oauth-redirect.googleusercontent.com/a/*",
  "https://oauth-redirect-sandbox.googleusercontent.com/r/*",
  "https://oauth-redirect-sandbox.googleusercontent.com/a/*",
  "https://oauth-redirect-test.googleusercontent.com/r/*",
  "https://oauth-redirect-test.googleusercontent.com/a/*",
  "https://vertexaisearch.cloud.google.com/oauth-redirect"
];

export interface RemoteOAuthOptions {
  config: GoogleHealthConfig;
  sealer: Sealer;
  /** Fixed public base URL (e.g. https://google-health-mcp-xxxx.a.run.app). Derived from the request if omitted. */
  publicUrl?: string;
  /** Lower-cased emails and/or "@domain" entries. Required (fail-closed if empty). */
  allowedEmails: string[];
  /** Extra allowed redirect URI patterns (exact or trailing /*) appended to DEFAULT_ALLOWED_REDIRECT_URI_PATTERNS. */
  allowedRedirectUriPatterns?: string[];
  /** Allow http://localhost, 127.0.0.1, [::1] redirect URIs only when explicitly enabled. */
  allowLocalhostRedirect?: boolean;
  /** Overridable for tests. */
  googleAuthUrl?: string;
  googleTokenUrl?: string;
}

interface ClientRecord extends SealedPayload {
  typ: "client";
  redirect_uris: string[];
  client_name?: string;
  auth_method?: TokenAuthMethod;
  secret_sha256?: string;
}

interface AuthzState extends SealedPayload {
  typ: "authz";
  client_id: string;
  redirect_uri: string;
  redirect_uri_present: boolean;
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
  redirect_uri_present: boolean;
  code_challenge: string;
  resource?: string;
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

export function parseAllowedRedirectUris(value: string | undefined): string[] {
  return (value ?? "").split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);
}

export function isEmailAllowed(email: string | undefined, allowed: string[]): boolean {
  if (allowed.length === 0) return false;
  if (!email) return false;
  const e = email.toLowerCase();
  return allowed.some((rule) => (rule.startsWith("@") ? e.endsWith(rule) : e === rule));
}

export function isAcceptableRedirectUri(
  uri: string,
  options?: { allowedPatterns?: readonly string[]; allowLocalhost?: boolean }
): boolean {
  try {
    const url = new URL(uri);
    if (url.hash || url.username || url.password) return false;
    if (uri.includes("\\") || url.pathname.includes("..")) return false;
    const decodedPath = decodeURIComponent(url.pathname);
    if (decodedPath.includes("..") || decodedPath.includes("\\")) return false;

    if (url.protocol === "http:") {
      return Boolean(options?.allowLocalhost) && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    }
    if (url.protocol !== "https:") return false;

    const patterns = options?.allowedPatterns ?? DEFAULT_ALLOWED_REDIRECT_URI_PATTERNS;
    return patterns.some((pattern) => matchesRedirectPattern(url, pattern));
  } catch {
    return false;
  }
}

export function createRemoteOAuth(options: RemoteOAuthOptions) {
  const { config, sealer, allowedEmails } = options;
  if (allowedEmails.length === 0) {
    throw new Error("MCP_ALLOWED_EMAILS is required in remote mode and cannot be empty (fail-closed).");
  }

  const allowedRedirectPatterns = [
    ...DEFAULT_ALLOWED_REDIRECT_URI_PATTERNS,
    ...(options.allowedRedirectUriPatterns ?? [])
  ];
  const allowLocalhostRedirect = Boolean(options.allowLocalhostRedirect);
  const googleAuthUrl = options.googleAuthUrl ?? GOOGLE_HEALTH_AUTH_URL;
  const googleTokenUrl = options.googleTokenUrl ?? GOOGLE_HEALTH_TOKEN_URL;
  const usedCodes = new Map<string, number>();

  const baseUrl = (req: Request): string =>
    options.publicUrl ?? `${req.protocol}://${req.get("host")}`;
  const callbackUrl = (req: Request): string => `${baseUrl(req)}/oauth/callback`;
  const resourceMetadataUrl = (req: Request): string => `${baseUrl(req)}/.well-known/oauth-protected-resource/mcp`;

  const isValidResource = (resource: string | undefined, req: Request): boolean => {
    if (resource === undefined || resource === "") return true;
    const normalized = normalizeUrl(resource);
    if (!normalized) return false;
    const base = normalizeUrl(baseUrl(req));
    const mcp = normalizeUrl(`${baseUrl(req)}/mcp`);
    return normalized === mcp || normalized === base;
  };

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
      token_endpoint_auth_methods_supported: [...TOKEN_AUTH_METHODS],
      scopes_supported: config.scopes,
      service_documentation: "https://github.com/davidmosiah/google-health-mcp"
    });
  };
  router.get("/.well-known/oauth-authorization-server", authorizationServer);
  router.get("/.well-known/oauth-authorization-server/mcp", authorizationServer);
  router.get("/.well-known/openid-configuration", authorizationServer);
  router.get("/.well-known/openid-configuration/mcp", authorizationServer);

  // ---------- Dynamic client registration (RFC 7591), stateless ----------

  router.post("/register", express.json({ limit: "64kb" }), (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris.filter((u): u is string => typeof u === "string") : [];
    if (redirectUris.length === 0 || redirectUris.length > MAX_REDIRECT_URIS) {
      return oauthError(res, 400, "invalid_redirect_uri", `Provide 1-${MAX_REDIRECT_URIS} redirect_uris.`);
    }
    const bad = redirectUris.find((u) =>
      !isAcceptableRedirectUri(u, { allowedPatterns: allowedRedirectPatterns, allowLocalhost: allowLocalhostRedirect })
    );
    if (bad) return oauthError(res, 400, "invalid_redirect_uri", "Redirect URI is not in the allowed allowlist.");

    const rawAuthMethod = body.token_endpoint_auth_method;
    const authMethod: TokenAuthMethod = rawAuthMethod === undefined ? "none" : rawAuthMethod as TokenAuthMethod;
    if (typeof rawAuthMethod !== "undefined" && !isTokenAuthMethod(rawAuthMethod)) {
      return oauthError(res, 400, "invalid_client_metadata", `Unsupported token_endpoint_auth_method. Supported: ${TOKEN_AUTH_METHODS.join(", ")}.`);
    }

    const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 120) : undefined;
    const clientSecret = authMethod === "none" ? undefined : randomToken(32);
    const clientRecord: ClientRecord = {
      typ: "client",
      redirect_uris: redirectUris,
      client_name: clientName,
      auth_method: authMethod,
      secret_sha256: clientSecret ? s256(clientSecret) : undefined
    };
    const clientId = sealer.seal(clientRecord);

    const response: Record<string, unknown> = {
      client_id: clientId,
      client_id_issued_at: nowSeconds(),
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: authMethod
    };
    if (clientSecret) {
      response.client_secret = clientSecret;
      response.client_secret_expires_at = 0;
    }
    res.status(201).json(response);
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
    if (!isAcceptableRedirectUri(redirectUri, { allowedPatterns: allowedRedirectPatterns, allowLocalhost: allowLocalhostRedirect })) {
      return htmlError(res, 400, "redirect_uri is no longer allowed by server policy.");
    }
    // From here on errors go back to the client's redirect_uri.
    if (q.response_type !== "code") return redirectError(res, redirectUri, q.state, "unsupported_response_type", "Only response_type=code is supported.");
    if (!q.code_challenge || (q.code_challenge_method ?? "plain") !== "S256") {
      return redirectError(res, redirectUri, q.state, "invalid_request", "PKCE with code_challenge_method=S256 is required.");
    }
    if (!isValidResource(q.resource, req)) {
      return redirectError(res, redirectUri, q.state, "invalid_target", "Unsupported resource indicator.");
    }

    const googleVerifier = randomToken(48);
    const authz: AuthzState = {
      typ: "authz",
      exp: nowSeconds() + AUTHZ_TTL_SECONDS,
      client_id: q.client_id!,
      redirect_uri: redirectUri,
      redirect_uri_present: Boolean(q.redirect_uri),
      state: q.state,
      code_challenge: q.code_challenge,
      google_verifier: googleVerifier,
      resource: q.resource || undefined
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
      console.error("Google code exchange failed:", sanitizeServerLog(error));
      return redirectError(res, authz.redirect_uri, authz.state, "server_error", "Google token exchange failed.");
    }

    const email = emailFromIdToken(tokens.id_token, config.clientId);
    if (!isEmailAllowed(email, allowedEmails)) {
      console.warn("Blocked sign-in: account is not allowed or id_token claims failed validation.");
      return htmlError(res, 403, "This Google account is not authorized to use this server.");
    }

    const grantedScope = typeof tokens.scope === "string" ? tokens.scope.trim() : "";
    if (grantedScope && !hasReadOnlyHealthScope(grantedScope)) {
      return htmlError(res, 403, "No read-only Google Health scope was granted. Reconnect and approve the requested read-only health permissions.");
    }

    const code: AuthCode = {
      typ: "code",
      exp: nowSeconds() + CODE_TTL_SECONDS,
      jti: randomToken(16),
      client_id: authz.client_id,
      redirect_uri: authz.redirect_uri,
      redirect_uri_present: authz.redirect_uri_present,
      code_challenge: authz.code_challenge,
      resource: authz.resource,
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
    const basic = basicClientCredentials(req);
    const clientId = body.client_id ?? basic?.clientId;
    if (!clientId) {
      return oauthError(res, 400, "invalid_request", "client_id is required.");
    }

    const client = sealer.unseal<ClientRecord>(clientId, "client");
    if (!client) {
      return oauthError(res, 401, "invalid_client", "Unknown or invalid client_id.");
    }
    if (client.secret_sha256) {
      const presentedSecret = client.auth_method === "client_secret_basic"
        ? basic?.clientSecret
        : body.client_secret;
      if (!presentedSecret || !safeHashEqual(s256(presentedSecret), client.secret_sha256)) {
        return oauthError(res, 401, "invalid_client", "Client authentication failed.");
      }
    }

    if (!isValidResource(body.resource, req)) {
      return oauthError(res, 400, "invalid_target", "Unsupported resource indicator.");
    }

    if (body.grant_type === "authorization_code") {
      const code = sealer.unseal<AuthCode>(body.code, "code");
      if (!code) return oauthError(res, 400, "invalid_grant", "Authorization code is invalid or expired.");
      pruneUsedCodes(usedCodes);
      if (usedCodes.has(code.jti)) return oauthError(res, 400, "invalid_grant", "Authorization code was already used.");
      if (clientId !== code.client_id) return oauthError(res, 400, "invalid_grant", "client_id mismatch.");
      if (code.redirect_uri_present && !body.redirect_uri) {
        return oauthError(res, 400, "invalid_grant", "redirect_uri is required.");
      }
      if (body.redirect_uri !== undefined && body.redirect_uri !== code.redirect_uri) {
        return oauthError(res, 400, "invalid_grant", "redirect_uri mismatch.");
      }
      if (code.resource && body.resource && normalizeUrl(body.resource) !== normalizeUrl(code.resource)) {
        return oauthError(res, 400, "invalid_target", "resource mismatch.");
      }
      if (!body.code_verifier || s256(body.code_verifier) !== code.code_challenge) {
        return oauthError(res, 400, "invalid_grant", "PKCE verification failed.");
      }
      recordUsedCode(usedCodes, code.jti, code.exp ?? nowSeconds() + CODE_TTL_SECONDS);
      return res.json(issueTokens(sealer, code.google, code.email, code.client_id));
    }

    if (body.grant_type === "refresh_token") {
      const refresh = sealer.unseal<RefreshToken>(body.refresh_token, "refresh");
      if (!refresh) return oauthError(res, 400, "invalid_grant", "Refresh token is invalid.");
      if (clientId !== refresh.client_id) return oauthError(res, 400, "invalid_grant", "client_id mismatch.");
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
        console.warn("Google refresh failed:", sanitizeServerLog(error));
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
      const scopeAttr = config.scopes.length ? `, scope="${config.scopes.join(" ")}"` : "";
      res.set("WWW-Authenticate", `Bearer resource_metadata="${resourceMetadataUrl(req)}"${scopeAttr}${error}`);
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

function isTokenAuthMethod(value: unknown): value is TokenAuthMethod {
  return typeof value === "string" && (TOKEN_AUTH_METHODS as readonly string[]).includes(value);
}

function matchesRedirectPattern(url: URL, pattern: string): boolean {
  try {
    if (pattern.endsWith("/*")) {
      const prefixUrl = new URL(pattern.slice(0, -1));
      if (prefixUrl.protocol !== "https:") return false;
      return (
        url.origin === prefixUrl.origin &&
        url.pathname.startsWith(prefixUrl.pathname) &&
        url.pathname.length > prefixUrl.pathname.length
      );
    }
    const exactUrl = new URL(pattern);
    if (exactUrl.protocol !== "https:") return false;
    return url.origin === exactUrl.origin && url.pathname === exactUrl.pathname;
  } catch {
    return false;
  }
}

function normalizeUrl(raw: string): string | null {
  try {
    const url = new URL(raw);
    return `${url.origin}${url.pathname}`.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

function hasReadOnlyHealthScope(scopeString: string): boolean {
  return scopeString
    .split(/\s+/)
    .some((s) => s.startsWith("https://www.googleapis.com/auth/googlehealth.") && !s.endsWith(".writeonly"));
}

function safeHashEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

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
    const errCode = typeof data.error === "string" && /^[a-z0-9_.-]{1,64}$/i.test(data.error) ? data.error : "token_error";
    throw new Error(`HTTP ${response.status} ${errCode}`);
  }
  return data;
}

/** The id_token comes straight from Google's token endpoint over TLS; still enforce iss, aud, exp, and email_verified === true. */
export function emailFromIdToken(idToken: unknown, expectedClientId: string): string | undefined {
  if (typeof idToken !== "string") return undefined;
  try {
    const parts = idToken.split(".");
    if (parts.length !== 3 || !parts[1]) return undefined;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
    if (typeof payload.email !== "string" || !payload.email.includes("@")) return undefined;
    if (payload.email_verified !== true) return undefined;
    if (typeof payload.iss !== "string" || !GOOGLE_ISSUERS.has(payload.iss)) return undefined;
    if (payload.aud !== expectedClientId) return undefined;
    if (typeof payload.exp !== "number" || payload.exp <= nowSeconds()) return undefined;
    return payload.email.toLowerCase();
  } catch {
    return undefined;
  }
}

function basicClientCredentials(req: Request): { clientId: string; clientSecret?: string } | undefined {
  const header = req.get("authorization") ?? "";
  const match = /^Basic\s+(.+)$/i.exec(header);
  if (!match) return undefined;
  try {
    const decoded = Buffer.from(match[1], "base64").toString("utf8");
    const idx = decoded.indexOf(":");
    if (idx === -1) return { clientId: decodeURIComponent(decoded) };
    return {
      clientId: decodeURIComponent(decoded.slice(0, idx)),
      clientSecret: decodeURIComponent(decoded.slice(idx + 1))
    };
  } catch {
    return undefined;
  }
}

function pruneUsedCodes(used: Map<string, number>): void {
  const now = nowSeconds();
  for (const [jti, exp] of used) if (exp < now) used.delete(jti);
  while (used.size >= MAX_USED_CODES) {
    const oldest = used.keys().next().value;
    if (oldest === undefined) break;
    used.delete(oldest);
  }
}

function recordUsedCode(used: Map<string, number>, jti: string, exp: number): void {
  pruneUsedCodes(used);
  used.set(jti, exp);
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
