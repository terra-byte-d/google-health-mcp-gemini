import { timingSafeEqual } from "node:crypto";
import express, { type Request, type Response, type NextFunction, type Router } from "express";
import { GOOGLE_HEALTH_AUTH_URL, GOOGLE_HEALTH_TOKEN_URL, SERVER_NAME, SERVER_VERSION } from "../constants.js";
import { sanitizeServerLog } from "../services/redaction.js";
import type { GoogleHealthConfig } from "../types.js";
import { runWithRemoteContext } from "./request-context.js";
import { isStrictlyReadOnlyHealthGrant } from "./scopes.js";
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
const MAX_GRANT_EXPIRES_IN_SECONDS = 86400;
const MAX_ID_TOKEN_TTL_SECONDS = 86400 * 7;
const IDENTITY_SCOPES = ["openid", "email"];
const GOOGLE_ISSUERS = new Set(["https://accounts.google.com", "accounts.google.com"]);
const TOKEN_AUTH_METHODS = ["none", "client_secret_post", "client_secret_basic"] as const;
const SINGLE_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SAFE_HOST_RE = /^[A-Za-z0-9.-]+(?::\d{1,5})?$/;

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
  /** Allow non-HTTPS Google OAuth endpoint overrides only when explicitly enabled for local tests. */
  allowInsecureTestUrls?: boolean;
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
  resource?: string;
}

interface RefreshToken extends SealedPayload {
  typ: "refresh";
  grt: string;
  email?: string;
  client_id: string;
  scope?: string;
  resource?: string;
}

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export function resolveSafeBaseUrl(req: Request, publicUrl?: string): string {
  if (publicUrl) return publicUrl;
  const proto = req.protocol === "https" || req.protocol === "http" ? req.protocol : "https";
  const rawHost = (req.get("host") ?? "").trim();
  const host = SAFE_HOST_RE.test(rawHost) ? rawHost : "localhost";
  return `${proto}://${host}`;
}

export function parseAllowedEmails(value: string | undefined): string[] {
  return (value ?? "").split(/[\s,]+/).map((v) => v.trim().toLowerCase()).filter(Boolean);
}

export function parseAllowedRedirectUris(value: string | undefined): string[] {
  return (value ?? "").split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);
}

export function isEmailAllowed(email: string | undefined, allowed: string[]): boolean {
  if (allowed.length === 0) return false;
  if (!email || email !== email.trim() || email.length > 254 || !SINGLE_EMAIL_RE.test(email)) return false;
  const e = email.toLowerCase();
  return allowed.some((rule) => (rule.startsWith("@") ? e.endsWith(rule) : e === rule));
}

export function isAcceptableRedirectUri(
  uri: string,
  options?: { allowedPatterns?: readonly string[]; allowLocalhost?: boolean }
): boolean {
  try {
    if (typeof uri !== "string" || uri.length === 0 || uri.length > 2048) return false;
    if (/[\x00-\x20\x7f\\?#]/.test(uri)) return false;
    const url = new URL(uri);
    if (url.hash || url.search || url.username || url.password) return false;

    const decodedPath = fullyDecodePathname(url.pathname);
    if (decodedPath === null) return false;
    if (decodedPath.includes("..") || decodedPath.includes("\\") || /[\x00-\x1f\x7f]/.test(decodedPath)) return false;

    if (url.protocol === "http:") {
      return Boolean(options?.allowLocalhost) && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    }
    if (url.protocol !== "https:") return false;

    const patterns = options?.allowedPatterns ?? DEFAULT_ALLOWED_REDIRECT_URI_PATTERNS;
    return patterns.some((pattern) => matchesRedirectPattern(url, decodedPath, pattern));
  } catch {
    return false;
  }
}

export function createRemoteOAuth(options: RemoteOAuthOptions) {
  const { config, sealer, allowedEmails } = options;
  if (allowedEmails.length === 0) {
    throw new Error("MCP_ALLOWED_EMAILS is required in remote mode and cannot be empty (fail-closed).");
  }

  const googleAuthUrl = options.googleAuthUrl ?? GOOGLE_HEALTH_AUTH_URL;
  const googleTokenUrl = options.googleTokenUrl ?? GOOGLE_HEALTH_TOKEN_URL;
  validateUpstreamOAuthUrl(googleAuthUrl, "GOOGLE_OAUTH_AUTH_URL_OVERRIDE", Boolean(options.allowInsecureTestUrls));
  validateUpstreamOAuthUrl(googleTokenUrl, "GOOGLE_OAUTH_TOKEN_URL_OVERRIDE", Boolean(options.allowInsecureTestUrls));

  const allowedRedirectPatterns = [
    ...DEFAULT_ALLOWED_REDIRECT_URI_PATTERNS,
    ...(options.allowedRedirectUriPatterns ?? [])
  ];
  const allowLocalhostRedirect = Boolean(options.allowLocalhostRedirect);
  const usedCodes = new Map<string, number>();

  const baseUrl = (req: Request): string => resolveSafeBaseUrl(req, options.publicUrl);
  const callbackUrl = (req: Request): string => `${baseUrl(req)}/oauth/callback`;
  const resourceMetadataUrl = (req: Request): string => `${baseUrl(req)}/.well-known/oauth-protected-resource/mcp`;

  const isValidResource = (resource: string | undefined, req: Request): boolean => {
    if (resource === undefined) return true;
    const normalized = normalizeResourceUrl(resource);
    if (!normalized) return false;
    const base = normalizeResourceUrl(baseUrl(req));
    const mcp = normalizeResourceUrl(`${baseUrl(req)}/mcp`);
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
    if (!isPlainObject(req.body)) {
      return oauthError(res, 400, "invalid_client_metadata", "Registration body must be a JSON object.");
    }
    const body = req.body;
    const rawRedirectUris = Object.hasOwn(body, "redirect_uris") ? body.redirect_uris : undefined;
    if (!Array.isArray(rawRedirectUris) || !rawRedirectUris.every((u): u is string => typeof u === "string")) {
      return oauthError(res, 400, "invalid_redirect_uri", "redirect_uris must be an array of strings.");
    }
    const redirectUris = rawRedirectUris;
    if (redirectUris.length === 0 || redirectUris.length > MAX_REDIRECT_URIS) {
      return oauthError(res, 400, "invalid_redirect_uri", `Provide 1-${MAX_REDIRECT_URIS} redirect_uris.`);
    }
    const bad = redirectUris.find((u) =>
      !isAcceptableRedirectUri(u, { allowedPatterns: allowedRedirectPatterns, allowLocalhost: allowLocalhostRedirect })
    );
    if (bad) return oauthError(res, 400, "invalid_redirect_uri", "Redirect URI is not in the allowed allowlist.");

    const rawAuthMethod = Object.hasOwn(body, "token_endpoint_auth_method") ? body.token_endpoint_auth_method : undefined;
    const authMethod: TokenAuthMethod = rawAuthMethod === undefined ? "none" : rawAuthMethod as TokenAuthMethod;
    if (rawAuthMethod !== undefined && !isTokenAuthMethod(rawAuthMethod)) {
      return oauthError(res, 400, "invalid_client_metadata", `Unsupported token_endpoint_auth_method. Supported: ${TOKEN_AUTH_METHODS.join(", ")}.`);
    }

    const rawClientName = Object.hasOwn(body, "client_name") ? body.client_name : undefined;
    if (rawClientName !== undefined && typeof rawClientName !== "string") {
      return oauthError(res, 400, "invalid_client_metadata", "client_name must be a string.");
    }
    const clientName = rawClientName !== undefined ? rawClientName.slice(0, 120) : undefined;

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
    const q = req.query as Record<string, unknown>;
    const clientIdParam = typeof q.client_id === "string" ? q.client_id : undefined;
    const redirectUriParam = typeof q.redirect_uri === "string" ? q.redirect_uri : undefined;
    const responseType = typeof q.response_type === "string" ? q.response_type : undefined;
    const codeChallenge = typeof q.code_challenge === "string" ? q.code_challenge : undefined;
    const codeChallengeMethod = typeof q.code_challenge_method === "string" ? q.code_challenge_method : undefined;
    const stateParam = typeof q.state === "string" ? q.state : undefined;
    const resourcePresent = Object.hasOwn(q, "resource");
    const resourceParam = typeof q.resource === "string" ? q.resource : undefined;

    const client = sealer.unseal<ClientRecord>(clientIdParam, "client");
    if (!client) return htmlError(res, 400, "Unknown client_id. Re-add the connector so the client registers again.");
    const redirectUri = redirectUriParam ?? (client.redirect_uris.length === 1 ? client.redirect_uris[0] : undefined);
    if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
      return htmlError(res, 400, "redirect_uri does not match the registered client.");
    }
    if (!isAcceptableRedirectUri(redirectUri, { allowedPatterns: allowedRedirectPatterns, allowLocalhost: allowLocalhostRedirect })) {
      return htmlError(res, 400, "redirect_uri is no longer allowed by server policy.");
    }
    // From here on errors go back to the client's redirect_uri.
    if (responseType !== "code") return redirectError(res, redirectUri, stateParam, "unsupported_response_type", "Only response_type=code is supported.");
    if (!codeChallenge || (codeChallengeMethod ?? "plain") !== "S256") {
      return redirectError(res, redirectUri, stateParam, "invalid_request", "PKCE with code_challenge_method=S256 is required.");
    }
    if (resourcePresent && (!resourceParam || !isValidResource(resourceParam, req))) {
      return redirectError(res, redirectUri, stateParam, "invalid_target", "Unsupported resource indicator.");
    }

    const normalizedResource = resourceParam ? normalizeResourceUrl(resourceParam) ?? undefined : undefined;
    const googleVerifier = randomToken(48);
    const authz: AuthzState = {
      typ: "authz",
      exp: nowSeconds() + AUTHZ_TTL_SECONDS,
      client_id: clientIdParam!,
      redirect_uri: redirectUri,
      redirect_uri_present: Boolean(redirectUriParam),
      state: stateParam,
      code_challenge: codeChallenge,
      google_verifier: googleVerifier,
      resource: normalizedResource
    };

    const params = new URLSearchParams({
      client_id: config.clientId,
      redirect_uri: callbackUrl(req),
      response_type: "code",
      scope: [...new Set([...IDENTITY_SCOPES, ...config.scopes])].join(" "),
      access_type: "offline",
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
    if (!isStrictlyReadOnlyHealthGrant(grantedScope)) {
      console.warn("Blocked sign-in: upstream grant failed strict read-only Google Health scope check.");
      return htmlError(res, 403, "Invalid or missing read-only Google Health scopes. Reconnect and approve only the requested read-only health permissions.");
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
    if (!isPlainObject(req.body)) {
      return oauthError(res, 400, "invalid_request", "Token request body must be a key-value object.");
    }
    const rawBody = req.body;

    const grantTypeField = readOptionalString(rawBody, "grant_type");
    const bodyClientIdField = readOptionalString(rawBody, "client_id");
    const bodyClientSecretField = readOptionalString(rawBody, "client_secret");
    const codeField = readOptionalString(rawBody, "code");
    const codeVerifierField = readOptionalString(rawBody, "code_verifier");
    const redirectUriField = readOptionalString(rawBody, "redirect_uri");
    const resourceField = readOptionalString(rawBody, "resource");
    const refreshTokenField = readOptionalString(rawBody, "refresh_token");

    if (!bodyClientSecretField.ok) {
      return oauthError(res, 401, "invalid_client", "client_secret must be a string.");
    }
    if (
      !grantTypeField.ok ||
      !bodyClientIdField.ok ||
      !codeField.ok ||
      !codeVerifierField.ok ||
      !redirectUriField.ok ||
      !resourceField.ok ||
      !refreshTokenField.ok
    ) {
      return oauthError(res, 400, "invalid_request", "All token endpoint parameters must be strings.");
    }

    const authHeader = req.get("authorization") ?? "";
    const hasBasicHeader = /^Basic\s/i.test(authHeader);
    const basic = hasBasicHeader ? basicClientCredentials(req) : undefined;
    if (hasBasicHeader && !basic) {
      return oauthError(res, 401, "invalid_client", "Malformed Basic authorization header.");
    }
    if (basic?.clientId && bodyClientIdField.value && basic.clientId !== bodyClientIdField.value) {
      return oauthError(res, 400, "invalid_request", "Conflicting client_id between Authorization header and body.");
    }

    const clientId = bodyClientIdField.value ?? basic?.clientId;
    if (!clientId) {
      return oauthError(res, 400, "invalid_request", "client_id is required.");
    }

    const client = sealer.unseal<ClientRecord>(clientId, "client");
    if (!client) {
      return oauthError(res, 401, "invalid_client", "Unknown or invalid client_id.");
    }
    if (client.secret_sha256) {
      if (client.auth_method === "client_secret_basic") {
        if (!basic || basic.clientId !== clientId || typeof basic.clientSecret !== "string" || !safeHashEqual(s256(basic.clientSecret), client.secret_sha256)) {
          return oauthError(res, 401, "invalid_client", "Client authentication failed.");
        }
      } else {
        if (hasBasicHeader || typeof bodyClientSecretField.value !== "string" || !safeHashEqual(s256(bodyClientSecretField.value), client.secret_sha256)) {
          return oauthError(res, 401, "invalid_client", "Client authentication failed.");
        }
      }
    }

    const resourceParam = resourceField.value;
    if (resourceParam !== undefined && (resourceParam === "" || !isValidResource(resourceParam, req))) {
      return oauthError(res, 400, "invalid_target", "Unsupported resource indicator.");
    }
    const normalizedReqResource = resourceParam ? normalizeResourceUrl(resourceParam) ?? undefined : undefined;

    if (grantTypeField.value === "authorization_code") {
      const code = sealer.unseal<AuthCode>(codeField.value, "code");
      if (!code) return oauthError(res, 400, "invalid_grant", "Authorization code is invalid or expired.");
      pruneExpiredUsedCodes(usedCodes);
      if (usedCodes.has(code.jti)) return oauthError(res, 400, "invalid_grant", "Authorization code was already used.");
      if (clientId !== code.client_id) return oauthError(res, 400, "invalid_grant", "client_id mismatch.");
      if (code.redirect_uri_present && !redirectUriField.value) {
        return oauthError(res, 400, "invalid_grant", "redirect_uri is required.");
      }
      if (redirectUriField.value !== undefined && redirectUriField.value !== code.redirect_uri) {
        return oauthError(res, 400, "invalid_grant", "redirect_uri mismatch.");
      }
      if (normalizedReqResource && code.resource && normalizedReqResource !== code.resource) {
        return oauthError(res, 400, "invalid_target", "resource mismatch.");
      }
      const codeVerifier = codeVerifierField.value;
      if (!codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128 || !safeHashEqual(s256(codeVerifier), code.code_challenge)) {
        return oauthError(res, 400, "invalid_grant", "PKCE verification failed.");
      }
      if (!isStrictlyReadOnlyHealthGrant(code.google.scope)) {
        return oauthError(res, 400, "invalid_grant", "Grant does not carry valid read-only health scopes.");
      }
      if (usedCodes.size >= MAX_USED_CODES) {
        return oauthError(res, 429, "temporarily_unavailable", "Authorization code replay cache is full; retry shortly.");
      }
      usedCodes.set(code.jti, code.exp ?? nowSeconds() + CODE_TTL_SECONDS);
      const effectiveResource = normalizedReqResource ?? code.resource;
      return res.json(issueTokens(sealer, code.google, code.email, code.client_id, effectiveResource));
    }

    if (grantTypeField.value === "refresh_token") {
      const refresh = sealer.unseal<RefreshToken>(refreshTokenField.value, "refresh");
      if (!refresh) return oauthError(res, 400, "invalid_grant", "Refresh token is invalid.");
      if (clientId !== refresh.client_id) return oauthError(res, 400, "invalid_grant", "client_id mismatch.");
      if (!isEmailAllowed(refresh.email, allowedEmails)) return oauthError(res, 400, "invalid_grant", "Account is no longer allowed.");
      if (!isStrictlyReadOnlyHealthGrant(refresh.scope)) {
        return oauthError(res, 400, "invalid_grant", "Refresh grant lacks valid read-only health scopes.");
      }
      if (normalizedReqResource && refresh.resource && normalizedReqResource !== refresh.resource) {
        return oauthError(res, 400, "invalid_target", "resource mismatch.");
      }
      try {
        const tokens = await googleTokenRequest(googleTokenUrl, {
          client_id: config.clientId,
          client_secret: config.clientSecret,
          grant_type: "refresh_token",
          refresh_token: refresh.grt
        });
        const hasReturnedScope = Object.hasOwn(tokens, "scope") && tokens.scope !== undefined;
        if (hasReturnedScope) {
          if (typeof tokens.scope !== "string" || !isStrictlyReadOnlyHealthGrant(tokens.scope)) {
            return oauthError(res, 400, "invalid_grant", "Refreshed grant failed strict read-only scope validation.");
          }
        }
        const grant = toGrant(tokens);
        grant.refresh_token ??= refresh.grt;
        if (!hasReturnedScope) {
          grant.scope = refresh.scope;
        }
        const effectiveResource = normalizedReqResource ?? refresh.resource;
        return res.json(issueTokens(sealer, grant, refresh.email, refresh.client_id, effectiveResource));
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
    if (
      !token ||
      !isEmailAllowed(token.email, allowedEmails) ||
      !isStrictlyReadOnlyHealthGrant(token.scope) ||
      (token.resource && !isValidResource(token.resource, req))
    ) {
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

function validateUpstreamOAuthUrl(rawUrl: string, envName: string, allowInsecureTestUrls: boolean): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`${envName} is not a valid URL.`);
  }
  if (parsed.protocol === "https:") return;
  if (allowInsecureTestUrls && parsed.protocol === "http:") return;
  throw new Error(`${envName} must use https:// (set GOOGLE_OAUTH_ALLOW_INSECURE_TEST_URLS=true only in local tests).`);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function readOptionalString(
  obj: Record<string, unknown>,
  key: string
): { ok: true; value: string | undefined } | { ok: false } {
  if (!Object.hasOwn(obj, key) || obj[key] === undefined) {
    return { ok: true, value: undefined };
  }
  if (typeof obj[key] === "string") {
    return { ok: true, value: obj[key] as string };
  }
  return { ok: false };
}

function fullyDecodePathname(pathname: string): string | null {
  let current = pathname;
  for (let i = 0; i < 3; i++) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return null;
    }
    if (next.includes("..") || next.includes("\\") || /[\x00-\x1f\x7f]/.test(next)) return null;
    if (next === current) return current;
    current = next;
  }
  try {
    if (decodeURIComponent(current) !== current) return null;
  } catch {
    return null;
  }
  return current;
}

function isTokenAuthMethod(value: unknown): value is TokenAuthMethod {
  return typeof value === "string" && (TOKEN_AUTH_METHODS as readonly string[]).includes(value);
}

function matchesRedirectPattern(url: URL, decodedPath: string, pattern: string): boolean {
  try {
    if (pattern.endsWith("/*")) {
      const prefixUrl = new URL(pattern.slice(0, -1));
      if (prefixUrl.protocol !== "https:") return false;
      if (url.origin !== prefixUrl.origin) return false;
      if (!url.pathname.startsWith(prefixUrl.pathname) || !decodedPath.startsWith(prefixUrl.pathname)) return false;
      const tail = decodedPath.slice(prefixUrl.pathname.length);
      return tail.length > 0 && tail.trim().length > 0;
    }
    const exactUrl = new URL(pattern);
    if (exactUrl.protocol !== "https:") return false;
    return url.origin === exactUrl.origin && url.pathname === exactUrl.pathname && decodedPath === exactUrl.pathname;
  } catch {
    return false;
  }
}

function normalizeResourceUrl(raw: string): string | null {
  if (!raw || raw.includes("?") || raw.includes("#")) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    if (url.search || url.hash || url.username || url.password) return null;
    return `${url.origin}${url.pathname}`.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

function safeHashEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function issueTokens(
  sealer: Sealer,
  grant: GoogleGrant,
  email: string | undefined,
  clientId: string,
  resource: string | undefined
) {
  const exp = Math.max(nowSeconds() + 60, grant.expires_at - ACCESS_TOKEN_SKEW_SECONDS);
  const access: AccessToken = { typ: "access", exp, gat: grant.access_token, email, scope: grant.scope, resource };
  const response: Record<string, unknown> = {
    access_token: sealer.seal(access),
    token_type: "Bearer",
    expires_in: exp - nowSeconds(),
    scope: grant.scope
  };
  if (grant.refresh_token) {
    const refresh: RefreshToken = {
      typ: "refresh",
      grt: grant.refresh_token,
      email,
      client_id: clientId,
      scope: grant.scope,
      resource
    };
    response.refresh_token = sealer.seal(refresh);
  }
  return response;
}

function toGrant(tokens: Record<string, unknown>): GoogleGrant {
  const rawExpires = tokens.expires_in;
  const expiresIn = typeof rawExpires === "number" && Number.isFinite(rawExpires) && rawExpires > 0
    ? Math.min(Math.max(Math.trunc(rawExpires), 60), MAX_GRANT_EXPIRES_IN_SECONDS)
    : 3600;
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

/**
 * The id_token comes straight from Google's HTTPS token endpoint over TLS; still enforce
 * non-empty header/signature, alg != none, iss, aud, finite bounded exp, email_verified === true,
 * and single-@ trimmed email format.
 */
export function emailFromIdToken(idToken: unknown, expectedClientId: string): string | undefined {
  if (typeof idToken !== "string") return undefined;
  try {
    const parts = idToken.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return undefined;
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as Record<string, unknown>;
    if (!header || typeof header !== "object" || Array.isArray(header)) return undefined;
    if (typeof header.alg !== "string" || !header.alg.trim() || header.alg.toLowerCase() === "none") return undefined;

    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return undefined;
    if (typeof payload.email !== "string") return undefined;
    if (payload.email !== payload.email.trim() || payload.email.length > 254 || !SINGLE_EMAIL_RE.test(payload.email)) {
      return undefined;
    }
    if (payload.email_verified !== true) return undefined;
    if (typeof payload.iss !== "string" || !GOOGLE_ISSUERS.has(payload.iss)) return undefined;
    if (payload.aud !== expectedClientId) return undefined;
    const now = nowSeconds();
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= now || payload.exp > now + MAX_ID_TOKEN_TTL_SECONDS) {
      return undefined;
    }
    return payload.email.toLowerCase();
  } catch {
    return undefined;
  }
}

function basicClientCredentials(req: Request): { clientId: string; clientSecret?: string } | undefined {
  const header = req.get("authorization") ?? "";
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header.trim());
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

function pruneExpiredUsedCodes(used: Map<string, number>): void {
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
  const safe = escapeHtml(message);
  return res
    .status(status)
    .type("html")
    .send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Google Health MCP</title><body style="font-family:system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem"><h1 style="font-size:1.25rem">Couldn't connect</h1><p>${safe}</p></body>`);
}
