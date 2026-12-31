// End-to-end test of the remote (Cloud Run) transport + Phase 5 security hardening regression suite (#1-#12).
// Run after `npm run build`: node scripts/remote-oauth-test.mjs
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { emailFromIdToken, isEmailAllowed } from "../dist/remote/oauth.js";
import { resolveRemoteActiveScopeFamilies } from "../dist/remote/scopes.js";
import { sanitizeServerLog } from "../dist/services/redaction.js";
import { fetchWithRetry } from "../dist/services/http-retry.js";

const PROJECT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MCP = 18080, MCP_EXPANDED = 18082, MCP_REPLAY = 18083, GOOGLE = 18099;
const BASE = `http://127.0.0.1:${MCP}`;
const BASE_EXPANDED = `http://127.0.0.1:${MCP_EXPANDED}`;
const BASE_REPLAY = `http://127.0.0.1:${MCP_REPLAY}`;
const CLIENT_ID = "test-client.apps.googleusercontent.com";
const CLIENT_SECRET = "GOCSPX-test-secret-sentinel";
const TOKEN_SECRET = "S".repeat(48);
const GOOGLE_AT = "ya29.test-access-token-sentinel";
const GOOGLE_RT = "1//test-refresh-token-sentinel";
const BIOMETRIC_SENTINEL = "98.7654";

let refreshCount = 0;
let refreshScopeMode = "inherit";
const seenAuth = [];
const seenHealthPaths = [];

const GEMINI_REDIRECT_URIS = [
  "https://oauth-redirect.googleusercontent.com/r/gemini-prod",
  "https://oauth-redirect.googleusercontent.com/a/gemini-prod",
  "https://oauth-redirect-sandbox.googleusercontent.com/r/gemini-sandbox",
  "https://oauth-redirect-sandbox.googleusercontent.com/a/gemini-sandbox",
  "https://oauth-redirect-test.googleusercontent.com/r/gemini-test",
  "https://oauth-redirect-test.googleusercontent.com/a/gemini-test",
  "https://vertexaisearch.cloud.google.com/oauth-redirect"
];

const MINIMAL_SCOPES = [
  "https://www.googleapis.com/auth/googlehealth.sleep.readonly",
  "https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly"
];
const EXPANDED_SCOPES = [
  ...MINIMAL_SCOPES,
  "https://www.googleapis.com/auth/googlehealth.profile.readonly"
];

const JWT_HEADER_RS256 = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
const idToken = (claims, headerB64 = JWT_HEADER_RS256, sig = "valid-sig") => {
  const payload = {
    iss: "https://accounts.google.com",
    aud: CLIENT_ID,
    exp: Math.floor(Date.now() / 1000) + 3600,
    email_verified: true,
    ...claims
  };
  return [headerB64, Buffer.from(JSON.stringify(payload)).toString("base64url"), sig].join(".");
};

const google = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const p = new URLSearchParams(body);
    if (req.url === "/token") {
      res.setHeader("content-type", "application/json");
      if (p.get("client_secret") !== CLIENT_SECRET) {
        res.statusCode = 401;
        return res.end(JSON.stringify({ error: "invalid_client" }));
      }
      if (p.get("grant_type") === "authorization_code") {
        const code = p.get("code");
        const minimalScopeStr = ["openid", "email", ...MINIMAL_SCOPES].join(" ");
        const expandedScopeStr = ["openid", "email", ...EXPANDED_SCOPES].join(" ");
        if (code === "upstream_500") {
          res.statusCode = 500;
          return res.end(JSON.stringify({
            error: "server_failure",
            error_description: `leaked ${GOOGLE_AT} ${GOOGLE_RT} ${CLIENT_SECRET} eve@evil.com`
          }));
        }
        if (code === "blocked") {
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: minimalScopeStr, id_token: idToken({ email: "eve@evil.com" }) }));
        }
        if (code === "unverified_false") {
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: minimalScopeStr, id_token: idToken({ email: "alice@example.com", email_verified: false }) }));
        }
        if (code === "unverified_missing") {
          const payload = { iss: "https://accounts.google.com", aud: CLIENT_ID, exp: Math.floor(Date.now() / 1000) + 3600, email: "alice@example.com" };
          const tok = [JWT_HEADER_RS256, Buffer.from(JSON.stringify(payload)).toString("base64url"), "sig"].join(".");
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: minimalScopeStr, id_token: tok }));
        }
        if (code === "wrong_aud") {
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: minimalScopeStr, id_token: idToken({ email: "alice@example.com", aud: "other-client.apps.googleusercontent.com" }) }));
        }
        if (code === "wrong_iss") {
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: minimalScopeStr, id_token: idToken({ email: "alice@example.com", iss: "https://evil.example" }) }));
        }
        if (code === "alg_none") {
          const noneHdr = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: minimalScopeStr, id_token: idToken({ email: "alice@example.com" }, noneHdr, "sig") }));
        }
        if (code === "no_health_scope") {
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: "openid email", id_token: idToken({ email: "alice@example.com" }) }));
        }
        if (code === "empty_scope") {
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, id_token: idToken({ email: "alice@example.com" }) }));
        }
        if (code === "mixed_writeonly") {
          return res.end(JSON.stringify({
            access_token: GOOGLE_AT,
            refresh_token: GOOGLE_RT,
            expires_in: 3599,
            scope: `${minimalScopeStr} https://www.googleapis.com/auth/googlehealth.nutrition.writeonly`,
            id_token: idToken({ email: "alice@example.com" })
          }));
        }
        if (code === "non_readonly") {
          return res.end(JSON.stringify({
            access_token: GOOGLE_AT,
            refresh_token: GOOGLE_RT,
            expires_in: 3599,
            scope: "openid email https://www.googleapis.com/auth/googlehealth.nutrition",
            id_token: idToken({ email: "alice@example.com" })
          }));
        }
        if (code === "huge_expires") {
          return res.end(JSON.stringify({
            access_token: GOOGLE_AT,
            refresh_token: GOOGLE_RT,
            expires_in: 1e308,
            scope: minimalScopeStr,
            id_token: idToken({ email: "alice@example.com" })
          }));
        }
        if (code === "expanded") {
          return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: expandedScopeStr, id_token: idToken({ email: "alice@example.com" }) }));
        }
        return res.end(JSON.stringify({ access_token: GOOGLE_AT, refresh_token: GOOGLE_RT, expires_in: 3599, scope: minimalScopeStr, id_token: idToken({ email: "alice@example.com" }) }));
      }
      if (p.get("grant_type") === "refresh_token" && p.get("refresh_token") === GOOGLE_RT) {
        if (refreshScopeMode === "no_health") {
          return res.end(JSON.stringify({ access_token: `${GOOGLE_AT}-refreshed`, expires_in: 3599, scope: "openid email" }));
        }
        if (refreshScopeMode === "writeonly") {
          return res.end(JSON.stringify({ access_token: `${GOOGLE_AT}-refreshed`, expires_in: 3599, scope: "openid email https://www.googleapis.com/auth/googlehealth.nutrition.writeonly" }));
        }
        refreshCount++;
        return res.end(JSON.stringify({ access_token: `${GOOGLE_AT}-refreshed-${refreshCount}`, expires_in: 3599 }));
      }
      res.statusCode = 400;
      return res.end(JSON.stringify({ error: "invalid_grant" }));
    }

    if (req.url.startsWith("/v4/")) {
      seenAuth.push(req.headers.authorization);
      seenHealthPaths.push(req.url);
      res.setHeader("content-type", "application/json");
      if (req.url.includes("/dataTypes/blood-glucose/")) {
        res.statusCode = 500;
        return res.end(JSON.stringify({
          error: {
            code: 500,
            status: "INTERNAL",
            message: `sensitive leak ${BIOMETRIC_SENTINEL} eve@evil.com ${GOOGLE_AT}`
          }
        }));
      }
      if (req.url.startsWith("/v4/users/me/profile")) {
        return res.end(JSON.stringify({ name: "users/me/profile", timezone: "Asia/Tokyo" }));
      }
      if (req.url.includes("/dataTypes/sleep/")) {
        return res.end(JSON.stringify({
          dataPoints: [{
            name: "users/me/dataTypes/sleep/dataPoints/s1",
            latitude: 35.681236,
            sleep: { summary: { minutesAsleep: 438 } }
          }]
        }));
      }
      if (req.url.includes("/dataTypes/daily-resting-heart-rate/")) {
        return res.end(JSON.stringify({ dataPoints: [{ dailyRestingHeartRate: { beatsPerMinute: 54 } }] }));
      }
      if (req.url.includes("/dataTypes/daily-heart-rate-variability/")) {
        return res.end(JSON.stringify({ dataPoints: [{ dailyHeartRateVariability: { rmssd: 51.4 } }] }));
      }
      if (req.url.includes("/dataTypes/daily-oxygen-saturation/")) {
        return res.end(JSON.stringify({ dataPoints: [{ dailyOxygenSaturation: { averagePercentage: 97.5 } }] }));
      }
      if (req.url.includes("/dataTypes/daily-sleep-temperature-derivations/")) {
        return res.end(JSON.stringify({ dataPoints: [{ dailySleepTemperatureDerivations: { relativeTemperatureCelsius: -0.2 } }] }));
      }
      if (req.url.includes("/dataTypes/weight/")) {
        return res.end(JSON.stringify({ rollupDataPoints: [{ weight: { weightGramsAvg: 68500 } }] }));
      }
      return res.end(JSON.stringify({ dataPoints: [] }));
    }

    res.statusCode = 404;
    res.end();
  });
}).listen(GOOGLE);

async function spawnRemote(port, extraEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ghmcp-"));
  const proc = spawn("node", ["dist/index.js"], {
    cwd: PROJECT,
    env: {
      ...process.env,
      NODE_ENV: "production",
      GOOGLE_HEALTH_MCP_TRANSPORT: "remote",
      PORT: String(port),
      GOOGLE_HEALTH_MCP_HOST: "127.0.0.1",
      GOOGLE_HEALTH_CLIENT_ID: CLIENT_ID,
      GOOGLE_HEALTH_CLIENT_SECRET: CLIENT_SECRET,
      MCP_TOKEN_SECRET: TOKEN_SECRET,
      MCP_ALLOWED_EMAILS: "alice@example.com",
      GOOGLE_OAUTH_ALLOW_INSECURE_TEST_URLS: "true",
      GOOGLE_OAUTH_TOKEN_URL_OVERRIDE: `http://127.0.0.1:${GOOGLE}/token`,
      GOOGLE_HEALTH_API_BASE_URL: `http://127.0.0.1:${GOOGLE}`,
      GOOGLE_HEALTH_NO_RETRY: "true",
      HOME: dir,
      ...extraEnv
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  let out = "";
  proc.stdout.on("data", (d) => (out += d));
  proc.stderr.on("data", (d) => (out += d));
  for (let i = 0; i < 80; i++) {
    if (proc.exitCode !== null) throw new Error(`Remote server on ${port} exited early (${proc.exitCode}): ${out}`);
    try {
      const h = await fetch(`http://127.0.0.1:${port}/health`);
      if (h.ok) break;
    } catch {
      // Wait until listening.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  return { proc, dir, getOutput: () => out };
}

const server = await spawnRemote(MCP);
let expandedServer = null;
let replayServer = null;

let pass = 0, fail = 0;
const check = (name, cond, extra = "") => {
  cond ? pass++ : fail++;
  console.log(`${cond ? "PASS" : "FAIL"} ${name}${!cond && extra ? " :: " + extra : ""}`);
};
const j = async (r) => {
  const t = await r.text();
  try { return JSON.parse(t); } catch { return t; }
};

try {
  // 0. Fail-closed startup checks (including #6 HTTPS override enforcement)
  const emptyEmailRun = spawnSync("node", ["dist/index.js"], {
    cwd: PROJECT,
    env: {
      ...process.env,
      GOOGLE_HEALTH_MCP_TRANSPORT: "remote",
      PORT: "18089",
      GOOGLE_HEALTH_MCP_HOST: "127.0.0.1",
      GOOGLE_HEALTH_CLIENT_ID: CLIENT_ID,
      GOOGLE_HEALTH_CLIENT_SECRET: CLIENT_SECRET,
      MCP_TOKEN_SECRET: TOKEN_SECRET,
      MCP_ALLOWED_EMAILS: "",
      HOME: server.dir
    },
    encoding: "utf8",
    timeout: 5000
  });
  check("fail-closed startup when MCP_ALLOWED_EMAILS is empty", emptyEmailRun.status !== 0 && /MCP_ALLOWED_EMAILS/i.test(emptyEmailRun.stderr));

  const writeScopeRun = spawnSync("node", ["dist/index.js"], {
    cwd: PROJECT,
    env: {
      ...process.env,
      GOOGLE_HEALTH_MCP_TRANSPORT: "remote",
      PORT: "18089",
      GOOGLE_HEALTH_MCP_HOST: "127.0.0.1",
      GOOGLE_HEALTH_CLIENT_ID: CLIENT_ID,
      GOOGLE_HEALTH_CLIENT_SECRET: CLIENT_SECRET,
      MCP_TOKEN_SECRET: TOKEN_SECRET,
      MCP_ALLOWED_EMAILS: "alice@example.com",
      GOOGLE_HEALTH_SCOPES: "https://www.googleapis.com/auth/googlehealth.nutrition.writeonly",
      HOME: server.dir
    },
    encoding: "utf8",
    timeout: 5000
  });
  check("remote mode rejects writeonly scope in GOOGLE_HEALTH_SCOPES", writeScopeRun.status !== 0 && /read-only/i.test(writeScopeRun.stderr));

  // #6: http:// GOOGLE_OAUTH_TOKEN_URL_OVERRIDE rejected without explicit test flag
  const insecureOverrideRun = spawnSync("node", ["dist/index.js"], {
    cwd: PROJECT,
    env: {
      ...process.env,
      GOOGLE_HEALTH_MCP_TRANSPORT: "remote",
      PORT: "18089",
      GOOGLE_HEALTH_MCP_HOST: "127.0.0.1",
      GOOGLE_HEALTH_CLIENT_ID: CLIENT_ID,
      GOOGLE_HEALTH_CLIENT_SECRET: CLIENT_SECRET,
      MCP_TOKEN_SECRET: TOKEN_SECRET,
      MCP_ALLOWED_EMAILS: "alice@example.com",
      GOOGLE_OAUTH_TOKEN_URL_OVERRIDE: `http://127.0.0.1:${GOOGLE}/token`,
      HOME: server.dir
    },
    encoding: "utf8",
    timeout: 5000
  });
  check("[#6] rejects http:// GOOGLE_OAUTH_TOKEN_URL_OVERRIDE without test flag", insecureOverrideRun.status !== 0 && /https:\/\//i.test(insecureOverrideRun.stderr));

  // #6 unit checks: id_token & isEmailAllowed strictness
  check("[#6] emailFromIdToken rejects empty header/signature", emailFromIdToken(idToken({ email: "alice@example.com" }, "", ""), CLIENT_ID) === undefined);
  check("[#6] emailFromIdToken rejects double-@ email", emailFromIdToken(idToken({ email: "a@evil@example.com" }), CLIENT_ID) === undefined);
  check("[#6] isEmailAllowed rejects double-@ email even with @domain rule", isEmailAllowed("a@evil@example.com", ["@example.com"]) === false);
  check("[#6] emailFromIdToken rejects trailing whitespace email", emailFromIdToken(idToken({ email: "alice@example.com " }), CLIENT_ID) === undefined);
  check("[#6] emailFromIdToken rejects huge/non-finite exp", emailFromIdToken(idToken({ email: "alice@example.com", exp: 1e308 }), CLIENT_ID) === undefined);

  // #5 unit check: resolveRemoteActiveScopeFamilies fails closed
  check("[#5] resolveRemoteActiveScopeFamilies fails closed on empty/non-health scope", resolveRemoteActiveScopeFamilies(MINIMAL_SCOPES, "openid email").size === 0);
  check("[#5] resolveRemoteActiveScopeFamilies fails closed on mixed writeonly scope", resolveRemoteActiveScopeFamilies(MINIMAL_SCOPES, `${MINIMAL_SCOPES[0]} https://www.googleapis.com/auth/googlehealth.nutrition.writeonly`).size === 0);

  // #3 unit checks: http-retry & redaction.ts percent-encoded secrets / emails / OAuth code / biometrics
  const retryLogs = [];
  await fetchWithRetry("https://health.googleapis.com/v4/test", {}, {
    sleep: async () => {},
    logger: (m) => retryLogs.push(m),
    fetchImpl: async () => { throw new Error("fail alice@example.com users/987654321\nINJECTED " + "X".repeat(300)); }
  }).catch(() => {});
  check(
    "[#3] fetchWithRetry scrubs email, users/<id>, newlines, and truncates long errors",
    retryLogs.length === 2 &&
      !retryLogs[0].includes("alice@example.com") &&
      !retryLogs[0].includes("users/987654321") &&
      !retryLogs[0].includes("\n") &&
      retryLogs[0].length <= 320,
    retryLogs[0]
  );
  const sanitizedPct = sanitizeServerLog(
    "refresh_token=1%2F%2Fsecret-refresh-val&client_secret=abc%2Bdef user=owner%40example.test code=4/0AX4XfWhFakeAuthCode1234 resting_heart_rate=54"
  );
  check(
    "[#3] sanitizeServerLog scrubs URL-encoded tokens/emails, OAuth code, and biometric metrics",
    !sanitizedPct.includes("secret-refresh-val") &&
      !sanitizedPct.includes("abc+def") &&
      !sanitizedPct.includes("owner@example.test") &&
      !sanitizedPct.includes("FakeAuthCode1234") &&
      !sanitizedPct.includes("=54"),
    sanitizedPct
  );

  // #7: GET / escapes X-Forwarded-Proto & rejects malformed Host
  const rootRes = await fetch(`${BASE}/`, {
    headers: { "x-forwarded-proto": "https://<script>alert(1)</script>" }
  });
  const rootHtml = await rootRes.text();
  check("[#7] GET / never reflects unescaped script tags from X-Forwarded-Proto", rootRes.status === 200 && !rootHtml.includes("<script>"));

  // #1: Express error middleware returns JSON (not HTML) and never logs raw malformed body prefix
  for (const [label, path, badBody] of [
    ["/token", "/token", "GOCSPX-MalformedLeak999"],
    ["/register", "/register", "ya29.MalformedLeak999"]
  ]) {
    const rBad = await fetch(`${BASE}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: badBody
    });
    const ct = rBad.headers.get("content-type") ?? "";
    const parsed = await j(rBad);
    check(`[#1] malformed JSON on ${label} returns 400 JSON`, rBad.status === 400 && ct.includes("application/json") && parsed.error === "invalid_request", `${rBad.status} ${ct}`);
  }

  // 1. Unauthenticated MCP call -> 401 with RFC 9728 /mcp resource_metadata + minimal scopes
  let r = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://evil.example" },
    body: "{}"
  });
  check("401 without token", r.status === 401);
  const wwwAuth = r.headers.get("www-authenticate") ?? "";
  check("WWW-Authenticate points to /mcp resource metadata + minimal scopes", wwwAuth.includes(`${BASE}/.well-known/oauth-protected-resource/mcp`) && wwwAuth.includes("googlehealth.sleep.readonly") && !wwwAuth.includes("activity_and_fitness"));
  check("CORS does not reflect untrusted Origin", r.headers.get("access-control-allow-origin") === null);

  // 2. Discovery endpoints
  for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
    const prm = await j(await fetch(`${BASE}${path}`));
    check(`protected resource metadata (${path})`, prm.resource === `${BASE}/mcp` && prm.authorization_servers[0] === BASE && prm.scopes_supported.length === 2);
  }
  for (const path of [
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-authorization-server/mcp",
    "/.well-known/openid-configuration",
    "/.well-known/openid-configuration/mcp"
  ]) {
    const asm = await j(await fetch(`${BASE}${path}`));
    check(`authorization server metadata (${path})`, asm.token_endpoint === `${BASE}/token` && asm.code_challenge_methods_supported.includes("S256"));
  }

  // 3. DCR allowlist + #9 strictness
  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: GEMINI_REDIRECT_URIS, client_name: "Gemini Web Custom App" })
  });
  const reg = await j(r);
  check("DCR accepts all 6 googleusercontent + vertexaisearch redirect URIs", r.status === 201 && reg.client_id?.startsWith("client.") && reg.redirect_uris?.length === 7);

  // #9: mixed-type redirect_uris array rejected
  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [GEMINI_REDIRECT_URIS[0], 123, { bad: true }] })
  });
  check("[#9] DCR rejects mixed non-string redirect_uris array", r.status === 400);

  for (const rejected of [
    "https://gemini.google.com/callback",
    "https://evil.example/cb",
    "https://oauth-redirect.googleusercontent.com/other/x",
    "https://oauth-redirect.googleusercontent.com/r/",
    "https://oauth-redirect.googleusercontent.com/r/x#frag",
    "https://oauth-redirect.googleusercontent.com/r/app?next=https://evil.example",
    "https://vertexaisearch.cloud.google.com/oauth-redirect?extra=1",
    "https://oauth-redirect.googleusercontent.com/r/%252e%252e/admin",
    "https://oauth-redirect.googleusercontent.com/r/%00foo",
    "https://oauth-redirect.googleusercontent.com/r/%20",
    "http://localhost:3000/cb",
    "http://evil.com/cb"
  ]) {
    const rr = await fetch(`${BASE}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [rejected] })
    });
    check(`DCR rejects disallowed redirect_uri (${rejected})`, rr.status === 400, `status=${rr.status}`);
  }

  // Confidential DCR
  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [GEMINI_REDIRECT_URIS[0]], token_endpoint_auth_method: "client_secret_basic" })
  });
  const basicReg = await j(r);
  check("DCR supports client_secret_basic", r.status === 201 && typeof basicReg.client_secret === "string");

  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [GEMINI_REDIRECT_URIS[1]], token_endpoint_auth_method: "client_secret_post" })
  });
  const postReg = await j(r);
  check("DCR supports client_secret_post", r.status === 201 && typeof postReg.client_secret === "string");

  // 4. Authorize -> minimal scopes, NO include_granted_scopes (#5), RFC 8707 resource (#10)
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const chosenRedirect = GEMINI_REDIRECT_URIS[0];
  const authQs = new URLSearchParams({
    client_id: reg.client_id,
    redirect_uri: chosenRedirect,
    response_type: "code",
    code_challenge: challenge,
    code_challenge_method: "S256",
    resource: `${BASE}/mcp`,
    state: "xyz"
  });
  r = await fetch(`${BASE}/authorize?${authQs}`, { redirect: "manual" });
  const gUrl = new URL(r.headers.get("location"));
  const requestedScopes = gUrl.searchParams.get("scope").split(" ");
  check("authorize redirects to Google", r.status === 302 && gUrl.host === "accounts.google.com");
  check("[#5] authorize does NOT send include_granted_scopes", gUrl.searchParams.get("include_granted_scopes") === null);
  check("Google redirect_uri is our callback", gUrl.searchParams.get("redirect_uri") === `${BASE}/oauth/callback`);
  check(
    "authorize requests ONLY openid email + sleep.readonly + health_metrics_and_measurements.readonly",
    requestedScopes.length === 4 &&
      requestedScopes.includes("openid") &&
      requestedScopes.includes("email") &&
      requestedScopes.includes("https://www.googleapis.com/auth/googlehealth.sleep.readonly") &&
      requestedScopes.includes("https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly")
  );

  // #10: resource with ?query or #frag rejected on /authorize
  for (const badRes of ["https://other.example/mcp", `${BASE}/mcp?foo=bar`, `${BASE}/mcp#frag`, `${BASE}/mcp?foo=bar#frag`]) {
    const ar = await fetch(`${BASE}/authorize?${new URLSearchParams({ ...Object.fromEntries(authQs), resource: badRes })}`, { redirect: "manual" });
    check(`[#10] authorize rejects invalid resource (${badRes})`, ar.status === 302 && new URL(ar.headers.get("location")).searchParams.get("error") === "invalid_target");
  }

  r = await fetch(`${BASE}/authorize?${new URLSearchParams({ ...Object.fromEntries(authQs), redirect_uri: "https://attacker.example/cb" })}`, { redirect: "manual" });
  check("authorize rejects unregistered redirect_uri", r.status === 400);

  // 5. Callback checks (#5 & #6) + upstream 500
  const gState = gUrl.searchParams.get("state");
  r = await fetch(`${BASE}/oauth/callback?code=upstream_500&state=${encodeURIComponent(gState)}`, { redirect: "manual" });
  check("upstream token 500 returns redirect error", r.status === 302 && new URL(r.headers.get("location")).searchParams.get("error") === "server_error");

  r = await fetch(`${BASE}/oauth/callback?code=good&state=${encodeURIComponent(gState)}`, { redirect: "manual" });
  const back = new URL(r.headers.get("location"));
  check("callback redirects to Gemini redirect_uri with code + state", back.origin === "https://oauth-redirect.googleusercontent.com" && back.searchParams.get("state") === "xyz" && back.searchParams.get("code")?.startsWith("code."));
  const code = back.searchParams.get("code");

  for (const [caseName, badCode] of [
    ["blocks email outside MCP_ALLOWED_EMAILS", "blocked"],
    ["rejects email_verified=false", "unverified_false"],
    ["rejects missing email_verified", "unverified_missing"],
    ["rejects wrong id_token aud", "wrong_aud"],
    ["rejects wrong id_token iss", "wrong_iss"],
    ["[#6] rejects alg:none id_token", "alg_none"],
    ["rejects grant with no read-only health scope", "no_health_scope"],
    ["[#5] rejects grant with omitted scope", "empty_scope"],
    ["[#5] rejects grant with mixed *.writeonly scope", "mixed_writeonly"],
    ["[#5] rejects grant with non-.readonly health scope", "non_readonly"]
  ]) {
    r = await fetch(`${BASE}/oauth/callback?code=${badCode}&state=${encodeURIComponent(gState)}`, { redirect: "manual" });
    const bodyText = await r.text();
    check(caseName, r.status === 403 && !bodyText.includes("eve@evil.com"), `status=${r.status}`);
  }

  // 6. Token exchange (#2 JSON type confusion, #10 resource inheritance & query/frag rejection, #11 Basic mismatch & expires_in clamp)
  const tokenReq = (baseUrl, params, headers = {}) =>
    fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(params).toString()
    });

  // #2: JSON type confusion on POST /token
  r = await fetch(`${BASE}/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ grant_type: "authorization_code", client_id: postReg.client_id, client_secret: 12345 })
  });
  check("[#2] POST /token rejects non-string client_secret with 401 JSON (no 500)", r.status === 401 && (r.headers.get("content-type") ?? "").includes("application/json"));

  r = await fetch(`${BASE}/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ grant_type: "authorization_code", client_id: reg.client_id, redirect_uri: chosenRedirect, code, code_verifier: { bad: true } })
  });
  check("[#2] POST /token rejects non-string code_verifier with 400 JSON (no 500)", r.status === 400 && (r.headers.get("content-type") ?? "").includes("application/json"));

  // #11: Basic header client_id conflicting with body.client_id
  r = await tokenReq(
    BASE,
    { grant_type: "authorization_code", client_id: basicReg.client_id, code },
    { authorization: `Basic ${Buffer.from(`wrong-client:${encodeURIComponent(basicReg.client_secret)}`).toString("base64")}` }
  );
  check("[#11] POST /token rejects conflicting Basic header client_id vs body.client_id", r.status === 400);

  r = await tokenReq(BASE, { grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: chosenRedirect });
  check("token rejects omitted client_id", r.status === 400);

  r = await tokenReq(BASE, { grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id });
  check("token rejects omitted redirect_uri when sent to /authorize", r.status === 400);

  for (const badRes of ["https://other.example/mcp", `${BASE}/mcp?foo=bar`, `${BASE}/mcp#frag`]) {
    r = await tokenReq(BASE, { grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: chosenRedirect, resource: badRes });
    check(`[#10] token rejects invalid resource (${badRes})`, r.status === 400);
  }

  r = await tokenReq(BASE, { grant_type: "authorization_code", code, code_verifier: "wrong-verifier-with-sufficient-length-1234567890", client_id: reg.client_id, redirect_uri: chosenRedirect });
  check("token rejects bad PKCE verifier", r.status === 400);

  // #10: Omitting resource on /token succeeds (Gemini compatibility) and inherits code.resource
  r = await tokenReq(BASE, { grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: chosenRedirect });
  const tok = await j(r);
  check("[#10] token exchange succeeds when resource omitted (inherits code.resource)", r.status === 200 && tok.access_token?.startsWith("access.") && tok.refresh_token?.startsWith("refresh.") && tok.expires_in > 3000, JSON.stringify(tok));
  check("Google tokens are not exposed", !JSON.stringify(tok).includes(GOOGLE_AT) && !JSON.stringify(tok).includes(GOOGLE_RT));

  r = await tokenReq(BASE, { grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: chosenRedirect });
  check("code cannot be reused", r.status === 400);

  // #11: expires_in=1e308 clamped to <= 86400
  const hugeCb = await fetch(`${BASE}/oauth/callback?code=huge_expires&state=${encodeURIComponent(gState)}`, { redirect: "manual" });
  const hugeCode = new URL(hugeCb.headers.get("location")).searchParams.get("code");
  const hugeTok = await j(await tokenReq(BASE, { grant_type: "authorization_code", code: hugeCode, code_verifier: verifier, client_id: reg.client_id, redirect_uri: chosenRedirect, resource: `${BASE}/mcp` }));
  check("[#11] huge upstream expires_in=1e308 clamped to <= 86400", typeof hugeTok.expires_in === "number" && hugeTok.expires_in <= 86400 && hugeTok.expires_in >= 60, String(hugeTok.expires_in));

  // Confidential DCR token auth checks
  for (const [label, cReg, useBasic] of [
    ["client_secret_basic", basicReg, true],
    ["client_secret_post", postReg, false]
  ]) {
    const cVerifier = randomBytes(32).toString("base64url");
    const cChallenge = createHash("sha256").update(cVerifier).digest("base64url");
    const cRedirect = cReg.redirect_uris[0];
    const cAuth = await fetch(`${BASE}/authorize?${new URLSearchParams({
      client_id: cReg.client_id,
      redirect_uri: cRedirect,
      response_type: "code",
      code_challenge: cChallenge,
      code_challenge_method: "S256"
    })}`, { redirect: "manual" });
    const cState = new URL(cAuth.headers.get("location")).searchParams.get("state");
    const cCb = await fetch(`${BASE}/oauth/callback?code=good&state=${encodeURIComponent(cState)}`, { redirect: "manual" });
    const cCode = new URL(cCb.headers.get("location")).searchParams.get("code");

    const badSecretRes = useBasic
      ? await tokenReq(
          BASE,
          { grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, redirect_uri: cRedirect },
          { authorization: `Basic ${Buffer.from(`${encodeURIComponent(cReg.client_id)}:wrong`).toString("base64")}` }
        )
      : await tokenReq(BASE, { grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, client_id: cReg.client_id, client_secret: "wrong", redirect_uri: cRedirect });
    check(`${label} rejects wrong client_secret`, badSecretRes.status === 401);

    const okSecretRes = useBasic
      ? await tokenReq(
          BASE,
          { grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, redirect_uri: cRedirect },
          { authorization: `Basic ${Buffer.from(`${encodeURIComponent(cReg.client_id)}:${encodeURIComponent(cReg.client_secret)}`).toString("base64")}` }
        )
      : await tokenReq(BASE, { grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, client_id: cReg.client_id, client_secret: cReg.client_secret, redirect_uri: cRedirect });
    check(`${label} succeeds with valid client_secret`, okSecretRes.status === 200);
  }

  // 7. MCP strict Read-Only, #1 malformed JSON on /mcp, #12 unknown data_type fail-closed
  const mcp = (baseUrl, token, body, accept = "application/json, text/event-stream") =>
    fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept, authorization: `Bearer ${token}` },
      body: JSON.stringify(body)
    });

  // #1 malformed JSON on authenticated /mcp returns 400 JSON-RPC error
  const mcpMalformed = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${tok.access_token}` },
    body: "1//MalformedMcpLeak999"
  });
  const mcpMalformedJson = await j(mcpMalformed);
  check("[#1] malformed JSON on /mcp returns 400 JSON-RPC Parse error", mcpMalformed.status === 400 && mcpMalformedJson.error?.code === -32700);

  r = await mcp(BASE, tok.access_token, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "e2e", version: "1" } } }, "application/json");
  const init = await j(r);
  check("MCP initialize succeeds with Accept: application/json alone", r.status === 200 && init.result?.serverInfo?.name);

  r = await mcp(BASE, tok.access_token, { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
  const list = await j(r);
  const tools = list.result?.tools ?? [];
  const names = tools.map((t) => t.name);
  const forbiddenTools = [
    "google_health_revoke_access",
    "google_health_quickstart",
    "google_health_demo",
    "google_health_agent_manifest",
    "google_health_get_profile",
    "google_health_get_identity",
    "google_health_get_settings",
    "google_health_exchange_code",
    "google_health_profile_update",
    "google_health_connection_status"
  ];
  check(`tools/list exposes strictly read-only in-scope tools (${names.length})`, names.includes("google_health_daily_summary") && forbiddenTools.every((f) => !names.includes(f)));
  check("all exposed remote tools have readOnlyHint=true and destructiveHint!=true", tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint !== true));

  for (const blockedTool of ["google_health_revoke_access", "google_health_get_profile"]) {
    const resCall = await j(await mcp(BASE, tok.access_token, { jsonrpc: "2.0", id: 20, method: "tools/call", params: { name: blockedTool, arguments: { explicit_user_intent: true } } }));
    check(`direct tools/call rejects hidden tool (${blockedTool})`, Boolean(resCall.error || resCall.result?.isError));
  }

  const catalogRes = await j(await mcp(BASE, tok.access_token, { jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "google_health_list_data_types", arguments: { response_format: "json" } } }));
  const catalogTypes = catalogRes.result?.structuredContent?.data_types ?? [];
  const catalogScopes = new Set(catalogTypes.map((d) => d.scope));
  check("list_data_types filters to sleep + health_metrics_and_measurements only", catalogTypes.length > 0 && [...catalogScopes].every((s) => s === "sleep" || s === "health_metrics_and_measurements"));

  // Out-of-scope + #12 unknown data_type fail closed with 0 upstream calls
  const countBeforeDenied = seenHealthPaths.length;
  for (const deniedType of ["steps", "nutrition-log", "unknown-future-type"]) {
    const deniedRes = await j(await mcp(BASE, tok.access_token, {
      jsonrpc: "2.0",
      id: 22,
      method: "tools/call",
      params: { name: "google_health_list_data_points", arguments: { data_type: deniedType, response_format: "json" } }
    }));
    check(`list_data_points blocks disallowed/unknown data_type (${deniedType})`, JSON.stringify(deniedRes).includes("SCOPE_NOT_GRANTED"));
  }
  check("[#12] blocked out-of-scope & unknown data_types make 0 upstream Google Health calls", seenHealthPaths.length === countBeforeDenied);

  // Daily & weekly summaries
  seenHealthPaths.length = 0;
  const dailyRes = await j(await mcp(BASE, tok.access_token, {
    jsonrpc: "2.0",
    id: 23,
    method: "tools/call",
    params: { name: "google_health_daily_summary", arguments: { date: "2026-08-02", timezone: "Asia/Tokyo", response_format: "json" } }
  }));
  const sc = dailyRes.result?.structuredContent?.scorecard ?? {};
  check(
    "daily_summary returns all 5 Fitbit Air metrics (sleep, HRV, RHR, skin temp, SpO2)",
    sc.sleep_minutes === 438 &&
      sc.hrv_rmssd === 51.4 &&
      sc.resting_heart_rate === 54 &&
      sc.sleep_temperature_delta_c === -0.2 &&
      sc.oxygen_saturation_pct === 97.5
  );
  check("daily_summary makes 0 activity_and_fitness API calls under minimal scopes", seenHealthPaths.filter((u) => /\/(steps|distance|total-calories|active-zone-minutes)\//.test(u)).length === 0);

  seenHealthPaths.length = 0;
  const weeklyRes = await j(await mcp(BASE, tok.access_token, {
    jsonrpc: "2.0",
    id: 24,
    method: "tools/call",
    params: { name: "google_health_weekly_summary", arguments: { days: 7, compare_days: 0, timezone: "Asia/Tokyo", response_format: "json" } }
  }));
  const wk = weeklyRes.result?.structuredContent?.scorecard?.current ?? {};
  check(
    "weekly_summary aggregates SpO2 & sleep temp with 0 activity_and_fitness calls",
    wk.avg_oxygen_saturation_pct === 97.5 &&
      wk.avg_sleep_temperature_delta_c === -0.2 &&
      seenHealthPaths.filter((u) => /\/(steps|distance|total-calories|active-zone-minutes)\//.test(u)).length === 0
  );

  // raw privacy clamp
  const rawAttempt = await j(await mcp(BASE, tok.access_token, {
    jsonrpc: "2.0",
    id: 25,
    method: "tools/call",
    params: { name: "google_health_reconcile_data_points", arguments: { data_type: "sleep", privacy_mode: "raw", explicit_user_intent: true, response_format: "json" } }
  }));
  check("remote mode clamps privacy_mode=raw to structured and strips GPS", rawAttempt.result?.structuredContent?.privacy_mode === "structured" && !JSON.stringify(rawAttempt).includes("35.681236"));
  check("tool call uses this user's Google token", seenAuth.at(-1) === `Bearer ${GOOGLE_AT}`);

  // Upstream 500 log sanitizer probe
  await mcp(BASE, tok.access_token, {
    jsonrpc: "2.0",
    id: 26,
    method: "tools/call",
    params: { name: "google_health_list_data_points", arguments: { data_type: "blood-glucose", response_format: "json" } }
  });

  r = await mcp(BASE, tok.access_token.slice(0, -4) + "AAAA", { jsonrpc: "2.0", id: 27, method: "tools/list", params: {} });
  check("tampered token rejected", r.status === 401);

  // 8. Refresh (#5 reject no_health & writeonly on refresh)
  refreshScopeMode = "no_health";
  r = await tokenReq(BASE, { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: reg.client_id });
  check("[#5] refresh rejects response with scope='openid email'", r.status === 400);

  refreshScopeMode = "writeonly";
  r = await tokenReq(BASE, { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: reg.client_id });
  check("[#5] refresh rejects response with *.writeonly scope", r.status === 400);

  refreshScopeMode = "inherit";
  r = await tokenReq(BASE, { grant_type: "refresh_token", refresh_token: tok.refresh_token });
  check("refresh rejects omitted client_id", r.status === 400);

  r = await tokenReq(BASE, { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: reg.client_id });
  const tok2 = await j(r);
  check("refresh succeeds when Google omits unchanged scope", r.status === 200 && tok2.access_token && tok2.refresh_token);
  await mcp(BASE, tok2.access_token, { jsonrpc: "2.0", id: 28, method: "tools/call", params: { name: "google_health_reconcile_data_points", arguments: { data_type: "sleep", response_format: "json" } } });
  check("refreshed token reaches Google", seenAuth.at(-1) === `Bearer ${GOOGLE_AT}-refreshed-1`);
  r = await tokenReq(BASE, { grant_type: "refresh_token", refresh_token: tok.access_token, client_id: reg.client_id });
  check("access token cannot be used as refresh token", r.status === 400);

  // 9. #4 Fail-closed usedCodes (256 redemptions -> code #0 still rejected 400, 257th live code rejected 429)
  replayServer = await spawnRemote(MCP_REPLAY);
  const rpReg = await j(await fetch(`${BASE_REPLAY}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [GEMINI_REDIRECT_URIS[0]] })
  }));
  const rpVerifier = randomBytes(32).toString("base64url");
  const rpChallenge = createHash("sha256").update(rpVerifier).digest("base64url");
  const rpAuth = await fetch(`${BASE_REPLAY}/authorize?${new URLSearchParams({
    client_id: rpReg.client_id,
    redirect_uri: GEMINI_REDIRECT_URIS[0],
    response_type: "code",
    code_challenge: rpChallenge,
    code_challenge_method: "S256"
  })}`, { redirect: "manual" });
  const rpState = new URL(rpAuth.headers.get("location")).searchParams.get("state");
  const rpCodes = [];
  for (let i = 0; i < 257; i++) {
    const cb = await fetch(`${BASE_REPLAY}/oauth/callback?code=good&state=${encodeURIComponent(rpState)}`, { redirect: "manual" });
    rpCodes.push(new URL(cb.headers.get("location")).searchParams.get("code"));
  }
  let first256Ok = true;
  for (let i = 0; i < 256; i++) {
    const tr = await tokenReq(BASE_REPLAY, {
      grant_type: "authorization_code",
      code: rpCodes[i],
      code_verifier: rpVerifier,
      client_id: rpReg.client_id,
      redirect_uri: GEMINI_REDIRECT_URIS[0]
    });
    if (tr.status !== 200) first256Ok = false;
  }
  const replayFirst = await tokenReq(BASE_REPLAY, {
    grant_type: "authorization_code",
    code: rpCodes[0],
    code_verifier: rpVerifier,
    client_id: rpReg.client_id,
    redirect_uri: GEMINI_REDIRECT_URIS[0]
  });
  const overflow257 = await tokenReq(BASE_REPLAY, {
    grant_type: "authorization_code",
    code: rpCodes[256],
    code_verifier: rpVerifier,
    client_id: rpReg.client_id,
    redirect_uri: GEMINI_REDIRECT_URIS[0]
  });
  check(
    "[#4] usedCodes never evicts unexpired jti (code #0 replay=400) and fails closed at cap (257th=429)",
    first256Ok && replayFirst.status === 400 && overflow257.status === 429,
    `first256Ok=${first256Ok} replayFirst=${replayFirst.status} overflow257=${overflow257.status}`
  );

  // 10. Dynamic scope expansion via GOOGLE_HEALTH_SCOPES
  expandedServer = await spawnRemote(MCP_EXPANDED, {
    GOOGLE_HEALTH_SCOPES: EXPANDED_SCOPES.join(",")
  });
  const eReg = await j(await fetch(`${BASE_EXPANDED}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [GEMINI_REDIRECT_URIS[0]] })
  }));
  const eVerifier = randomBytes(32).toString("base64url");
  const eChallenge = createHash("sha256").update(eVerifier).digest("base64url");
  const eAuth = await fetch(`${BASE_EXPANDED}/authorize?${new URLSearchParams({
    client_id: eReg.client_id,
    redirect_uri: GEMINI_REDIRECT_URIS[0],
    response_type: "code",
    code_challenge: eChallenge,
    code_challenge_method: "S256"
  })}`, { redirect: "manual" });
  const eState = new URL(eAuth.headers.get("location")).searchParams.get("state");
  const eCb = await fetch(`${BASE_EXPANDED}/oauth/callback?code=expanded&state=${encodeURIComponent(eState)}`, { redirect: "manual" });
  const eCode = new URL(eCb.headers.get("location")).searchParams.get("code");
  const eTok = await j(await tokenReq(BASE_EXPANDED, {
    grant_type: "authorization_code",
    code: eCode,
    code_verifier: eVerifier,
    client_id: eReg.client_id,
    redirect_uri: GEMINI_REDIRECT_URIS[0]
  }));
  const eList = await j(await mcp(BASE_EXPANDED, eTok.access_token, { jsonrpc: "2.0", id: 30, method: "tools/list", params: {} }));
  const eNames = (eList.result?.tools ?? []).map((t) => t.name);
  check("GOOGLE_HEALTH_SCOPES adding profile.readonly re-enables google_health_get_profile", eNames.includes("google_health_get_profile") && !eNames.includes("google_health_revoke_access"));
  const eProfile = await j(await mcp(BASE_EXPANDED, eTok.access_token, { jsonrpc: "2.0", id: 31, method: "tools/call", params: { name: "google_health_get_profile", arguments: { response_format: "json" } } }));
  check("re-enabled google_health_get_profile returns profile data", JSON.stringify(eProfile).includes("Asia/Tokyo"));

  // 11. #8 deploy-cloudrun.sh regression checks (syntax, empty-latest prune guard, bucket location check, no swallowed digest delete)
  const deployScript = readFileSync(join(PROJECT, "deploy-cloudrun.sh"), "utf8");
  const syntaxRun = spawnSync("bash", ["-n", join(PROJECT, "deploy-cloudrun.sh")], { encoding: "utf8" });
  check("[#8] deploy-cloudrun.sh passes bash -n", syntaxRun.status === 0, syntaxRun.stderr);

  const pruneSim = spawnSync("bash", ["-c", `
    destroyed=()
    gcloud() {
      if [[ "$*" == *"--limit=1"* ]]; then echo ""; return 0; fi
      if [[ "$*" == *"versions list"* ]]; then printf "1\\n2\\n"; return 0; fi
      if [[ "$*" == *"versions destroy"* ]]; then destroyed+=("$4"); return 0; fi
    }
    eval "$(sed -n '/^prune_secret_versions()/,/^}/p' "${join(PROJECT, "deploy-cloudrun.sh")}")"
    prune_secret_versions mcp-token-secret
    echo "DESTROYED=\${#destroyed[@]}"
  `], { encoding: "utf8" });
  check("[#8] prune_secret_versions destroys 0 versions when latest lookup returns empty", pruneSim.status === 0 && pruneSim.stdout.trim() === "DESTROYED=0", pruneSim.stdout + pruneSim.stderr);

  const bucketLocSim = spawnSync("bash", ["-c", `
    PROJECT_ID=demo-proj
    REGION=us-central1
    gcloud() {
      if [[ "$*" == *"buckets describe"*"--format=value(location)"* ]]; then echo "US"; return 0; fi
      if [[ "$*" == *"buckets describe"* ]]; then return 0; fi
      return 0
    }
    eval "$(sed -n '/^ensure_cloudbuild_bucket_in_region()/,/^}/p' "${join(PROJECT, "deploy-cloudrun.sh")}")"
    ensure_cloudbuild_bucket_in_region
  `], { encoding: "utf8" });
  check("[#8] ensure_cloudbuild_bucket_in_region fails closed if bucket is multi-region US instead of us-central1", bucketLocSim.status !== 0 && /location 'us'/i.test(bucketLocSim.stderr), bucketLocSim.stderr);
  check("[#8] deploy-cloudrun.sh does not swallow Artifact Registry digest deletion errors", !/docker images delete[^\n]*\|\|\s*true/.test(deployScript));

  // 12. Automated zero-log-leakage scan across ALL captured server stdout + stderr (including #1 & #2)
  await new Promise((resolve) => setTimeout(resolve, 150));
  const combinedLogs = `${server.getOutput()}\n${expandedServer.getOutput()}\n${replayServer.getOutput()}`;
  const leakPatterns = [
    ["Google access token", GOOGLE_AT],
    ["Google refresh token", GOOGLE_RT],
    ["Google client secret", CLIENT_SECRET],
    ["MCP token secret", TOKEN_SECRET],
    ["Blocked email", "eve@evil.com"],
    ["Allowed email", "alice@example.com"],
    ["Biometric sentinel", BIOMETRIC_SENTINEL],
    ["Sealed access token", tok.access_token],
    ["Sealed refresh token", tok.refresh_token],
    ["[#1] Malformed GOCSPX prefix", "GOCSPX-"],
    ["[#1] Malformed body sentinel", "MalformedLeak999"],
    ["[#1] Malformed MCP sentinel", "MalformedMcpLeak999"],
    ["[#1/#2] Uncaught TypeError stack", "TypeError [ERR_INVALID_ARG_TYPE]"],
    ["[#1] Raw body-parser SyntaxError", "is not valid JSON"]
  ];
  for (const [label, needle] of leakPatterns) {
    check(`zero log leakage: ${label}`, !combinedLogs.includes(needle), `found ${label} in logs`);
  }
} catch (e) {
  fail++;
  console.log("ERROR", e);
} finally {
  server.proc.kill();
  rmSync(server.dir, { recursive: true, force: true });
  if (expandedServer) {
    expandedServer.proc.kill();
    rmSync(expandedServer.dir, { recursive: true, force: true });
  }
  if (replayServer) {
    replayServer.proc.kill();
    rmSync(replayServer.dir, { recursive: true, force: true });
  }
  google.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) {
    console.log("server log:\n" + server.getOutput());
    process.exitCode = 1;
  }
}
