// End-to-end test of the remote (Cloud Run) transport: OAuth 2.1 discovery, Gemini DCR
// allowlist, fail-closed email enforcement, id_token claim checks, confidential & public DCR,
// PKCE, token issue/refresh, and Streamable HTTP MCP calls against a mock Google.
// Run after `npm run build`: node scripts/remote-oauth-test.mjs
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const PROJECT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MCP = 18080, GOOGLE = 18099;
const BASE = `http://127.0.0.1:${MCP}`;
const CLIENT_ID = "test-client.apps.googleusercontent.com";
const CLIENT_SECRET = "test-secret";
let refreshCount = 0;
const seenAuth = [];

const GEMINI_REDIRECT_URIS = [
  "https://oauth-redirect.googleusercontent.com/r/gemini-prod",
  "https://oauth-redirect.googleusercontent.com/a/gemini-prod",
  "https://oauth-redirect-sandbox.googleusercontent.com/r/gemini-sandbox",
  "https://oauth-redirect-sandbox.googleusercontent.com/a/gemini-sandbox",
  "https://oauth-redirect-test.googleusercontent.com/r/gemini-test",
  "https://oauth-redirect-test.googleusercontent.com/a/gemini-test",
  "https://vertexaisearch.cloud.google.com/oauth-redirect"
];

const idToken = (claims) => {
  const payload = {
    iss: "https://accounts.google.com",
    aud: CLIENT_ID,
    exp: Math.floor(Date.now() / 1000) + 3600,
    email_verified: true,
    ...claims
  };
  return ["e30", Buffer.from(JSON.stringify(payload)).toString("base64url"), "sig"].join(".");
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
        const baseScope = [
          "openid",
          "email",
          "https://www.googleapis.com/auth/googlehealth.sleep.readonly",
          "https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly",
          "https://www.googleapis.com/auth/googlehealth.profile.readonly"
        ].join(" ");
        if (code === "blocked") {
          return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: baseScope, id_token: idToken({ email: "eve@evil.com" }) }));
        }
        if (code === "unverified_false") {
          return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: baseScope, id_token: idToken({ email: "alice@example.com", email_verified: false }) }));
        }
        if (code === "unverified_missing") {
          const payload = { iss: "https://accounts.google.com", aud: CLIENT_ID, exp: Math.floor(Date.now() / 1000) + 3600, email: "alice@example.com" };
          const tok = ["e30", Buffer.from(JSON.stringify(payload)).toString("base64url"), "sig"].join(".");
          return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: baseScope, id_token: tok }));
        }
        if (code === "wrong_aud") {
          return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: baseScope, id_token: idToken({ email: "alice@example.com", aud: "other-client.apps.googleusercontent.com" }) }));
        }
        if (code === "wrong_iss") {
          return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: baseScope, id_token: idToken({ email: "alice@example.com", iss: "https://evil.example" }) }));
        }
        if (code === "no_health_scope") {
          return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: "openid email", id_token: idToken({ email: "alice@example.com" }) }));
        }
        return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: baseScope, id_token: idToken({ email: "alice@example.com" }) }));
      }
      if (p.get("grant_type") === "refresh_token" && p.get("refresh_token") === "g-rt-1") {
        refreshCount++;
        return res.end(JSON.stringify({ access_token: `g-at-refreshed-${refreshCount}`, expires_in: 3599 }));
      }
      res.statusCode = 400;
      return res.end(JSON.stringify({ error: "invalid_grant" }));
    }
    if (req.url.startsWith("/v4/users/me/profile")) {
      seenAuth.push(req.headers.authorization);
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ name: "users/me/profile", age: 30 }));
    }
    res.statusCode = 404;
    res.end();
  });
}).listen(GOOGLE);

const homeDir = mkdtempSync(join(tmpdir(), "ghmcp-"));
const child = spawn("node", ["dist/index.js"], {
  cwd: PROJECT,
  env: {
    ...process.env,
    GOOGLE_HEALTH_MCP_TRANSPORT: "remote",
    PORT: String(MCP),
    GOOGLE_HEALTH_MCP_HOST: "127.0.0.1",
    GOOGLE_HEALTH_CLIENT_ID: CLIENT_ID,
    GOOGLE_HEALTH_CLIENT_SECRET: CLIENT_SECRET,
    MCP_TOKEN_SECRET: "x".repeat(48),
    MCP_ALLOWED_EMAILS: "alice@example.com",
    GOOGLE_OAUTH_TOKEN_URL_OVERRIDE: `http://127.0.0.1:${GOOGLE}/token`,
    GOOGLE_HEALTH_API_BASE_URL: `http://127.0.0.1:${GOOGLE}`,
    HOME: homeDir
  },
  stdio: ["ignore", "inherit", "pipe"]
});

let log = "";
child.stderr.on("data", (d) => (log += d));
for (let i = 0; i < 80; i++) {
  if (child.exitCode !== null) throw new Error(`Remote server exited early with code ${child.exitCode}: ${log}`);
  try {
    const h = await fetch(`${BASE}/health`);
    if (h.ok) break;
  } catch {
    // Wait until listening.
  }
  await new Promise((r) => setTimeout(r, 100));
}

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
  // 0. Fail-closed startup when MCP_ALLOWED_EMAILS is empty
  const emptyEmailRun = spawnSync("node", ["dist/index.js"], {
    cwd: PROJECT,
    env: {
      ...process.env,
      GOOGLE_HEALTH_MCP_TRANSPORT: "remote",
      PORT: "18089",
      GOOGLE_HEALTH_MCP_HOST: "127.0.0.1",
      GOOGLE_HEALTH_CLIENT_ID: CLIENT_ID,
      GOOGLE_HEALTH_CLIENT_SECRET: CLIENT_SECRET,
      MCP_TOKEN_SECRET: "x".repeat(48),
      MCP_ALLOWED_EMAILS: "",
      HOME: homeDir
    },
    encoding: "utf8",
    timeout: 5000
  });
  check("fail-closed startup when MCP_ALLOWED_EMAILS is empty", emptyEmailRun.status !== 0 && /MCP_ALLOWED_EMAILS/i.test(emptyEmailRun.stderr), `status=${emptyEmailRun.status} stderr=${emptyEmailRun.stderr}`);

  // 1. Unauthenticated MCP call -> 401 with path-inserted RFC 9728 resource metadata + scope
  let r = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://evil.example" },
    body: "{}"
  });
  check("401 without token", r.status === 401);
  const wwwAuth = r.headers.get("www-authenticate") ?? "";
  check("WWW-Authenticate points to /mcp resource metadata + scope", wwwAuth.includes(`${BASE}/.well-known/oauth-protected-resource/mcp`) && wwwAuth.includes('scope="'), wwwAuth);
  check("CORS does not reflect untrusted Origin", r.headers.get("access-control-allow-origin") === null, String(r.headers.get("access-control-allow-origin")));

  // 2. Discovery endpoints (root + /mcp path variants)
  for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
    const prm = await j(await fetch(`${BASE}${path}`));
    check(`protected resource metadata (${path})`, prm.resource === `${BASE}/mcp` && prm.authorization_servers[0] === BASE);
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

  // 3. DCR allowlist (7 official Google/Gemini patterns pass; arbitrary/gemini.google.com/localhost rejected)
  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: GEMINI_REDIRECT_URIS, client_name: "Gemini Web Custom App" })
  });
  const reg = await j(r);
  check("DCR accepts all 6 googleusercontent + vertexaisearch redirect URIs", r.status === 201 && reg.client_id?.startsWith("client.") && reg.redirect_uris?.length === 7, JSON.stringify(reg));

  for (const rejected of [
    "https://gemini.google.com/callback",
    "https://evil.example/cb",
    "https://oauth-redirect.googleusercontent.com/other/x",
    "https://oauth-redirect.googleusercontent.com/r/",
    "https://oauth-redirect.googleusercontent.com/r/x#frag",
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

  // Confidential DCR (client_secret_basic & client_secret_post)
  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      redirect_uris: [GEMINI_REDIRECT_URIS[0]],
      token_endpoint_auth_method: "client_secret_basic"
    })
  });
  const basicReg = await j(r);
  check("DCR supports client_secret_basic", r.status === 201 && typeof basicReg.client_secret === "string" && basicReg.token_endpoint_auth_method === "client_secret_basic");

  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      redirect_uris: [GEMINI_REDIRECT_URIS[1]],
      token_endpoint_auth_method: "client_secret_post"
    })
  });
  const postReg = await j(r);
  check("DCR supports client_secret_post", r.status === 201 && typeof postReg.client_secret === "string" && postReg.token_endpoint_auth_method === "client_secret_post");

  // 4. Authorize -> redirect to Google (with RFC 8707 resource check)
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
  check("authorize redirects to Google", r.status === 302 && gUrl.host === "accounts.google.com");
  check("Google redirect_uri is our callback", gUrl.searchParams.get("redirect_uri") === `${BASE}/oauth/callback`);
  check("asks for offline access + email + health scopes", gUrl.searchParams.get("access_type") === "offline" && gUrl.searchParams.get("scope").includes("email") && gUrl.searchParams.get("scope").includes("googlehealth.sleep.readonly"));

  // Bad resource indicator -> redirect error invalid_target
  r = await fetch(`${BASE}/authorize?${new URLSearchParams({ ...Object.fromEntries(authQs), resource: "https://other.example/mcp" })}`, { redirect: "manual" });
  check("authorize rejects mismatched RFC 8707 resource", r.status === 302 && new URL(r.headers.get("location")).searchParams.get("error") === "invalid_target");

  r = await fetch(`${BASE}/authorize?${new URLSearchParams({ ...Object.fromEntries(authQs), redirect_uri: "https://attacker.example/cb" })}`, { redirect: "manual" });
  check("authorize rejects unregistered redirect_uri", r.status === 400);

  // 5. Google -> callback -> client redirect + strict id_token & email checks
  const gState = gUrl.searchParams.get("state");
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
    ["rejects grant with no read-only health scope", "no_health_scope"]
  ]) {
    r = await fetch(`${BASE}/oauth/callback?code=${badCode}&state=${encodeURIComponent(gState)}`, { redirect: "manual" });
    check(caseName, r.status === 403, `status=${r.status}`);
  }

  // 6. Token exchange strict OAuth 2.1 validation
  const tokenReq = (params, headers = {}) =>
    fetch(`${BASE}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(params).toString()
    });

  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: chosenRedirect });
  check("token rejects omitted client_id", r.status === 400, `status=${r.status}`);

  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id });
  check("token rejects omitted redirect_uri when sent to /authorize", r.status === 400, `status=${r.status}`);

  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: chosenRedirect, resource: "https://other.example/mcp" });
  check("token rejects invalid resource", r.status === 400, `status=${r.status}`);

  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: "wrong", client_id: reg.client_id, redirect_uri: chosenRedirect });
  check("token rejects bad PKCE verifier", r.status === 400);

  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: chosenRedirect, resource: `${BASE}/mcp` });
  const tok = await j(r);
  check("token exchange succeeds", r.status === 200 && tok.access_token?.startsWith("access.") && tok.refresh_token?.startsWith("refresh.") && tok.expires_in > 3000, JSON.stringify(tok));
  check("Google tokens are not exposed", !JSON.stringify(tok).includes("g-at-1") && !JSON.stringify(tok).includes("g-rt-1"));

  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: chosenRedirect });
  check("code cannot be reused", r.status === 400);

  // Confidential DCR token auth checks (Basic + Post)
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
          { grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, redirect_uri: cRedirect },
          { authorization: `Basic ${Buffer.from(`${encodeURIComponent(cReg.client_id)}:wrong`).toString("base64")}` }
        )
      : await tokenReq({ grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, client_id: cReg.client_id, client_secret: "wrong", redirect_uri: cRedirect });
    check(`${label} rejects wrong client_secret`, badSecretRes.status === 401, `status=${badSecretRes.status}`);

    const okSecretRes = useBasic
      ? await tokenReq(
          { grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, redirect_uri: cRedirect },
          { authorization: `Basic ${Buffer.from(`${encodeURIComponent(cReg.client_id)}:${encodeURIComponent(cReg.client_secret)}`).toString("base64")}` }
        )
      : await tokenReq({ grant_type: "authorization_code", code: cCode, code_verifier: cVerifier, client_id: cReg.client_id, client_secret: cReg.client_secret, redirect_uri: cRedirect });
    check(`${label} succeeds with valid client_secret`, okSecretRes.status === 200, `status=${okSecretRes.status}`);
  }

  // 7. MCP with bearer (including Accept: application/json alone)
  const mcp = (token, body, accept = "application/json, text/event-stream") =>
    fetch(`${BASE}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept, authorization: `Bearer ${token}` },
      body: JSON.stringify(body)
    });

  r = await mcp(tok.access_token, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "e2e", version: "1" } } }, "application/json");
  const init = await j(r);
  check("MCP initialize succeeds with Accept: application/json alone", r.status === 200 && init.result?.serverInfo?.name, JSON.stringify(init).slice(0, 300));

  r = await mcp(tok.access_token, { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
  const list = await j(r);
  const names = (list.result?.tools ?? []).map((t) => t.name);
  check(`tools/list returns tools (${names.length})`, names.includes("google_health_daily_summary"));
  check("local-only tools hidden", !names.includes("google_health_exchange_code") && !names.includes("google_health_profile_update"));

  r = await mcp(tok.access_token, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "google_health_get_profile", arguments: { response_format: "json", privacy_mode: "raw", explicit_user_intent: true } } });
  const call = await j(r);
  check("tool call uses this user's Google token", seenAuth.at(-1) === "Bearer g-at-1", `seen=${seenAuth.at(-1)} resp=${JSON.stringify(call).slice(0, 400)}`);
  check("tool call returns data", JSON.stringify(call).includes("users/me/profile"), JSON.stringify(call).slice(0, 400));

  r = await mcp(tok.access_token.slice(0, -4) + "AAAA", { jsonrpc: "2.0", id: 4, method: "tools/list", params: {} });
  check("tampered token rejected", r.status === 401);

  // 8. Refresh
  r = await tokenReq({ grant_type: "refresh_token", refresh_token: tok.refresh_token });
  check("refresh rejects omitted client_id", r.status === 400, `status=${r.status}`);

  r = await tokenReq({ grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: reg.client_id });
  const tok2 = await j(r);
  check("refresh succeeds", r.status === 200 && tok2.access_token && tok2.refresh_token, JSON.stringify(tok2));
  await mcp(tok2.access_token, { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "google_health_get_profile", arguments: { response_format: "json", privacy_mode: "raw", explicit_user_intent: true } } });
  check("refreshed token reaches Google", seenAuth.at(-1) === "Bearer g-at-refreshed-1", seenAuth.at(-1));
  r = await tokenReq({ grant_type: "refresh_token", refresh_token: tok.access_token, client_id: reg.client_id });
  check("access token cannot be used as refresh token", r.status === 400);
} catch (e) {
  fail++;
  console.log("ERROR", e);
} finally {
  child.kill();
  google.close();
  rmSync(homeDir, { recursive: true, force: true });
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) {
    console.log("server log:\n" + log);
    process.exitCode = 1;
  }
}
