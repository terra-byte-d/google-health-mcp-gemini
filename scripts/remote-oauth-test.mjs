// End-to-end test of the remote (Cloud Run) transport: OAuth discovery, dynamic client
// registration, the Google sign-in hop, PKCE, token issue/refresh and MCP calls, all
// against a mock Google. Run after `npm run build`:  node scripts/remote-oauth-test.mjs
import http from "node:http";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const PROJECT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MCP = 18080, GOOGLE = 18099;
const BASE = `http://127.0.0.1:${MCP}`;
let refreshCount = 0;
const seenAuth = [];

const idToken = (email) =>
  ["e30", Buffer.from(JSON.stringify({ email, email_verified: true })).toString("base64url"), "sig"].join(".");

const google = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const p = new URLSearchParams(body);
    if (req.url === "/token") {
      res.setHeader("content-type", "application/json");
      if (p.get("client_secret") !== "test-secret") return res.end(JSON.stringify({ error: "invalid_client" }), (res.statusCode = 401));
      if (p.get("grant_type") === "authorization_code") {
        const email = p.get("code") === "blocked" ? "eve@evil.com" : "alice@example.com";
        return res.end(JSON.stringify({ access_token: "g-at-1", refresh_token: "g-rt-1", expires_in: 3599, scope: "openid email x", id_token: idToken(email) }));
      }
      if (p.get("grant_type") === "refresh_token" && p.get("refresh_token") === "g-rt-1") {
        refreshCount++;
        return res.end(JSON.stringify({ access_token: `g-at-refreshed-${refreshCount}`, expires_in: 3599 }));
      }
      res.statusCode = 400; return res.end(JSON.stringify({ error: "invalid_grant" }));
    }
    if (req.url.startsWith("/v4/users/me/profile")) {
      seenAuth.push(req.headers.authorization);
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ name: "users/me/profile", age: 30 }));
    }
    res.statusCode = 404; res.end();
  });
}).listen(GOOGLE);

const child = spawn("node", ["dist/index.js"], {
  cwd: PROJECT,
  env: {
    ...process.env,
    GOOGLE_HEALTH_MCP_TRANSPORT: "remote",
    PORT: String(MCP),
    GOOGLE_HEALTH_MCP_HOST: "127.0.0.1",
    GOOGLE_HEALTH_CLIENT_ID: "test-client.apps.googleusercontent.com",
    GOOGLE_HEALTH_CLIENT_SECRET: "test-secret",
    MCP_TOKEN_SECRET: "x".repeat(48),
    MCP_ALLOWED_EMAILS: "@example.com",
    GOOGLE_OAUTH_TOKEN_URL_OVERRIDE: `http://127.0.0.1:${GOOGLE}/token`,
    GOOGLE_HEALTH_API_BASE_URL: `http://127.0.0.1:${GOOGLE}`,
    HOME: mkdtempSync(join(tmpdir(), "ghmcp-"))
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
const check = (name, cond, extra = "") => { cond ? pass++ : fail++; console.log(`${cond ? "PASS" : "FAIL"} ${name}${!cond && extra ? " :: " + extra : ""}`); };
const j = async (r) => { const t = await r.text(); try { return JSON.parse(t); } catch { return t; } };

try {
  // 1. Unauthenticated MCP call → 401 with resource metadata
  let r = await fetch(`${BASE}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  check("401 without token", r.status === 401);
  check("WWW-Authenticate points to resource metadata", (r.headers.get("www-authenticate") ?? "").includes(`${BASE}/.well-known/oauth-protected-resource`));

  // 2. Discovery
  const prm = await j(await fetch(`${BASE}/.well-known/oauth-protected-resource`));
  check("protected resource metadata", prm.resource === `${BASE}/mcp` && prm.authorization_servers[0] === BASE);
  const asm = await j(await fetch(`${BASE}/.well-known/oauth-authorization-server`));
  check("authorization server metadata", asm.token_endpoint === `${BASE}/token` && asm.code_challenge_methods_supported.includes("S256"));

  // 3. DCR
  r = await fetch(`${BASE}/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"], client_name: "Test" }) });
  const reg = await j(r);
  check("dynamic client registration", r.status === 201 && reg.client_id?.startsWith("client."));
  r = await fetch(`${BASE}/register`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["http://evil.com/cb"] }) });
  check("rejects non-https non-loopback redirect", r.status === 400);

  // 4. Authorize → redirect to Google
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authQs = new URLSearchParams({ client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", response_type: "code", code_challenge: challenge, code_challenge_method: "S256", state: "xyz" });
  r = await fetch(`${BASE}/authorize?${authQs}`, { redirect: "manual" });
  const gUrl = new URL(r.headers.get("location"));
  check("authorize redirects to Google", r.status === 302 && gUrl.host === "accounts.google.com");
  check("Google redirect_uri is our callback", gUrl.searchParams.get("redirect_uri") === `${BASE}/oauth/callback`);
  check("asks for offline access + email + health scopes", gUrl.searchParams.get("access_type") === "offline" && gUrl.searchParams.get("scope").includes("email") && gUrl.searchParams.get("scope").includes("googlehealth.sleep.readonly"));
  r = await fetch(`${BASE}/authorize?${new URLSearchParams({ ...Object.fromEntries(authQs), redirect_uri: "https://attacker.example/cb" })}`, { redirect: "manual" });
  check("authorize rejects unregistered redirect_uri", r.status === 400);

  // 5. Google → callback → client redirect with our code
  const gState = gUrl.searchParams.get("state");
  r = await fetch(`${BASE}/oauth/callback?code=good&state=${encodeURIComponent(gState)}`, { redirect: "manual" });
  const back = new URL(r.headers.get("location"));
  check("callback redirects to client with code + state", back.origin === "https://claude.ai" && back.searchParams.get("state") === "xyz" && back.searchParams.get("code")?.startsWith("code."));
  const code = back.searchParams.get("code");

  // Blocked email
  r = await fetch(`${BASE}/oauth/callback?code=blocked&state=${encodeURIComponent(gState)}`, { redirect: "manual" });
  check("blocks email outside MCP_ALLOWED_EMAILS", r.status === 403);

  // 6. Token exchange
  const tokenReq = (params) => fetch(`${BASE}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(params).toString() });
  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: "wrong", client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback" });
  check("token rejects bad PKCE verifier", r.status === 400);
  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback" });
  const tok = await j(r);
  check("token exchange succeeds", r.status === 200 && tok.access_token?.startsWith("access.") && tok.refresh_token?.startsWith("refresh.") && tok.expires_in > 3000, JSON.stringify(tok));
  check("Google tokens are not exposed", !JSON.stringify(tok).includes("g-at-1") && !JSON.stringify(tok).includes("g-rt-1"));
  r = await tokenReq({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id });
  check("code cannot be reused", r.status === 400);

  // 7. MCP with bearer
  const mcp = (token, body) => fetch(`${BASE}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` }, body: JSON.stringify(body) });
  r = await mcp(tok.access_token, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "e2e", version: "1" } } });
  const init = await j(r);
  check("MCP initialize", r.status === 200 && init.result?.serverInfo?.name, JSON.stringify(init).slice(0, 300));
  r = await mcp(tok.access_token, { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
  const list = await j(r);
  const names = (list.result?.tools ?? []).map((t) => t.name);
  check(`tools/list returns tools (${names.length})`, names.includes("google_health_daily_summary") && names.includes("google_health_get_profile"));
  check("local-only tools hidden", !names.includes("google_health_exchange_code") && !names.includes("google_health_profile_update"));

  r = await mcp(tok.access_token, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "google_health_get_profile", arguments: { response_format: "json", privacy_mode: "raw", explicit_user_intent: true } } });
  const call = await j(r);
  check("tool call uses this user's Google token", seenAuth.at(-1) === "Bearer g-at-1", `seen=${seenAuth.at(-1)} resp=${JSON.stringify(call).slice(0, 400)}`);
  check("tool call returns data", JSON.stringify(call).includes("users/me/profile"), JSON.stringify(call).slice(0, 400));

  r = await mcp(tok.access_token.slice(0, -4) + "AAAA", { jsonrpc: "2.0", id: 4, method: "tools/list", params: {} });
  check("tampered token rejected", r.status === 401);

  // 8. Refresh
  r = await tokenReq({ grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: reg.client_id });
  const tok2 = await j(r);
  check("refresh succeeds", r.status === 200 && tok2.access_token && tok2.refresh_token, JSON.stringify(tok2));
  await mcp(tok2.access_token, { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "google_health_get_profile", arguments: { response_format: "json", privacy_mode: "raw", explicit_user_intent: true } } });
  check("refreshed token reaches Google", seenAuth.at(-1) === "Bearer g-at-refreshed-1", seenAuth.at(-1));
  r = await tokenReq({ grant_type: "refresh_token", refresh_token: tok.access_token });
  check("access token cannot be used as refresh token", r.status === 400);
} catch (e) {
  fail++; console.log("ERROR", e);
} finally {
  child.kill(); google.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) { console.log("server log:\n" + log); process.exitCode = 1; }
}
