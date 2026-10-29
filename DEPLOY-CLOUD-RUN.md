# Deploying Google Health MCP as a remote HTTP server on Cloud Run

This fork adds a **remote, multi-user Streamable HTTP transport** with built-in OAuth 2.0.
Instead of running locally over stdio with a token file, the server runs on Cloud Run and
each person who connects signs in with their own Google account.

```
Claude / MCP client ──▶ https://<service>.run.app/mcp
        │  (no token → 401 → discovers OAuth metadata)
        ├─▶ /register        dynamic client registration (RFC 7591)
        ├─▶ /authorize  ──▶  Google consent screen (your OAuth 2.0 Web client)
        │                    Google ──▶ /oauth/callback
        └─▶ /token           returns encrypted access + refresh tokens
```

- **Stateless** — client registrations, codes and tokens are AES-256-GCM sealed blobs, so
  there's no database, any instance can serve any request, and it scales to zero.
- **Google tokens never leave the server in plain text** — MCP clients only see sealed tokens.
- **Per-user** — every request runs with the caller's own Google token.
- Local-only tools (manual auth URL/code exchange, token-file status, local wellness profile)
  are hidden in remote mode. All Google Health read tools, summaries and revoke still work.
- The stdio and local `--http` modes are unchanged.

## 1. Google Cloud Console setup

1. **Pick or create a project** with billing enabled.
2. **Enable the Google Health API**: APIs & Services → Library → "Google Health API" → Enable.
   (The deploy script also enables it.)
3. **OAuth consent screen** (Google Auth Platform → Branding / Audience / Data access):
   - User type **External** (or Internal for Workspace orgs).
   - Add the scopes the server requests: `openid`, `email`, and the
     `.../auth/googlehealth.*.readonly` scopes (profile, settings, activity_and_fitness,
     health_metrics_and_measurements, sleep, nutrition).
   - While in **Testing**, add every Google account that will connect under **Test users**.
     Health scopes are sensitive; publishing to production requires Google verification.
4. **Create the OAuth 2.0 credentials**: Credentials → Create credentials → OAuth client ID →
   Application type **Web application**. Leave redirect URIs empty for now; you'll add the
   Cloud Run URL after the first deploy. Copy the **Client ID** and **Client secret**.

## 2. Deploy

```bash
gcloud auth login
export PROJECT_ID=your-project-id
export GOOGLE_HEALTH_CLIENT_ID=xxxx.apps.googleusercontent.com
export GOOGLE_HEALTH_CLIENT_SECRET=GOCSPX-xxxx
export MCP_ALLOWED_EMAILS=you@gmail.com,partner@gmail.com   # or @yourdomain.com
export REGION=europe-west1                                  # optional; Tier 1 pricing region (Belgium)
./deploy-cloudrun.sh
```

The script enables the required APIs, stores the client secret and a generated
`MCP_TOKEN_SECRET` in Secret Manager, builds the container with Cloud Build, deploys it,
and pins `MCP_PUBLIC_URL` to the service URL. It also applies the free-tier settings below.
It prints two things:

1. **Authorized redirect URI** — add `https://<service-url>/oauth/callback` to your OAuth
   Web client in the Console (Credentials → your client → Authorized redirect URIs → Save).
   It must match exactly.
2. **MCP URL** — `https://<service-url>/mcp`.

> Cloud Run services have two URL forms (`…-<hash>-<region>.a.run.app` and
> `…-<project-number>.<region>.run.app`). The server always uses `MCP_PUBLIC_URL`, so only
> the one the script pinned needs to be registered with Google.

### Free-tier settings the script applies

| Setting | Why |
|---|---|
| `--min-instances 0` | Scales to zero: nothing runs or bills while idle. First request after idle has a ~1–3 s cold start. |
| `--cpu-throttling` (request-based billing) | CPU and memory are billed only while a request is being handled. |
| `--max-instances 1` | Hard ceiling on concurrent spend; one instance handles 80 concurrent requests. |
| `--cpu-boost` | Shorter cold starts, no idle cost. |
| Region `europe-west1` | Tier 1 pricing, which the free tier is based on. London (`europe-west2`) is Tier 2. |
| Secret versions pruned | Secret Manager bills active versions beyond a small free allowance; old ones are destroyed. |
| Artifact Registry cleanup | Each deploy pushes a new image; only the newest 2 are kept, to stay under the 0.5 GB free storage. |
| Build bucket lifecycle | Uploaded source tarballs are deleted after 7 days. |
| Budget alert | Emails you at the first cent of spend (set `BUDGET_AMOUNT=0` to skip). Alerts don't stop spending. |

### Staying signed in (avoid weekly re-login)

While the OAuth consent screen is in **Testing**, Google expires refresh tokens after
7 days, so you'd have to reconnect weekly. To avoid that, either:

- use **Internal** user type (Google Workspace accounts only), or
- set the app to **In production** (Google Auth Platform → Audience → Publish app). Without
  verification you'll see an "unverified app" warning at sign-in and are capped at 100 users,
  which is fine for personal use.

## 3. Connect a client

- **Claude (web/desktop/mobile)**: Settings → Connectors → Add custom connector → paste
  `https://<service-url>/mcp` → Connect → sign in with Google.
- **Claude Code**: `claude mcp add --transport http google-health https://<service-url>/mcp`, then `/mcp` to sign in.
- **MCP Inspector**: transport "Streamable HTTP", URL as above, then "Open Auth Settings → Quick OAuth Flow".

## Configuration reference

| Variable | Required | Purpose |
|---|---|---|
| `GOOGLE_HEALTH_CLIENT_ID` | yes | OAuth 2.0 Web client ID |
| `GOOGLE_HEALTH_CLIENT_SECRET` | yes (secret) | OAuth 2.0 Web client secret |
| `MCP_TOKEN_SECRET` | yes (secret) | ≥32 chars; encrypts tokens issued to clients. Comma-separate `new,old` to rotate without signing everyone out |
| `MCP_PUBLIC_URL` | recommended | Fixed `https://` base URL; otherwise derived from the request |
| `MCP_ALLOWED_EMAILS` | recommended | Comma list of allowed emails and/or `@domain`s. Checked at sign-in, on every request and on refresh |
| `GOOGLE_HEALTH_SCOPES` | no | Override requested Google Health scopes |
| `GOOGLE_HEALTH_PRIVACY_MODE` | no | `summary` / `structured` (default) / `raw` |
| `GOOGLE_HEALTH_MCP_TRANSPORT` | set in image | `remote` enables this mode |

## Run the remote server locally

```bash
npm ci && npm run build
export GOOGLE_HEALTH_CLIENT_ID=… GOOGLE_HEALTH_CLIENT_SECRET=…
export MCP_TOKEN_SECRET="$(openssl rand -base64 48)"
export MCP_PUBLIC_URL=http://localhost:8080 PORT=8080
npm run start:remote
# add http://localhost:8080/oauth/callback as a redirect URI on the OAuth client
```

## Security notes

- Access tokens expire with the underlying Google token (~1 hour); clients refresh via `/token`.
- Removing someone from `MCP_ALLOWED_EMAILS` blocks them on their next request.
- Rotating `MCP_TOKEN_SECRET` (without keeping the old value) invalidates every issued token.
- `google_health_revoke_access` revokes the caller's Google grant.
- Dynamic registration accepts `https` redirect URIs and `http` only on localhost.
