# Deploying Google Health Remote MCP for Web Gemini on Cloud Run

This guide deploys the personal, strictly read-only Google Health Remote MCP server to Google Cloud Run inside the Always Free tier (`us-central1`, scale to zero, `max-instances=1`, distroless container under 500 MB) and connects it to Web Gemini Custom Apps (Remote MCP).

## Architecture and security defaults

- **Stateless OAuth 2.1 proxy**: Client registrations, authorization codes (60s TTL, bounded single-use cache), access tokens, and refresh tokens are sealed with AES-256-GCM using `MCP_TOKEN_SECRET`. No database is required.
- **Fail-closed personal access**: `MCP_ALLOWED_EMAILS` is required at startup and checked on login, token refresh, and every `/mcp` call. `id_token` validation enforces `email_verified === true`, Google `iss`, matching `aud`, and unexpired `exp`.
- **Strict DCR allowlist**: Dynamic client registration (`POST /register`) accepts only Google and Gemini official redirect URI patterns (`oauth-redirect{,-sandbox,-test}.googleusercontent.com/{r,a}/*` and `vertexaisearch.cloud.google.com/oauth-redirect`). Arbitrary `https://` URLs and `http://localhost` are rejected by default.
- **Minimal read-only scopes**: Remote mode defaults to two scopes (`googlehealth.sleep.readonly` and `googlehealth.health_metrics_and_measurements.readonly`) plus `openid email`. Write scopes (`*.writeonly`) are rejected at startup.
- **Dynamic scope-gated read-only tools**: Destructive tools (`google_health_revoke_access`), local disk tools, and tools whose scopes are not enabled (`google_health_get_profile`, `google_health_get_identity`, `google_health_get_settings`) are excluded from both `tools/list` and `tools/call`. Adding `GOOGLE_HEALTH_SCOPES` re-enables matching read-only tools automatically.
- **Zero-leak logging**: Server logs sanitize tokens (`ya29.*`, `1//*`, `GOCSPX-*`, JWTs, sealed blobs), emails, user resource IDs, and upstream API error payloads.

## 1. Configure Google Cloud and OAuth consent

1. Create or select a Google Cloud project linked to a billing account.
2. Enable **Google Health API** (`health.googleapis.com`).
3. Configure **Google Auth Platform** (Branding, Audience, Data Access):
   - Set **User type** to **External**.
   - Add scopes: `openid`, `email`, `https://www.googleapis.com/auth/googlehealth.sleep.readonly`, and `https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly`.
   - Under **Branding**, set Homepage, Privacy Policy, and Terms links to `https://<service-url>/`, `https://<service-url>/privacy`, and `https://<service-url>/terms` after first deploy.
4. Choose your publishing mode (primary path and fallback):
   - **Primary path (avoid 7-day token expiry)**: Switch **Audience -> Publishing status** to **In production** without formal Google verification, and rely on `MCP_ALLOWED_EMAILS` fail-closed enforcement so only your account can complete sign-in. Click through the "Google hasn't verified this app" warning when signing in.
   - **Fallback path (if Restricted Health scopes block unverified production consent)**: Because `googlehealth.sleep.readonly` and `googlehealth.health_metrics_and_measurements.readonly` are restricted health scopes, Google Auth Platform may return `access_denied` ("This app is blocked") for unverified external apps in production. If that occurs, switch **Publishing status** back to **Testing**, add your Google account under **Test users**, and reconnect. No code or server config change is required. Refresh tokens in Testing mode expire after 7 days; when expired, `/mcp` returns `401` with `WWW-Authenticate` so Web Gemini prompts a clean re-login.
5. Create an OAuth 2.0 **Web application** client under **APIs & Services -> Credentials** and copy the Client ID and Client Secret.

## 2. Deploy to Cloud Run (`us-central1` Always Free)

Keep personal values in an uncommitted `.env` file:

```bash
cp .env.example .env
# Edit .env with PROJECT_ID, REGION=us-central1, GOOGLE_HEALTH_CLIENT_ID,
# GOOGLE_HEALTH_CLIENT_SECRET, and MCP_ALLOWED_EMAILS=you@gmail.com
set -a && source .env && set +a
gcloud auth login
./deploy-cloudrun.sh
```

After deployment, copy the printed `https://<service-url>/oauth/callback` URL into your OAuth 2.0 Web client's **Authorized redirect URIs** and save.

### Verify Always Free posture

Run both checks after deployment:

```bash
gcloud run services describe google-health-mcp --region us-central1 \
  --format='yaml(spec.template.metadata.annotations,spec.template.spec.containers[0].resources)'

gcloud artifacts docker images list \
  "us-central1-docker.pkg.dev/${PROJECT_ID}/cloud-run-source-deploy/google-health-mcp" \
  --include-tags --format='table(package,version,CREATE_TIME)'
```

Confirm:
- Region is `us-central1`.
- `autoscaling.knative.dev/minScale` is omitted or `0`, `maxScale` is `1`, and `run.googleapis.com/cpu-throttling` is `true`.
- Only 1 image digest remains in Artifact Registry and total repository storage is below 500 MB (check **Artifact Registry -> Repositories -> cloud-run-source-deploy** in Console).
- Secret Manager holds 2 active versions (`google-health-client-secret` and `mcp-token-secret`).

## 3. Web Gemini Custom App E2E verification runbook

1. **Register the Custom App**:
   - Open Web Gemini -> Custom Apps / Remote MCP settings -> add server URL `https://<service-url>/mcp`.
   - Confirm OAuth discovery succeeds and redirects to Google sign-in.
   - Approve the requested read-only permissions (`sleep.readonly` and `health_metrics_and_measurements.readonly`).
2. **Verify all 5 Fitbit Air metrics**:
   - Run a prompt requesting your latest daily summary and detailed check for:
     - Sleep (`sleep`)
     - Heart rate variability (`daily-heart-rate-variability`)
     - Resting heart rate (`daily-resting-heart-rate`)
     - Sleep skin temperature delta (`daily-sleep-temperature-derivations`)
     - Blood oxygen saturation SpO2 (`daily-oxygen-saturation`)
   - Example prompt: *"Google Health MCP を使って直近の睡眠、HRV、安静時心拍数、睡眠中の皮膚温変化、SpO2 を一覧で教えて。運動データやプロファイルは不要。"*
   - Verify no activity (`steps`) 403 errors occur and no destructive or write tools appear.
3. **Verify token refresh**:
   - Wait more than 1 hour (after Google's access token expires) and send the same prompt again. Confirm data loads automatically without re-authentication.
4. **Audit Cloud Logging for zero leakage**:
   Run in Google Cloud Console (**Logging -> Logs Explorer**) or CLI:

   ```bash
   gcloud logging read \
     'resource.type="cloud_run_revision" AND resource.labels.service_name="google-health-mcp"' \
     --limit=100 --format='value(timestamp,severity,textPayload,jsonPayload.message)'
   ```

   Verify the output contains zero matches for:
   - `ya29.` (Google access token)
   - `1//` (Google refresh token)
   - `GOCSPX-` (OAuth client secret)
   - `Bearer ` or `access.` / `refresh.` (sealed tokens)
   - Your personal email address
   - Raw biometric values or user resource IDs

## Configuration reference

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `GOOGLE_HEALTH_CLIENT_ID` | Yes | None | OAuth 2.0 Web client ID |
| `GOOGLE_HEALTH_CLIENT_SECRET` | Yes (Secret) | None | OAuth 2.0 Web client secret |
| `MCP_TOKEN_SECRET` | Yes (Secret) | Auto-generated | >=32 chars; AES-256-GCM token encryption key (`new,old` to rotate) |
| `MCP_ALLOWED_EMAILS` | Yes | None | Comma-separated allowed Google emails (fail-closed if empty) |
| `MCP_PUBLIC_URL` | Recommended | Derived | Fixed `https://` Cloud Run base URL |
| `GOOGLE_HEALTH_SCOPES` | No | `sleep.readonly`, `health_metrics_and_measurements.readonly` | Comma-separated read-only `*.readonly` scopes (`*.writeonly` rejected) |
| `MCP_ALLOWED_REDIRECT_URIS` | No | Official Google/Gemini 7 patterns | Extra allowed `https://` redirect URI patterns (exact or trailing `/*`) |
| `MCP_ALLOW_LOCALHOST_REDIRECT` | No | `false` | Set `true` only for local debugging with `http://localhost` redirect URIs |
| `MCP_CORS_ORIGINS` | No | Disabled (`false`) | Comma-separated browser origins if browser CORS is ever needed |
| `GOOGLE_HEALTH_PRIVACY_MODE` | No | `structured` | `structured` or `summary` (`raw` is always clamped to `structured` in remote mode) |
