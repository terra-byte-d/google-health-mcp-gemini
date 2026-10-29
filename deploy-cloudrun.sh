#!/usr/bin/env bash
# Deploy the remote Google Health MCP server to Cloud Run.
#
# Prereqs: gcloud CLI logged in (gcloud auth login), a billing-enabled project, and an
# OAuth 2.0 Client ID of type "Web application" created in Google Cloud Console
# (APIs & Services → Credentials). See DEPLOY-CLOUD-RUN.md.
#
# Usage:
#   export PROJECT_ID=my-project
#   export GOOGLE_HEALTH_CLIENT_ID=xxxx.apps.googleusercontent.com
#   export GOOGLE_HEALTH_CLIENT_SECRET=GOCSPX-xxxx
#   export MCP_ALLOWED_EMAILS=you@gmail.com          # strongly recommended
#   ./deploy-cloudrun.sh
set -euo pipefail

: "${PROJECT_ID:?Set PROJECT_ID}"
: "${GOOGLE_HEALTH_CLIENT_ID:?Set GOOGLE_HEALTH_CLIENT_ID (OAuth 2.0 Web client ID)}"
: "${GOOGLE_HEALTH_CLIENT_SECRET:?Set GOOGLE_HEALTH_CLIENT_SECRET (OAuth 2.0 Web client secret)}"
REGION="${REGION:-europe-west2}"
SERVICE="${SERVICE:-google-health-mcp}"
MCP_ALLOWED_EMAILS="${MCP_ALLOWED_EMAILS:-}"

gcloud config set project "$PROJECT_ID" >/dev/null

echo "▶ Enabling APIs…"
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  secretmanager.googleapis.com health.googleapis.com

upsert_secret() {
  local name="$1" value="$2"
  if gcloud secrets describe "$name" >/dev/null 2>&1; then
    printf '%s' "$value" | gcloud secrets versions add "$name" --data-file=- >/dev/null
  else
    printf '%s' "$value" | gcloud secrets create "$name" --replication-policy=automatic --data-file=- >/dev/null
  fi
  echo "  secret $name updated"
}

echo "▶ Storing secrets in Secret Manager…"
upsert_secret google-health-client-secret "$GOOGLE_HEALTH_CLIENT_SECRET"
if ! gcloud secrets describe mcp-token-secret >/dev/null 2>&1; then
  upsert_secret mcp-token-secret "$(openssl rand -base64 48 | tr -d '\n')"
else
  echo "  secret mcp-token-secret kept (rotating it signs everyone out)"
fi

PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
RUNTIME_SA="${RUNTIME_SA:-${PROJECT_NUMBER}-compute@developer.gserviceaccount.com}"
for s in google-health-client-secret mcp-token-secret; do
  gcloud secrets add-iam-policy-binding "$s" --member="serviceAccount:${RUNTIME_SA}" \
    --role=roles/secretmanager.secretAccessor >/dev/null
done

# "^|^" makes gcloud split env vars on "|" so commas in the email list survive.
if [ -n "$MCP_ALLOWED_EMAILS" ]; then
  ENV_VARS="^|^GOOGLE_HEALTH_CLIENT_ID=${GOOGLE_HEALTH_CLIENT_ID}|MCP_ALLOWED_EMAILS=${MCP_ALLOWED_EMAILS}"
else
  ENV_VARS="GOOGLE_HEALTH_CLIENT_ID=${GOOGLE_HEALTH_CLIENT_ID}"
  echo "⚠  MCP_ALLOWED_EMAILS is empty: anyone who passes your OAuth consent screen could connect."
fi

echo "▶ Building and deploying ${SERVICE} to ${REGION}…"
gcloud run deploy "$SERVICE" \
  --source . \
  --region "$REGION" \
  --service-account "$RUNTIME_SA" \
  --allow-unauthenticated \
  --port 8080 \
  --memory 512Mi --cpu 1 \
  --min-instances 0 --max-instances 3 \
  --set-env-vars "$ENV_VARS" \
  --set-secrets "GOOGLE_HEALTH_CLIENT_SECRET=google-health-client-secret:latest,MCP_TOKEN_SECRET=mcp-token-secret:latest"

URL="$(gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)')"

echo "▶ Pinning public URL (${URL})…"
gcloud run services update "$SERVICE" --region "$REGION" --update-env-vars "MCP_PUBLIC_URL=${URL}" >/dev/null

cat <<EOF

✅ Deployed.

1) In Google Cloud Console → APIs & Services → Credentials → your OAuth 2.0 Web client,
   add this Authorized redirect URI (exactly):

     ${URL}/oauth/callback

2) Add the MCP server to your client using:

     ${URL}/mcp

   Claude: Settings → Connectors → Add custom connector → paste the URL above.
EOF
