#!/usr/bin/env bash
# Deploy the remote Google Health MCP server to Cloud Run, tuned to stay inside the free tier.
#
# Prereqs: gcloud CLI logged in (gcloud auth login), a project linked to a billing account,
# and an OAuth 2.0 Client ID of type "Web application" (APIs & Services → Credentials).
# See DEPLOY-CLOUD-RUN.md.
#
# Usage:
#   export PROJECT_ID=my-project
#   export GOOGLE_HEALTH_CLIENT_ID=xxxx.apps.googleusercontent.com
#   export GOOGLE_HEALTH_CLIENT_SECRET=GOCSPX-xxxx
#   export MCP_ALLOWED_EMAILS=you@gmail.com          # strongly recommended
#   ./deploy-cloudrun.sh
#
# Optional: REGION (default europe-west1, a Tier 1 price region), SERVICE, BUDGET_AMOUNT (default 1,
# in your billing account's currency; set to 0 to skip creating a budget alert).
set -euo pipefail

: "${PROJECT_ID:?Set PROJECT_ID}"
: "${GOOGLE_HEALTH_CLIENT_ID:?Set GOOGLE_HEALTH_CLIENT_ID (OAuth 2.0 Web client ID)}"
: "${GOOGLE_HEALTH_CLIENT_SECRET:?Set GOOGLE_HEALTH_CLIENT_SECRET (OAuth 2.0 Web client secret)}"
REGION="${REGION:-europe-west1}"
SERVICE="${SERVICE:-google-health-mcp}"
MCP_ALLOWED_EMAILS="${MCP_ALLOWED_EMAILS:-}"
BUDGET_AMOUNT="${BUDGET_AMOUNT:-1}"

warn() { echo "  ⚠ $*" >&2; }

gcloud config set project "$PROJECT_ID" >/dev/null

echo "▶ Enabling APIs…"
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  secretmanager.googleapis.com health.googleapis.com billingbudgets.googleapis.com

# Secret Manager bills per *active* version beyond the free allowance, so only add a version when
# the value actually changed, and destroy the old ones.
upsert_secret() {
  local name="$1" value="$2"
  if gcloud secrets describe "$name" >/dev/null 2>&1; then
    if [ "$(gcloud secrets versions access latest --secret="$name" 2>/dev/null || true)" = "$value" ]; then
      echo "  secret $name unchanged"
    else
      printf '%s' "$value" | gcloud secrets versions add "$name" --data-file=- >/dev/null
      echo "  secret $name updated"
    fi
  else
    printf '%s' "$value" | gcloud secrets create "$name" --replication-policy=automatic --data-file=- >/dev/null
    echo "  secret $name created"
  fi
  prune_secret_versions "$name"
}

prune_secret_versions() {
  local name="$1" latest v
  latest="$(gcloud secrets versions list "$name" --filter='state!=DESTROYED' --sort-by='~createTime' --limit=1 --format='value(name.basename())')"
  for v in $(gcloud secrets versions list "$name" --filter='state!=DESTROYED' --format='value(name.basename())'); do
    [ "$v" = "$latest" ] || gcloud secrets versions destroy "$v" --secret="$name" --quiet >/dev/null
  done
}

echo "▶ Storing secrets in Secret Manager…"
upsert_secret google-health-client-secret "$GOOGLE_HEALTH_CLIENT_SECRET"
if ! gcloud secrets describe mcp-token-secret >/dev/null 2>&1; then
  upsert_secret mcp-token-secret "$(openssl rand -base64 48 | tr -d '\n')"
else
  echo "  secret mcp-token-secret kept (rotating it signs everyone out)"
  prune_secret_versions mcp-token-secret
fi

PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
RUNTIME_SA="${RUNTIME_SA:-${PROJECT_NUMBER}-compute@developer.gserviceaccount.com}"
# New projects no longer give the default compute account build permissions; source deploys
# build as that account, so grant the Cloud Run Builder role (push images, write build logs).
gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:${RUNTIME_SA}" \
  --role=roles/run.builder --condition=None >/dev/null
for s in google-health-client-secret mcp-token-secret; do
  gcloud secrets add-iam-policy-binding "$s" --member="serviceAccount:${RUNTIME_SA}" \
    --role=roles/secretmanager.secretAccessor >/dev/null
done

# "^|^" makes gcloud split env vars on "|" so commas in the email list survive.
ENV_VARS="^|^GOOGLE_HEALTH_CLIENT_ID=${GOOGLE_HEALTH_CLIENT_ID}"
[ -n "$MCP_ALLOWED_EMAILS" ] && ENV_VARS="${ENV_VARS}|MCP_ALLOWED_EMAILS=${MCP_ALLOWED_EMAILS}" \
  || warn "MCP_ALLOWED_EMAILS is empty: anyone who passes your OAuth consent screen could connect."
# Keep the pinned URL on redeploys (first deploy pins it below).
EXISTING_URL="$(gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)' 2>/dev/null || true)"
[ -n "$EXISTING_URL" ] && ENV_VARS="${ENV_VARS}|MCP_PUBLIC_URL=${EXISTING_URL}"

echo "▶ Building and deploying ${SERVICE} to ${REGION}…"
# Cost notes:
#   --min-instances 0   scale to zero: nothing runs (or bills) while idle
#   --cpu-throttling    request-based billing: CPU only billed while a request is in flight
#   --max-instances 1   hard ceiling on concurrent spend; one instance handles 80 concurrent requests
#   --cpu-boost         faster cold starts at no extra idle cost
gcloud run deploy "$SERVICE" \
  --source . \
  --region "$REGION" \
  --service-account "$RUNTIME_SA" \
  --allow-unauthenticated \
  --port 8080 \
  --cpu 1 --memory 512Mi \
  --min-instances 0 --max-instances 1 --concurrency 80 \
  --cpu-throttling --cpu-boost \
  --timeout 60 \
  --set-env-vars "$ENV_VARS" \
  --set-secrets "GOOGLE_HEALTH_CLIENT_SECRET=google-health-client-secret:latest,MCP_TOKEN_SECRET=mcp-token-secret:latest"

URL="$(gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)')"
if [ -z "$EXISTING_URL" ]; then
  echo "▶ Pinning public URL (${URL})…"
  gcloud run services update "$SERVICE" --region "$REGION" --update-env-vars "MCP_PUBLIC_URL=${URL}" >/dev/null
fi

echo "▶ Keeping build storage inside the free tier…"
# Every source deploy pushes a ~100-200 MB image; keep only the newest 2.
POLICY_FILE="$(mktemp)"
cat > "$POLICY_FILE" <<'JSON'
[
  {"name": "keep-newest-2", "action": {"type": "Keep"}, "mostRecentVersions": {"keepCount": 2}},
  {"name": "delete-rest", "action": {"type": "Delete"}, "condition": {"tagState": "ANY", "olderThan": "86400s"}}
]
JSON
gcloud artifacts repositories set-cleanup-policies cloud-run-source-deploy \
  --location="$REGION" --policy="$POLICY_FILE" --no-dry-run >/dev/null \
  && echo "  image cleanup policy set (keep newest 2)" || warn "couldn't set Artifact Registry cleanup policy"
# Uploaded source tarballs: delete after 7 days.
LIFECYCLE_FILE="$(mktemp)"
echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":7}}]}' > "$LIFECYCLE_FILE"
gcloud storage buckets update "gs://${PROJECT_ID}_cloudbuild" --lifecycle-file="$LIFECYCLE_FILE" >/dev/null 2>&1 \
  && echo "  source bucket lifecycle set (7 days)" || warn "couldn't set lifecycle on gs://${PROJECT_ID}_cloudbuild"
rm -f "$POLICY_FILE" "$LIFECYCLE_FILE"

if [ "$BUDGET_AMOUNT" != "0" ]; then
  echo "▶ Budget alert…"
  BILLING_ACCOUNT="$(gcloud billing projects describe "$PROJECT_ID" --format='value(billingAccountName)' 2>/dev/null | sed 's|billingAccounts/||')"
  if [ -z "$BILLING_ACCOUNT" ]; then
    warn "couldn't read the billing account; create a budget alert in the Console (Billing → Budgets & alerts)"
  elif gcloud billing budgets list --billing-account="$BILLING_ACCOUNT" --format='value(displayName)' 2>/dev/null | grep -qx "${SERVICE}-budget"; then
    echo "  budget ${SERVICE}-budget already exists"
  else
    gcloud billing budgets create --billing-account="$BILLING_ACCOUNT" \
      --display-name="${SERVICE}-budget" --budget-amount="$BUDGET_AMOUNT" \
      --filter-projects="projects/${PROJECT_ID}" \
      --threshold-rule=percent=0.01 --threshold-rule=percent=0.5 --threshold-rule=percent=1.0 >/dev/null \
      && echo "  emails billing admins at the first cent, 50% and 100% of ${BUDGET_AMOUNT}" \
      || warn "couldn't create budget; add one in the Console (Billing → Budgets & alerts)"
  fi
fi

cat <<EOF

✅ Deployed.

1) In Google Cloud Console → APIs & Services → Credentials → your OAuth 2.0 Web client,
   add this Authorized redirect URI (exactly):

     ${URL}/oauth/callback

2) Add the MCP server to your client using:

     ${URL}/mcp

   Claude: Settings → Connectors → Add custom connector → paste the URL above.
EOF
