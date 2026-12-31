#!/usr/bin/env bash
# Deploy the personal, strictly read-only Google Health Remote MCP server to Cloud Run
# inside Google Cloud's Always Free tier (us-central1, scale-to-zero, max-instances=1).
#
# Usage:
#   cp .env.example .env && $EDITOR .env   # keep .env uncommitted
#   set -a && source .env && set +a
#   ./deploy-cloudrun.sh
set -euo pipefail

: "${PROJECT_ID:?Set PROJECT_ID}"
: "${GOOGLE_HEALTH_CLIENT_ID:?Set GOOGLE_HEALTH_CLIENT_ID (OAuth 2.0 Web client ID)}"
: "${GOOGLE_HEALTH_CLIENT_SECRET:?Set GOOGLE_HEALTH_CLIENT_SECRET (OAuth 2.0 Web client secret)}"
: "${MCP_ALLOWED_EMAILS:?Set MCP_ALLOWED_EMAILS (comma-separated allowed Google account emails; fail-closed)}"

REGION="${REGION:-us-central1}"
SERVICE="${SERVICE:-google-health-mcp}"
BUDGET_AMOUNT="${BUDGET_AMOUNT:-1}"

warn() { echo "  WARNING: $*" >&2; }

if [ "$REGION" != "us-central1" ]; then
  warn "REGION=${REGION}. Always Free Cloud Storage (Cloud Build staging) and NA egress apply to us-central1 (or us-west1/us-east1)."
fi

gcloud config set project "$PROJECT_ID" >/dev/null

echo "Enabling required Google Cloud APIs..."
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  secretmanager.googleapis.com health.googleapis.com billingbudgets.googleapis.com

# Secret Manager free tier allows 6 active versions and 10,000 accesses per month.
# Only add a new version when the value changes, and destroy prior versions immediately.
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
  [ -n "$latest" ] || return 0
  for v in $(gcloud secrets versions list "$name" --filter='state!=DESTROYED' --format='value(name.basename())'); do
    [ "$v" = "$latest" ] || gcloud secrets versions destroy "$v" --secret="$name" --quiet >/dev/null
  done
}

ensure_cloudbuild_bucket_in_region() {
  local bucket="gs://${PROJECT_ID}_cloudbuild"
  local expected_loc actual_loc lifecycle_file
  expected_loc="$(printf '%s' "$REGION" | tr '[:upper:]' '[:lower:]')"

  if gcloud storage buckets describe "$bucket" >/dev/null 2>&1; then
    actual_loc="$(gcloud storage buckets describe "$bucket" --format='value(location)' | tr '[:upper:]' '[:lower:]')"
    if [ "$actual_loc" != "$expected_loc" ]; then
      echo "ERROR: ${bucket} is in location '${actual_loc}', expected single-region '${expected_loc}' for Cloud Storage Always Free." >&2
      echo "Delete or relocate ${bucket} before deploying, or set REGION to match." >&2
      exit 1
    fi
    echo "  verified ${bucket} location=${actual_loc}"
  else
    gcloud storage buckets create "$bucket" --location="$REGION" --uniform-bucket-level-access >/dev/null
    echo "  created ${bucket} in single-region ${REGION}"
  fi

  lifecycle_file="$(mktemp)"
  echo '{"rule":[{"action":{"type":"Delete"},"condition":{"age":7}}]}' > "$lifecycle_file"
  gcloud storage buckets update "$bucket" --lifecycle-file="$lifecycle_file" >/dev/null
  rm -f "$lifecycle_file"
  echo "  source bucket lifecycle set (7 days)"
}

echo "Storing secrets in Secret Manager (2 active versions max)..."
upsert_secret google-health-client-secret "$GOOGLE_HEALTH_CLIENT_SECRET"
if ! gcloud secrets describe mcp-token-secret >/dev/null 2>&1; then
  upsert_secret mcp-token-secret "$(openssl rand -base64 48 | tr -d '\n')"
else
  echo "  secret mcp-token-secret kept (rotating signs out active clients)"
  prune_secret_versions mcp-token-secret
fi

PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
RUNTIME_SA="${RUNTIME_SA:-${PROJECT_NUMBER}-compute@developer.gserviceaccount.com}"
gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:${RUNTIME_SA}" \
  --role=roles/run.builder --condition=None >/dev/null
for s in google-health-client-secret mcp-token-secret; do
  gcloud secrets add-iam-policy-binding "$s" --member="serviceAccount:${RUNTIME_SA}" \
    --role=roles/secretmanager.secretAccessor >/dev/null
done

echo "Ensuring Cloud Build staging bucket stays in single-region ${REGION}..."
ensure_cloudbuild_bucket_in_region

# Use "|" as delimiter so comma-separated emails/scopes/redirect URIs survive intact.
ENV_VARS="^|^GOOGLE_HEALTH_CLIENT_ID=${GOOGLE_HEALTH_CLIENT_ID}|MCP_ALLOWED_EMAILS=${MCP_ALLOWED_EMAILS}"
[ -n "${GOOGLE_HEALTH_SCOPES:-}" ] && ENV_VARS="${ENV_VARS}|GOOGLE_HEALTH_SCOPES=${GOOGLE_HEALTH_SCOPES}"
[ -n "${MCP_ALLOWED_REDIRECT_URIS:-}" ] && ENV_VARS="${ENV_VARS}|MCP_ALLOWED_REDIRECT_URIS=${MCP_ALLOWED_REDIRECT_URIS}"
[ -n "${MCP_ALLOW_LOCALHOST_REDIRECT:-}" ] && ENV_VARS="${ENV_VARS}|MCP_ALLOW_LOCALHOST_REDIRECT=${MCP_ALLOW_LOCALHOST_REDIRECT}"
[ -n "${GOOGLE_HEALTH_PRIVACY_MODE:-}" ] && ENV_VARS="${ENV_VARS}|GOOGLE_HEALTH_PRIVACY_MODE=${GOOGLE_HEALTH_PRIVACY_MODE}"
[ -n "${MCP_CORS_ORIGINS:-}" ] && ENV_VARS="${ENV_VARS}|MCP_CORS_ORIGINS=${MCP_CORS_ORIGINS}"

EXISTING_URL="$(gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)' 2>/dev/null || true)"
[ -n "$EXISTING_URL" ] && ENV_VARS="${ENV_VARS}|MCP_PUBLIC_URL=${EXISTING_URL}"

echo "Building and deploying ${SERVICE} to ${REGION} (Always Free settings)..."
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
  echo "Pinning MCP_PUBLIC_URL (${URL})..."
  gcloud run services update "$SERVICE" --region "$REGION" --update-env-vars "MCP_PUBLIC_URL=${URL}" >/dev/null
fi

echo "Enforcing Artifact Registry 0.5 GB Always Free storage cap..."
POLICY_FILE="$(mktemp)"
cat > "$POLICY_FILE" <<'JSON'
[
  {"name": "keep-newest-1", "action": {"type": "Keep"}, "mostRecentVersions": {"keepCount": 1}},
  {"name": "delete-rest", "action": {"type": "Delete"}, "condition": {"tagState": "ANY", "olderThan": "86400s"}}
]
JSON
gcloud artifacts repositories set-cleanup-policies cloud-run-source-deploy \
  --location="$REGION" --policy="$POLICY_FILE" --no-dry-run >/dev/null
rm -f "$POLICY_FILE"
echo "  cleanup policy set (keep newest 1)"

# Prune older digests immediately so rapid same-day deploys never accumulate past 0.5 GB.
IMAGE_PATH="${REGION}-docker.pkg.dev/${PROJECT_ID}/cloud-run-source-deploy/${SERVICE}"
NEWEST_DIGEST="$(gcloud artifacts docker images list "$IMAGE_PATH" --sort-by='~CREATE_TIME' --limit=1 --format='value(version)')"
if [ -z "$NEWEST_DIGEST" ]; then
  echo "ERROR: could not determine newest image digest in ${IMAGE_PATH}." >&2
  exit 1
fi
for d in $(gcloud artifacts docker images list "$IMAGE_PATH" --format='value(version)'); do
  if [ "$d" != "$NEWEST_DIGEST" ]; then
    gcloud artifacts docker images delete "${IMAGE_PATH}@${d}" --delete-tags --quiet >/dev/null
  fi
done
echo "  pruned older image digests (kept ${NEWEST_DIGEST})"

if [ "$BUDGET_AMOUNT" != "0" ]; then
  echo "Checking budget alert..."
  BILLING_ACCOUNT="$(gcloud billing projects describe "$PROJECT_ID" --format='value(billingAccountName)' 2>/dev/null | sed 's|billingAccounts/||')"
  if [ -z "$BILLING_ACCOUNT" ]; then
    warn "could not read billing account; create a budget alert in Billing -> Budgets & alerts"
  elif gcloud billing budgets list --billing-account="$BILLING_ACCOUNT" --format='value(displayName)' 2>/dev/null | grep -qx "${SERVICE}-budget"; then
    echo "  budget ${SERVICE}-budget already exists"
  else
    gcloud billing budgets create --billing-account="$BILLING_ACCOUNT" \
      --display-name="${SERVICE}-budget" --budget-amount="$BUDGET_AMOUNT" \
      --filter-projects="projects/${PROJECT_ID}" \
      --threshold-rule=percent=0.01 --threshold-rule=percent=0.5 --threshold-rule=percent=1.0 >/dev/null \
      && echo "  budget alert created at 1%, 50%, and 100% of ${BUDGET_AMOUNT}" \
      || warn "could not create budget; add one in Billing -> Budgets & alerts"
  fi
fi

cat <<EOF

Deployed ${SERVICE} in ${REGION}.

1) Add this exact Authorized redirect URI to your OAuth 2.0 Web client in Google Cloud Console:
   ${URL}/oauth/callback

2) Register this MCP endpoint in Web Gemini Custom App (Remote MCP):
   ${URL}/mcp

3) Verify Always Free posture:
   gcloud run services describe ${SERVICE} --region ${REGION} --format='yaml(metadata.labels,spec.template.metadata.annotations,spec.template.spec.containers[0].resources)'
   gcloud artifacts docker images list ${IMAGE_PATH} --include-tags --format='table(package,version,CREATE_TIME)'
EOF
