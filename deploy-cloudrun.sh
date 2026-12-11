#!/usr/bin/env bash
#
# Deploy the Yahoo Mail MCP server to Google Cloud Run.
#
# Why Cloud Run: free web services on Render block outbound SMTP (ports 465
# and 587), so send_email cannot work there. Google Cloud only blocks port 25,
# and Cloud Run's free tier covers a personal server like this one. A billing
# account (card on file) is required to use the free tier.
#
# Run it from the repo root, either on your machine (needs the gcloud CLI) or
# in Google Cloud Shell, where gcloud is already installed:
#
#     ./deploy-cloudrun.sh
#
# Optional settings, as environment variables:
#     PROJECT   Google Cloud project ID  (default: gcloud's current project)
#     REGION    Cloud Run region         (default: us-east1)
#     SERVICE   Cloud Run service name   (default: yahoo-mail-mcp)
#
# First run: asks for the Yahoo address, the Yahoo app password and the OAuth
# client ID and secret, stores the two secrets in Secret Manager, and creates
# the service. To keep your Claude connector credentials unchanged, enter the
# same OAuth client ID and secret that the old host uses.
#
# Later runs: redeploy the code and keep every setting.
#
# To change a secret later, add a new version and redeploy:
#     printf '%s' 'NEW VALUE' | gcloud secrets versions add SECRET_NAME --data-file=-
#     ./deploy-cloudrun.sh
# Secret names: <SERVICE>-app-password and <SERVICE>-oauth-client-secret.
# Secret Manager's free tier covers six active versions, so destroy versions
# you no longer need (gcloud secrets versions destroy).

set -euo pipefail

# Never wait on a prompt. Several gcloud calls below hide their output, so a
# question from gcloud (such as "enable this API and retry?") would look like
# a hang. With this set, gcloud takes the default answer instead of asking.
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

SERVICE="${SERVICE:-yahoo-mail-mcp}"
REGION="${REGION:-us-east1}"
PROJECT="${PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}"

SECRET_APP_PASSWORD="${SERVICE}-app-password"
SECRET_OAUTH="${SERVICE}-oauth-client-secret"
SA_NAME="${SERVICE}-run"

say()  { printf '\n==> %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# IAM changes can take a few seconds to be visible; retry briefly.
retry() {
    for _ in 1 2 3 4 5 6; do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 5
    done
    "$@" >/dev/null
}

# --- Checks -------------------------------------------------------------------

command -v gcloud >/dev/null 2>&1 \
    || fail "gcloud CLI not found. Install it (https://cloud.google.com/sdk/docs/install) or use Cloud Shell."
[ -f Dockerfile ] && [ -f server.js ] \
    || fail "Run this script from the repository root (Dockerfile and server.js must be here)."
[ -n "$(gcloud auth list --filter=status:ACTIVE --format='value(account)' 2>/dev/null)" ] \
    || fail "Not signed in. Run: gcloud auth login"
[ -n "$PROJECT" ] && [ "$PROJECT" != "(unset)" ] \
    || fail "No project set. Run: gcloud config set project YOUR_PROJECT_ID  (or pass PROJECT=...)"

PROJECT_NUMBER="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')" \
    || fail "Cannot read project '$PROJECT'. Check the project ID and your access."
SA_EMAIL="${SA_NAME}@${PROJECT}.iam.gserviceaccount.com"

say "Project: $PROJECT   Region: $REGION   Service: $SERVICE"

# --- Billing and APIs ----------------------------------------------------------

# Nothing can be deployed until an open billing account is linked.
BILLING_ENABLED="$(gcloud billing projects describe "$PROJECT" --format='value(billingEnabled)' 2>/dev/null || true)"
case "$BILLING_ENABLED" in
    [Ff]alse)
        fail "Billing is not enabled on project '$PROJECT'.
Link an open billing account, then run this script again:
    gcloud billing accounts list     (the OPEN column must say True)
    gcloud billing projects link $PROJECT --billing-account=ACCOUNT_ID
A closed billing account has to be reopened in the console first:
    Billing > Account management > Reopen billing account" ;;
esac

say "Enabling the Google Cloud APIs this needs (can take a minute)"
gcloud services enable \
    run.googleapis.com cloudbuild.googleapis.com \
    artifactregistry.googleapis.com secretmanager.googleapis.com \
    iam.googleapis.com \
    --project "$PROJECT" \
    || fail "Could not enable APIs on project '$PROJECT' (see the error above)."

# --- Redeploy an existing service ----------------------------------------------

if gcloud run services describe "$SERVICE" --project "$PROJECT" --region "$REGION" >/dev/null 2>&1; then
    say "Service exists: redeploying the code and keeping its settings"
    gcloud run deploy "$SERVICE" --project "$PROJECT" --region "$REGION" --source . --quiet
else
    # --- First-time setup ------------------------------------------------------

    say "Configuration (secrets are not shown as you type)"
    if [ -z "${YAHOO_EMAIL:-}" ]; then
        read -r -p "Yahoo email address: " YAHOO_EMAIL
    fi
    if [ -z "${YAHOO_APP_PASSWORD:-}" ]; then
        read -r -s -p "Yahoo app password: " YAHOO_APP_PASSWORD; echo
    fi
    if [ -z "${OAUTH_CLIENT_ID:-}" ]; then
        read -r -p "OAuth client ID (Enter to generate a new one): " OAUTH_CLIENT_ID
    fi
    if [ -z "${OAUTH_CLIENT_SECRET:-}" ]; then
        read -r -s -p "OAuth client secret (Enter to generate a new one): " OAUTH_CLIENT_SECRET; echo
    fi
    [ -n "$YAHOO_EMAIL" ] || fail "The Yahoo email address is required."
    [ -n "$YAHOO_APP_PASSWORD" ] || fail "The Yahoo app password is required."

    GENERATED_ID=""
    GENERATED_SECRET=""
    if [ -z "$OAUTH_CLIENT_ID" ]; then
        OAUTH_CLIENT_ID="$(openssl rand -hex 16)"
        GENERATED_ID="$OAUTH_CLIENT_ID"
    fi
    if [ -z "$OAUTH_CLIENT_SECRET" ]; then
        OAUTH_CLIENT_SECRET="$(openssl rand -hex 32)"
        GENERATED_SECRET="$OAUTH_CLIENT_SECRET"
    fi

    say "Storing the two secrets in Secret Manager"
    put_secret() {
        local name="$1" value="$2"
        if gcloud secrets describe "$name" --project "$PROJECT" >/dev/null 2>&1; then
            printf '%s' "$value" | gcloud secrets versions add "$name" \
                --project "$PROJECT" --data-file=- >/dev/null
        else
            printf '%s' "$value" | gcloud secrets create "$name" \
                --project "$PROJECT" --replication-policy=automatic --data-file=- >/dev/null
        fi
    }
    put_secret "$SECRET_APP_PASSWORD" "$YAHOO_APP_PASSWORD"
    put_secret "$SECRET_OAUTH" "$OAUTH_CLIENT_SECRET"

    say "Creating a service account that can read only those two secrets"
    if ! gcloud iam service-accounts describe "$SA_EMAIL" --project "$PROJECT" >/dev/null 2>&1; then
        gcloud iam service-accounts create "$SA_NAME" --project "$PROJECT" \
            --display-name "Yahoo Mail MCP (Cloud Run)" >/dev/null
    fi
    for secret in "$SECRET_APP_PASSWORD" "$SECRET_OAUTH"; do
        retry gcloud secrets add-iam-policy-binding "$secret" --project "$PROJECT" \
            --member "serviceAccount:${SA_EMAIL}" --role roles/secretmanager.secretAccessor
    done

    # Cloud Build builds the image as the Compute Engine default service
    # account, which needs the Cloud Run Builder role for source deploys.
    retry gcloud projects add-iam-policy-binding "$PROJECT" \
        --member "serviceAccount:${PROJECT_NUMBER}-compute@developer.gserviceaccount.com" \
        --role roles/run.builder --condition=None \
        || echo "Note: could not grant roles/run.builder to the build account; continuing."

    say "Building and deploying (the first build takes a few minutes)"
    # --max-instances 1: OAuth authorization codes and SSE sessions live in
    #   memory, so every request must reach the same instance.
    # --cpu 1: Cloud Run only allows concurrent requests with a full vCPU.
    # --timeout 3600: lets a /mcp/sse stream stay open for up to an hour.
    # "^##^" makes ## the separator between variables, so a value may hold commas.
    gcloud run deploy "$SERVICE" \
        --project "$PROJECT" --region "$REGION" \
        --source . \
        --service-account "$SA_EMAIL" \
        --allow-unauthenticated \
        --cpu 1 --memory 512Mi \
        --concurrency 80 \
        --min-instances 0 --max-instances 1 \
        --timeout 3600 \
        --set-env-vars "^##^NODE_ENV=production##TRANSPORT_MODE=sse##YAHOO_EMAIL=${YAHOO_EMAIL}##OAUTH_CLIENT_ID=${OAUTH_CLIENT_ID}" \
        --set-secrets "YAHOO_APP_PASSWORD=${SECRET_APP_PASSWORD}:latest,OAUTH_CLIENT_SECRET=${SECRET_OAUTH}:latest" \
        --quiet
fi

# --- Verify --------------------------------------------------------------------

URL="$(gcloud run services describe "$SERVICE" --project "$PROJECT" --region "$REGION" --format='value(status.url)')"
[ -n "$URL" ] || fail "Deployed, but could not read the service URL."

say "Checking the service at $URL"
HEALTH="$(curl -fsS --max-time 30 "${URL}/health?smtp=1" || true)"
case "$HEALTH" in
    *'"reachable":true'*)
        echo "Health check passed, and this host can reach Yahoo's SMTP server: send_email can work here." ;;
    *'"reachable":false'*)
        echo "WARNING: the service is up, but it cannot reach the SMTP server: $HEALTH" ;;
    *'"status":"ok"'*)
        echo "The service is up. (This version has no SMTP check in /health.)" ;;
    *)
        echo "WARNING: no healthy answer from ${URL}/health. Check the logs:"
        echo "    gcloud run services logs read $SERVICE --project $PROJECT --region $REGION --limit 50" ;;
esac

say "Done. Next steps"
cat <<EOF
1. In Claude: Settings > Connectors > Add custom connector
       URL:  ${URL}/mcp
   (If the connector cannot use that URL, use ${URL}/mcp/sse instead.)
   Under Advanced settings, enter the OAuth client ID and secret.
2. Ask Claude to send a test email.
3. When it works, remove the old connector and suspend the old service.
EOF

if [ -n "${GENERATED_ID:-}" ] || [ -n "${GENERATED_SECRET:-}" ]; then
    echo
    echo "New OAuth credentials were generated. They are shown once; put them in the connector:"
    [ -n "${GENERATED_ID:-}" ] && echo "    OAuth client ID:     $GENERATED_ID"
    [ -n "${GENERATED_SECRET:-}" ] && echo "    OAuth client secret: $GENERATED_SECRET"
fi
exit 0
