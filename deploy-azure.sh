#!/usr/bin/env bash
# Deploys the Dossier relay to Azure App Service (Linux, Node). Run after `az login`.
#
#   ./deploy-azure.sh <app-name> [region] [resource-group]
#
# <app-name> becomes https://<app-name>.azurewebsites.net (must be globally unique).
# Then set the Mac's relay address (Dossier › Devices) to wss://<app-name>.azurewebsites.net
#
# Optional: name who runs the relay on its privacy page (https://<app-name>.azurewebsites.net/privacy):
#   POLICY_OPERATOR="Your name or organisation" POLICY_CONTACT="privacy@example.com" ./deploy-azure.sh …
set -euo pipefail

APP="${1:?usage: ./deploy-azure.sh <app-name> [region] [resource-group]}"
REGION="${2:-australiaeast}"
RG="${3:-dossier-rg}"
PLAN="${APP}-plan"
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "▸ Resource group $RG in $REGION"
az group create --name "$RG" --location "$REGION" --output none

echo "▸ App Service plan (Linux, B1: always on, supports WebSockets)"
az appservice plan create --resource-group "$RG" --name "$PLAN" --is-linux --sku B1 --output none

echo "▸ Web app $APP (Node 24)"
az webapp create --resource-group "$RG" --plan "$PLAN" --name "$APP" --runtime "NODE:24-lts" --output none
az webapp config set --resource-group "$RG" --name "$APP" \
  --web-sockets-enabled true --always-on true --min-tls-version 1.2 --ftps-state Disabled --output none
az webapp update --resource-group "$RG" --name "$APP" --https-only true --output none
# RELAY_NAME: the name signed requests are bound to, so they can't be replayed from another relay.
az webapp config appsettings set --resource-group "$RG" --name "$APP" \
  --settings SCM_DO_BUILD_DURING_DEPLOYMENT=false "RELAY_NAME=$APP.azurewebsites.net" \
  RELAY_DATA=/home/data WEBSITES_ENABLE_APP_SERVICE_STORAGE=true --output none
# RELAY_DATA (2.0): mailboxes and the file store kept on the app's /home storage, which survives
# restarts and is included in the plan.
if [[ -n "${POLICY_OPERATOR:-}" || -n "${POLICY_CONTACT:-}" ]]; then
  echo "▸ Privacy page operator and contact"
  az webapp config appsettings set --resource-group "$RG" --name "$APP" --output none \
    --settings "POLICY_OPERATOR=${POLICY_OPERATOR:-}" "POLICY_CONTACT=${POLICY_CONTACT:-}"
fi

echo "▸ Uploading relay (with its dependency included, so Azure doesn't need to install anything)"
ZIP="$(mktemp -d)/relay.zip"
(cd "$HERE" && npm ci --omit=dev --no-fund --no-audit >/dev/null && zip -qr "$ZIP" package.json package-lock.json server.js privacy.html node_modules)
az webapp deploy --resource-group "$RG" --name "$APP" --src-path "$ZIP" --type zip --output none

echo "▸ Checking health"
for i in $(seq 1 30); do
  if curl -fsS "https://$APP.azurewebsites.net/health" 2>/dev/null; then
    echo
    echo "✓ Relay is up. In Dossier on your Mac (Devices › Away from home), set:"
    echo "    wss://$APP.azurewebsites.net"
    echo "  Privacy policy: https://$APP.azurewebsites.net/privacy"
    exit 0
  fi
  sleep 10
done
echo "Relay didn't answer yet; check: az webapp log tail -g $RG -n $APP" >&2
exit 1
