#!/usr/bin/env bash
# Turns on push notifications for a Dossier relay on Azure. Run after deploy-azure.sh and `az login`.
#
#   ./setup-push.sh <app-name> <key-vault-name> <apns-key-id> <team-id> <bundle-id> [resource-group]
#
# Then upload your Apple push key (.p8) yourself; it never goes anywhere else:
#   az keyvault secret set --vault-name <key-vault-name> --name apns-key --file AuthKey_XXXXXXXXXX.p8
#   az webapp restart -g <resource-group> -n <app-name>
set -euo pipefail
APP="$1"; KV="$2"; KEY_ID="$3"; TEAM="$4"; TOPIC="$5"; RG="${6:-dossier-rg}"
LOC="$(az group show -n "$RG" --query location -o tsv)"

az keyvault show -n "$KV" -o none 2>/dev/null || \
  az keyvault create -g "$RG" -n "$KV" -l "$LOC" --enable-rbac-authorization true --retention-days 7 -o none
KVID="$(az keyvault show -n "$KV" --query id -o tsv)"
ME="$(az ad signed-in-user show --query id -o tsv)"
az role assignment create --assignee-object-id "$ME" --assignee-principal-type User \
  --role "Key Vault Secrets Officer" --scope "$KVID" -o none
PID="$(az webapp identity assign -g "$RG" -n "$APP" --query principalId -o tsv)"
az role assignment create --assignee-object-id "$PID" --assignee-principal-type ServicePrincipal \
  --role "Key Vault Secrets User" --scope "$KVID" -o none
az webapp config appsettings set -g "$RG" -n "$APP" -o none --settings \
  APNS_KEY_ID="$KEY_ID" APNS_TEAM_ID="$TEAM" APNS_TOPIC="$TOPIC" \
  "APNS_KEY=@Microsoft.KeyVault(VaultName=$KV;SecretName=apns-key)"
echo "✓ Push configured. Upload the .p8 to $KV (secret name apns-key), then restart the app."
