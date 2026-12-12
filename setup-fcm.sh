#!/usr/bin/env bash
# Turns on Android push notifications (Firebase Cloud Messaging) for a Dossier relay on Azure.
# Run after deploy-azure.sh and `az login`. Uses the same Key Vault as setup-push.sh (Apple).
#
#   ./setup-fcm.sh <app-name> <key-vault-name> [resource-group]
#
# Then upload the Firebase service account key yourself (Firebase console › Project settings ›
# Service accounts › Generate new private key); it never goes anywhere else:
#   az keyvault secret set --vault-name <key-vault-name> --name fcm-service-account --file <the .json file>
#   az webapp restart -g <resource-group> -n <app-name>
# Delete the downloaded .json afterwards. https://<app-name>.azurewebsites.net/health then shows android=on.
set -euo pipefail
APP="$1"; KV="$2"; RG="${3:-dossier-rg}"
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
  "FCM_SERVICE_ACCOUNT=@Microsoft.KeyVault(VaultName=$KV;SecretName=fcm-service-account)"
echo "✓ Android push configured. Upload the service account .json to $KV (secret name fcm-service-account), then restart the app."
