#!/usr/bin/env bash
# hcsec-hunt: read-only Azure CLI exports (Activity Log, RBAC, app federation) for offline analysis.
# Activity Log keeps 90 days; Entra audit and sign-in logs keep 7 (Free) or 30 (P1/P2) days unless exported.
# Status: syntax checked with bash -n and shellcheck; commands need a live run.
set -euo pipefail

SUBSCRIPTIONS="${SUBSCRIPTIONS:-$(az account list --query '[].id' --output tsv)}"
START="${START:-2026-11-01T00:00:00Z}"
OUT="${OUT:-./azure-evidence}"
mkdir -p "$OUT"

# @rule AZ-RBAC-001
for sub in $SUBSCRIPTIONS; do
  az monitor activity-log list --subscription "$sub" --start-time "$START" --max-events 100000 --output json \
    > "$OUT/activity-${sub}.json"
  az role assignment list --subscription "$sub" --all --include-inherited --output json > "$OUT/rbac-${sub}.json"
done

# @rule AZ-ENTRA-002 Federated identity credentials on every app registration (input for review-trust)
az ad app list --all --query '[].{id:id, appId:appId, name:displayName}' --output json > "$OUT/apps.json"
for app in $(az ad app list --all --query '[].id' --output tsv); do
  az ad app federated-credential list --id "$app" --output json > "$OUT/fic-${app}.json"
done

# @rule AZ-MI-001 Federated credentials on user-assigned managed identities
for sub in $SUBSCRIPTIONS; do
  az identity list --subscription "$sub" --query '[].{id:id, name:name, rg:resourceGroup}' --output json > "$OUT/mi-${sub}.json"
done

# @rule AZ-SIGNIN-004 Service principal sign-ins through Graph (beta), first page; follow @odata.nextLink
az rest --method get \
  --url "https://graph.microsoft.com/beta/auditLogs/signIns?\$filter=createdDateTime ge ${START} and signInEventTypes/any(t: t eq 'servicePrincipal')" \
  --output json > "$OUT/sp-signins-page0.json"
