#!/usr/bin/env bash
# hcsec-hunt: read-only Alibaba Cloud ActionTrail lookups with the aliyun CLI.
# LookupEvents covers the last 90 days per region, at most 50 events per page.
# Mainland-China regions (cn-*, except cn-hongkong): run from an approved host in China and keep output there.
# Status: syntax checked with bash -n and shellcheck; commands need a live run.
set -euo pipefail

REGION="${REGION:-eu-central-1}"
START="${START:-2026-11-01T00:00:00Z}"
END="${END:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
OUT="${OUT:-./alibaba-evidence}"
mkdir -p "$OUT"

lookup() {  # lookup EVENT_NAME: pages through LookupEvents for one event name
  local name="$1" token="" page=0
  while :; do
    local args=(actiontrail LookupEvents --region "$REGION" --StartTime "$START" --EndTime "$END" --MaxResults 50
                --LookupAttribute.1.Key EventName --LookupAttribute.1.Value "$name")
    if [[ -n "$token" ]]; then args+=(--NextToken "$token"); fi
    aliyun "${args[@]}" > "$OUT/${REGION}-${name}-${page}.json"
    token="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("NextToken") or "")' "$OUT/${REGION}-${name}-${page}.json")"
    page=$((page + 1))
    [[ -z "$token" ]] && break
  done
}

# @rule ALI-RAM-001
lookup CreateAccessKey
lookup UpdateAccessKey

# @rule ALI-RAM-002
for name in AttachPolicyToUser AttachPolicyToRole AttachPolicyToGroup CreatePolicyVersion SetDefaultPolicyVersion CreatePolicy; do
  lookup "$name"
done

# @rule ALI-RAM-003
for name in UpdateRole CreateRole CreateUser CreateLoginProfile UpdateLoginProfile; do lookup "$name"; done

# @rule ALI-STS-001
for name in AssumeRole AssumeRoleWithOIDC AssumeRoleWithSAML; do lookup "$name"; done

# @rule ALI-LOG-001
for name in DeleteTrail StopLogging UpdateTrail; do lookup "$name"; done

# Inventory for trust review (NHI-003): RAM roles and OIDC providers
aliyun ram ListRoles > "$OUT/ram-roles.json"
aliyun ram ListOIDCProviders > "$OUT/ram-oidc-providers.json"
