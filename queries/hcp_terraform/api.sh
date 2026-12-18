#!/usr/bin/env bash
# hcsec-hunt: read-only HCP Terraform API calls with curl.
# HCP Terraform keeps 14 days of audit trail (Standard and Premium editions; organization or audit-trail
# token). The service was suspended on 9 Dec 2026; run this as soon as it returns, and ask HashiCorp
# to preserve your organization's audit trail and run history in the meantime.
# The python3 -m hcsec_hunt collector does the same with pagination, coverage records and redaction.
# Status: syntax checked with bash -n and shellcheck; commands need a live run.
set -euo pipefail

HOST="${HOST:-app.terraform.io}"
ORG="${ORG:-EXAMPLE-ORG}"
SINCE="${SINCE:-2026-11-01T00:00:00.000Z}"
OUT="${OUT:-./tfc-evidence}"
: "${TFE_TOKEN:?set TFE_TOKEN to an organization or audit-trail token}"
mkdir -p "$OUT"

api() {  # api PATH [QUERY]: one GET, saved by name
  curl --silent --show-error --fail --header "Authorization: Bearer ${TFE_TOKEN}" \
       --header "Content-Type: application/vnd.api+json" "https://${HOST}/api/v2/$1${2:+?$2}"
}

# @rule TFC-VAR-001 @rule TFC-TOK-001 @rule TFC-VCS-001 @rule TFC-REG-001 @rule TFC-AUTH-001 Audit trail pages
page=1
while :; do
  api "organization/audit-trail" "since=${SINCE}&page%5Bnumber%5D=${page}&page%5Bsize%5D=1000" > "$OUT/audit-${page}.json"
  next="$(jq -r '.pagination.next_page // empty' "$OUT/audit-${page}.json")"
  [[ -z "$next" ]] && break
  page="$next"
done

# @rule TFC-RUN-001 @rule TFC-RUN-002 Runs per workspace (newest first)
api "organizations/${ORG}/workspaces" "page%5Bsize%5D=100" > "$OUT/workspaces.json"
for ws in $(jq -r '.data[].id' "$OUT/workspaces.json"); do
  api "workspaces/${ws}/runs" "page%5Bsize%5D=100" > "$OUT/runs-${ws}.json"
done

# @rule TFC-STATE-001 State version metadata (no state content is downloaded)
for name in $(jq -r '.data[].attributes.name' "$OUT/workspaces.json"); do
  api "state-versions" "filter%5Bworkspace%5D%5Bname%5D=${name}&filter%5Borganization%5D%5Bname%5D=${ORG}" \
    > "$OUT/state-versions-${name}.json"
done

# @rule NHI-001 Variable keys and sensitive flags; values are dropped before anything is written
for ws in $(jq -r '.data[].id' "$OUT/workspaces.json"); do
  api "workspaces/${ws}/vars" | jq '{data: [.data[] | {id, key: .attributes.key, category: .attributes.category, sensitive: .attributes.sensitive}]}' \
    > "$OUT/vars-${ws}.json"
done
api "organizations/${ORG}/varsets" > "$OUT/varsets.json"
api "organizations/${ORG}/agent-pools" > "$OUT/agent-pools.json"
api "organizations/${ORG}/oauth-clients" | jq '{data: [.data[] | {id, provider: .attributes["service-provider"], url: .attributes["http-url"]}]}' \
  > "$OUT/oauth-clients.json"
