#!/usr/bin/env bash
# hcsec-hunt: read-only AWS CLI lookups (CloudTrail Event History and IAM trust inventory).
# Event History holds 90 days of management events per Region; LookupEvents allows 2 requests per second.
# For organization trails, S3 data events or large volumes use athena_cloudtrail.sql instead.
# Status: syntax checked with bash -n and shellcheck; commands need a live run.
set -euo pipefail

REGIONS="${REGIONS:-eu-west-1 us-east-1}"
START="${START:-2026-11-01T00:00:00Z}"
END="${END:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
OUT="${OUT:-./aws-evidence}"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
mkdir -p "$OUT"

lookup() {  # lookup KEY VALUE: one attribute per call, all pages, every Region
  local key="$1" value="$2"
  for region in $REGIONS; do
    aws cloudtrail lookup-events --region "$region" --start-time "$START" --end-time "$END" \
      --lookup-attributes "AttributeKey=${key},AttributeValue=${value}" --output json \
      > "$OUT/${ACCOUNT}-${region}-${value}.json"
    sleep 1
  done
}

# @rule AWS-IAM-001
for name in CreateAccessKey UpdateAccessKey CreateLoginProfile UpdateLoginProfile CreateServiceSpecificCredential UploadSSHPublicKey; do
  lookup EventName "$name"
done

# @rule AWS-STS-001
lookup EventName AssumeRoleWithWebIdentity

# @rule AWS-LOG-001
for name in StopLogging DeleteTrail UpdateTrail PutEventSelectors; do lookup EventName "$name"; done

# @rule NHI-003 Role trust policies for review-trust (read-only)
aws iam list-roles --output json > "$OUT/${ACCOUNT}-roles.json"
aws iam list-open-id-connect-providers --output json > "$OUT/${ACCOUNT}-oidc-providers.json"
for arn in $(aws iam list-open-id-connect-providers --query 'OpenIDConnectProviderList[].Arn' --output text); do
  aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$arn" --output json \
    > "$OUT/${ACCOUNT}-oidc-$(basename "$arn").json"
done
echo "Review trust with: hcsec-hunt review-trust $OUT/${ACCOUNT}-roles.json --out trust-review.json"
