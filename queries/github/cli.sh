#!/usr/bin/env bash
# hcsec-hunt: read-only GitHub audit log and Actions hunts with the gh CLI.
# Audit log REST API: GitHub Enterprise Cloud; 180 days of web events, 7 days of Git events unless
# streamed; 1,750 queries per hour per user and IP. Enterprise endpoints need a classic PAT with
# read:audit_log. workflows.* events appear only in the API, stream and exports, not the web UI.
# Status: syntax checked with bash -n and shellcheck; commands need a live run.
set -euo pipefail

ORG="${ORG:-example-org}"
SINCE="${SINCE:-2026-11-01}"
UNTIL="${UNTIL:-$(date -u +%Y-%m-%d)}"
OUT="${OUT:-./github-evidence}"
mkdir -p "$OUT"

audit() {  # audit NAME PHRASE: all pages of one audit-log search
  local name="$1" phrase="$2"
  gh api --paginate --method GET "/orgs/${ORG}/audit-log" \
    -f phrase="${phrase} created:${SINCE}..${UNTIL}" -f include=all -f per_page=100 > "$OUT/audit-${name}.json"
}

# @rule GH-WF-001 Jobs that received secrets (filter job_workflow_ref for unprotected branches)
audit prepared_jobs "action:workflows.prepared_workflow_job"

# @rule GH-WF-002 Deleted workflow runs
audit deleted_runs "action:workflows.delete_workflow_run"

# @rule GH-WF-003 Workflow runs created (filter head_branch and actor)
audit created_runs "action:workflows.created_workflow_run"

# @rule GH-WF-004 Re-runs (dispatches are in created_runs with event workflow_dispatch)
audit reruns "action:workflows.rerun_workflow_run"

# @rule GH-WF-005 Runner placement is in prepared_jobs (runner_group_name, is_hosted_runner)
jq -r '.[] | [.created_at, .repo, .job_workflow_ref, .runner_group_name, .is_hosted_runner] | @tsv' \
  "$OUT/audit-prepared_jobs.json" > "$OUT/runner-placement.tsv" || true

# @rule GH-SEC-001
audit secrets "action:org.create_actions_secret action:org.update_actions_secret action:repo.create_actions_secret action:repo.update_actions_secret action:environment.create_actions_secret action:environment.update_actions_secret"

# @rule GH-ENV-001
audit environments "action:environment.remove_protection_rule action:environment.update_protection_rule action:environment.delete"

# @rule GH-BP-001
audit branch_protection "action:protected_branch.destroy action:protected_branch.policy_override action:repository_ruleset.destroy action:repository_ruleset.update"

# @rule GH-RUN-001
audit runners "action:org.register_self_hosted_runner action:repo.register_self_hosted_runner action:org.runner_group_updated action:org.runner_group_runners_added"

# @rule GH-ACT-001
audit actions_settings "action:org.update_actions_settings action:org.set_default_workflow_permissions action:org.set_fork_pr_workflows_policy action:org.set_actions_retention_limit"

# @rule GH-APP-001
audit apps "action:integration_installation.create action:integration_installation.version_updated action:integration_installation.repositories_added"

# @rule GH-TOK-001
audit tokens "action:personal_access_token.access_granted action:personal_access_token.request_created"

# @rule GH-KEY-001
audit keys "action:public_key.create action:public_key.update"

# @rule GH-OAUTH-001
audit oauth "action:org.disable_oauth_app_restrictions action:org.oauth_app_access_approved"

# @rule GH-REPO-001
audit repo_exposure "action:repo.access action:repo.transfer action:repo.download_zip"

# @rule GH-GIT-001 Git events (7-day retention unless streamed)
audit git "action:git.clone action:git.fetch"

# @rule GH-INT-001 Activity by the HCP Terraform integration (edit the actor name)
audit hcp_terraform_integration "actor:terraform-cloud[bot]"

# @rule GH-ORG-001
audit member_roles "action:org.update_member"

# @rule IOC-002 HashiCorp bot accounts and wfx-loot branches inside your organization
audit hashicorp_bots "actor:hashibot-web"
audit hashicorp_bots2 "actor:hc-github-team-secure-vault-core"
gh search prs --owner "$ORG" "docs: dependency audit notes" --json url,author,createdAt > "$OUT/wfx-loot-prs.json" || true

# @rule CI-PIPE-001 Runs per repository for the window (feed to hcsec-hunt analyze)
for repo in $(gh repo list "$ORG" --limit 1000 --json nameWithOwner --jq '.[].nameWithOwner'); do
  gh api --paginate --method GET "/repos/${repo}/actions/runs" -f created="${SINCE}..${UNTIL}" -f per_page=100 \
    > "$OUT/runs-${repo//\//_}.json"
done

# @rule CI-PIPE-002 Scan the default-branch checkout of each infrastructure repository
echo "Run: hcsec-hunt scan-repo PATH --full-name ${ORG}/REPO --since ${SINCE} --until ${UNTIL} --out scan.json"

# @rule CI-SUP-001 Actions references to hashicorp/* that are not pinned to a commit SHA
gh search code --owner "$ORG" "uses: hashicorp/" --json path,repository,url > "$OUT/hashicorp-actions.json" || true

# @rule CI-SUP-002 Lock files changed in the window come from scan-repo --since/--until
# @rule CI-SUP-003 Risky triggers come from scan-repo

# OIDC subject claim template for the organization (custom templates change what cloud trust sees)
gh api "/orgs/${ORG}/actions/oidc/customization/sub" > "$OUT/oidc-sub-template.json" || true
