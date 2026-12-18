# hcsec-hunt: HCSEC-2026-64 multi-cloud hunting toolkit

`hcsec-hunt` is a read-only toolkit for investigating exposure to HashiCorp security bulletin HCSEC-2026-64. The bulletin covers the 5 December 2026 CI compromise and the HCP Terraform suspension on 9 December 2026. The toolkit does three things:

1. It collects audit evidence from AWS, Azure and Entra ID, GCP, Alibaba Cloud, GitHub and HCP Terraform into a hash-chained evidence store.
2. It normalizes that evidence into one event model and ties each automation API call back to the run, commit and change record that should explain it.
3. It applies 126 documented detection rules and reports findings, telemetry gaps and defensible negative statements.

It accompanies the playbook doc *HCSEC-2026-64 multi-cloud investigation playbook* and the threat-hunting matrix sheet. Both are generated from `hcsec_hunt/rules/catalog.yaml`.

> **Status.** All logic is unit-tested against synthetic data only. Nothing in this package has been run against a live tenant or production logs. See [Validation status](#validation-status) before relying on any output.

## Safety properties

| Property | How it is enforced |
|---|---|
| Read-only | Every HTTP collector goes through `ReadOnlyClient`, which rejects any method or URL outside a per-platform allow-list. AWS uses a botocore `before-call` hook that refuses any operation outside `READ_OPERATIONS`. Alibaba runs only allow-listed `aliyun` read commands. A test lints the query packs for write verbs. |
| No credential values | The state scanner, HCP Terraform inventory and trust review report attribute paths, variable names and key IDs. They never report values. Sensitive variables are written as `[REDACTED by hcsec-hunt]`. Request parameters whose names contain `token` or `key` are kept out of the collection log. |
| Evidence integrity | Raw responses are written once (`xb` mode, then `chmod 0444`) under `raw/<source>/`. Each file gets a SHA-256 entry in `manifest.jsonl`, and each manifest line hashes the previous line. `verify-evidence` re-hashes the files and checks the chain. |
| Collection timestamps and failures | `collection_log.jsonl` records every call: UTC time, endpoint, status, retries, missing permissions, and empty or truncated windows. Failures become `GAP-004` findings rather than silent omissions. |
| Absence is not safety | A rule can return "no suspicious activity observed" only when the telemetry it needs was collected for the full window. Otherwise the output is a telemetry gap (`GAP-001` to `GAP-005`) or `insufficient_evidence`. |
| Privacy | Human principals and IP addresses are pseudonymized with HMAC by default. `clear` mode requires a DPIA reference. Location fields from sign-in logs are dropped. Automation identities stay readable. |
| Approval | A run alone does not approve activity: `require_change_for_routine` defaults to true because HCP Terraform itself was breached and stolen tokens can start runs. Set it to false only where production runs carry no change records, and keep `TFC-RUN-001` clean. |
| Mainland-China residency | Events from `cn-*` regions (except `cn-hongkong`) are processed only when `residency.run_location: cn-mainland`. The Alibaba collector refuses mainland endpoints otherwise, and each skip is reported as `GAP-005`. |

**Privacy and DPIA.** Correlating human identities across sources, or reviewing an individual's activity, is high-risk processing under most privacy regimes and needs a DPIA through your privacy office first. Keep `human_principal_mode: pseudonymize` until one is approved. The automation-identity hunt does not need clear names.

## Install

Requires Python 3.10 or later (tested on 3.13).

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"            # core plus pytest and sqlglot
pip install -e ".[aws,azure,gcp]"   # optional SDKs for live collection
```

The Alibaba collector shells out to the `aliyun` CLI, which must already be configured for the target account.

## Workflow

### 1. Configure

1. Copy `config/investigation.example.yaml`, `config/baseline/identities.example.yaml` and `config/baseline/change_records.example.csv`.
2. Replace every placeholder. The identity inventory is the core of the hunt. For each automation identity, list its principal patterns, credential type, OIDC issuer and allowed subjects, the runs that may use it, its expected source ranges and regions, and its privilege tier.
3. Check the files:

```bash
export HCSEC_PSEUDONYM_KEY="$(openssl rand -hex 32)"   # keep it in your vault; needed to re-run consistently
hcsec-hunt validate-config --config config/investigation.yaml
hcsec-hunt export-identities --config config/investigation.yaml --out out/identities.csv   # Athena table, Sentinel watchlist, Splunk lookup
```

### 2. Preserve and collect (read-only)

**Preserve first.** The HCP Terraform audit trail keeps 14 days, and GitHub Git events keep 7 days. Run these two collectors before anything else, and ask HashiCorp to preserve audit trail and run records from 1 November 2026.

```bash
export TFE_TOKEN=...        # organization or audit-trail token (audit trail needs Standard or Premium edition)
hcsec-hunt collect hcp-terraform --config config/investigation.yaml --evidence ev/ --org EXAMPLE-ORG --inventory

export GITHUB_TOKEN=...     # classic PAT with read:audit_log for enterprise; org owner token for org; actions:read for runs
hcsec-hunt collect github --config config/investigation.yaml --evidence ev/ --org example-org --repos example-org/infra --with-jobs

export AZURE_ARM_TOKEN=... GRAPH_TOKEN=...   # or rely on azure-identity DefaultAzureCredential
hcsec-hunt collect azure --config config/investigation.yaml --evidence ev/ --subscriptions <sub-id> --tenant <tenant-id> --fic

export GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)"
hcsec-hunt collect gcp --config config/investigation.yaml --evidence ev/ --projects example-project

hcsec-hunt collect aws --config config/investigation.yaml --evidence ev/ --profile readonly --regions eu-west-1,us-east-1 --catalog-events --iam-trust
hcsec-hunt collect alibaba --config config/investigation.yaml --evidence ev/ --regions ap-southeast-1   # mainland regions only from a cn-mainland run
# Global events such as RAM changes are recorded in one region only: cn-hangzhou for China-site accounts,
# ap-southeast-1 for international-site accounts. Include that region; the mainland run owns cn-hangzhou.
hcsec-hunt verify-evidence --evidence ev/
```

Minimum read permissions:

| Platform | Permission |
|---|---|
| AWS | `cloudtrail:LookupEvents`, `DescribeTrails`, `GetTrailStatus`, `GetEventSelectors`, `ListTrails`; `iam:ListRoles`, `GetRole`, `ListOpenIDConnectProviders`, `GetOpenIDConnectProvider`, `ListUsers`, `ListAccessKeys`, `GetAccessKeyLastUsed` |
| Azure / Entra | Reader on each subscription (Activity Log); Graph `AuditLog.Read.All` and `Application.Read.All` |
| GCP | `roles/logging.viewer`; add `roles/logging.privateLogViewer` for Data Access logs (`GenerateAccessToken`, storage reads) |
| GitHub | Enterprise: classic PAT with `read:audit_log`. Organization: owner token with `read:audit_log`. Runs and jobs: `actions:read` |
| HCP Terraform | Organization or audit-trail token for the audit trail (user and team tokens are refused); read access to workspaces, runs and state versions |
| Alibaba | `AliyunActionTrailReadOnlyAccess`, `AliyunRAMReadOnlyAccess` |

Large estates should run the query packs in their SIEM (`queries/`) and import the exports. AWS Event History covers 90 days of management events per Region and does not include data events or organization trails.

### 3. Analyze offline

```bash
hcsec-hunt scan-repo ../infra --full-name example-org/infra --since 2026-11-01 --out out/repo-infra.json
hcsec-hunt scan-state --out out/state.json state/*.json            # state you are entitled to read; values are never output
hcsec-hunt review-trust --out out/trust.json ev/raw/aws_iam/*.json
hcsec-hunt analyze --config config/investigation.yaml --evidence ev/ \
  --input exports/sentinel_signins.json:entra_signin --input exports/athena.csv:cloudtrail \
  --tfc-inventory ev/raw/hcp_terraform/inventory.json --repo-scan out/repo-infra.json --out out/
```

`--input` takes `PATH` (source auto-detected) or `PATH:SOURCE`. Valid sources are `cloudtrail`, `azure_activity`, `entra_audit`, `entra_signin`, `gcp_audit`, `actiontrail`, `github_audit`, `hcp_terraform_audit`, `hcp_terraform_state`, `github_actions_runs`, `github_actions_jobs`, `hcp_terraform_runs` and `ci_runs`. `ci_runs` is generic CSV for Azure DevOps, GitLab or Jenkins. Accepted formats are JSON, JSON Lines, CSV and `.gz`.

### Outputs (`--out`)

| File | Contents |
|---|---|
| `findings_register.json`, `findings_register.csv` | Findings register: rule, class, severity, confidence, priority (P1 to P4), score factors, linked events, run and change, limitations, next step |
| `timeline.csv` | Every in-scope event with attribution and context flags (pseudonymized) |
| `identity_exposure_inventory.csv` | Every automation identity: activity, attribution, unattributed sessions, highest finding |
| `telemetry_gaps.csv` | Missing scopes, windows, log types and permissions |
| `executive_summary.md` | Report template filled with counts, top findings and a per-platform statement: either "No suspicious activity observed within available telemetry" with its limits, or the reason that statement cannot be made. No conclusions are written for you. |
| `normalized_events.jsonl` | Normalized events (pseudonymized) |

Finding classes are `suspicious`, `legitimate_unusual`, `unverified_exposure` and `telemetry_gap`. Code never assigns `confirmed_malicious`; only an analyst can, with evidence attached.

## Validation status

| Component | What was done | What was not done |
|---|---|---|
| Correlation, rules engine, scoring, reports | 443 pytest cases on synthetic data. These include the brief's 10 required cases, and a positive and a negative sample for every catalogue rule | Not run on real logs |
| Normalizers (CloudTrail, Activity Log, Entra, GCP, ActionTrail, GitHub, HCP Terraform, generic CI) | Tested on synthetic records shaped from vendor documentation samples | Field paths for the 26 rules marked `needs_live` are unconfirmed |
| Collectors | Tested against mocked HTTP responses, the botocore Stubber and a fake `aliyun` runner, covering pagination, 429/5xx retry, rate-limit reset, permission errors and the allow-list | Never called a live API |
| `queries/aws/athena_cloudtrail.sql`, `queries/gcp/bigquery.sql` | Parsed with sqlglot (Trino and BigQuery dialects) | Not executed; table and column names follow the AWS and Google default schemas |
| `queries/azure/*.kql` | Parsed with the Kusto.Language parser (`@kusto/language-service-next` 12.4.1) | Not executed; parse checks syntax, not table or column existence |
| `queries/*/cli.sh`, `queries/hcp_terraform/api.sh` | `bash -n` and `shellcheck -S warning` are clean | Not run |
| `queries/alibaba/sls_actiontrail.sql` | The SQL half of each statement is parsed with sqlglot (Presto dialect). The parser is lenient and catches gross errors only | The search half before the pipe is not checked; not executed |
| `queries/splunk/hunts.spl`, `queries/gcp/logging_filters.txt` | Reviewed by hand | No offline parser available; not syntax-checked |
| `queries/azure/Export-HcsecAzureEvidence.ps1` | Written by hand | **Not tested.** Neither parsed nor run |
| Event names and field paths | An independent reviewer re-checked the 84 rules that name events against vendor documentation: 44 were confirmed, 26 were wrong and have been corrected, and 14 could not be confirmed. Rule `basis` is now `verified_doc` for 100 rules and `needs_live` for 26 | The 26 `needs_live` rules depend on a field that only a live export can confirm. See `docs/verification.md` |

To reproduce: run `python -m pytest tests/ -q`. The KQL parse tests need Node.js and the Kusto parser: run `npm install @kusto/language-service-next@12.4.1` in the toolkit root, or point `KUSTO_NODE_MODULES` at an existing `node_modules`. Without them those two tests skip. The shell checks use `shellcheck` when it is on the PATH.

### Before a production run

1. Compare the event names in a sample of your own logs with the catalogue. On AWS, `collect aws --catalog-events` looks up every event name the catalogue uses. Elsewhere, run the query packs over a short window and check that each rule's source returns rows.
2. Feed the recorded logs of one past, approved HCP Terraform apply and one past GitHub deploy through `analyze`. Do not start a new deployment for this. Both must come out attributed and quiet. This is the live counterpart of required case 1.
3. Open `telemetry_gaps.csv` and close or accept each gap before writing any negative finding.

## Layout

```
hcsec_hunt/            package (schema, evidence, privacy, config, baseline, normalize/, correlate, rules/, scenarios, score, report, scanners/, collectors/, cli)
hcsec_hunt/rules/catalog.yaml   126 rules: the single source for engine, matrix and query anchors (@rule ID)
queries/               SIEM and CLI query packs per platform, plus the IOC list
docs/verification.md   independent check of event names and field paths, with corrections and sources
config/                example configuration, identity inventory and change records (placeholders only)
tests/                 synthetic-data tests and the KQL parser bridge
```

## Sources

Checked on 14 Dec 2026. `docs/verification.md` lists the vendor pages behind each corrected rule.

- HashiCorp HCSEC-2026-64 bulletin (updated 11 Dec 2026): https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-11-2026/78844
- HashiCorp status page incident (HCP Terraform, HCP Waypoint): https://status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W
- HCP Terraform audit trails API (14-day retention, token types, event types): https://developer.hashicorp.com/terraform/cloud-docs/api-docs/audit-trails
- GitHub audit log events for an enterprise: https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise
- Microsoft Entra audit activity reference: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
- Azure Activity Log schema: https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log-schema
- Google Cloud IAM credentials audit logging: https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds
- Google Cloud workload identity federation log examples: https://docs.cloud.google.com/iam/docs/audit-logging/examples-workload-identity
- Google Cloud log storage and retention: https://docs.cloud.google.com/logging/docs/store-log-entries
- Alibaba Cloud RAM API endpoint: https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-endpoint
- Alibaba Cloud ActionTrail audit events of IMS: https://www.alibabacloud.com/help/en/actiontrail/product-overview/audit-events-of-ims
- Third-party research, not confirmed by HashiCorp: Aikido (https://aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk), Corgea (https://corgea.com/research/hashicorp-ci-bot-accounts-release-signing-secrets-theft-december-2026), BleepingComputer on wfx-loot (https://bleepingcomputer.com/news/security/hackers-compromise-4-800-github-accounts-to-steal-cloud-credentials)

## Agent skills

`Skills v0.9/` holds ten agent skills that package this investigation method for reuse in any CI/CD or IaC vendor breach. Each `.skill` file is a zip with a `SKILL.md`, references and small read-only scripts. See `Skills v0.9/skill-set-plan.md` for what each skill does and `Skills v0.9/release-log.md` for status. They are a 0.9 pre-release.

Background and lessons learned: [Hunting a vendor breach, then turning the hunt into skills](https://securebyjitendra.in/insights/hunting-a-vendor-breach-with-skills).

## How it was built

Built with Claude as a coding and drafting partner. Design, review and validation are mine.

## Disclaimer

This is an independent personal project. It is not affiliated with, endorsed by or reviewed by HashiCorp, IBM or any cloud provider, and it reflects no employer's views. Incident facts are as of the dates stated and may have changed; check the vendor's current bulletin. Third-party research is labelled as such. The toolkit is provided as is, without warranty: validate it in your own environment before relying on any output (see Validation status).

## License

MIT. See `LICENSE`.
