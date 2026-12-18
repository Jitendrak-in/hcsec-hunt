# HCSEC-2026-64 multi-cloud investigation playbook: a worked example

Dec 14, 2026 · Jitendra Kumar

## Status and scope

This is a worked example of how an organization could investigate its exposure to a breached CI/CD or infrastructure-as-code vendor, using HashiCorp's HCSEC-2026-64 as the case. It covers verified incident facts, an investigation design and hunting procedures for seven workstreams. It is not a record of any organization's investigation and holds no enterprise data, identities or findings. Every account, workspace, identity and role named in it is a placeholder; adapt them to your own teams and inventory.

- **Incident facts** were checked on 14 Dec 2026 against HashiCorp's bulletin (update of 11 Dec, 18:25 UTC) and status page. Third-party research appears only where labelled as such.
- **Companion artifacts:** the [threat-hunting matrix](https://github.com/Jitendrak-in/hcsec-hunt/blob/main/docs/HCSEC-2026-64%20threat-hunting%20matrix.xlsx), with one row per detection rule (126 rules), and a read-only toolkit with unit tests. Section D records what was tested and what still needs live validation.
- **Times** are UTC. **Hunting window:** 1 Nov 2026 to the run date, extended backwards when an identity's history calls for it.
- **Finding classes:** Confirmed malicious (analyst decision only) · Suspicious · Legitimate but unusual · Unverified exposure · Telemetry gap.
- **Privacy:** correlating human identities across sources (developers, token owners, interactive sign-ins) is high-risk processing and needs a DPIA via your privacy office before it runs on live data. The toolkit pseudonymizes human principals by default and keeps mainland-China logs in-region.

## A. Incident intelligence baseline

HashiCorp confirms malicious CI activity detected on 5 Dec and unauthorized access inside HCP Terraform on 9 Dec, and says on 11 Dec that a small subset of customers was impacted and notified directly. It has not linked the two events, named the access vector, given a start time, or said which customer data was touched ([HCSEC-2026-64](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-11-2026/78844)).

### Timeline

| Date (UTC) | Event | Source |
| --- | --- | --- |
| 11 Dec, 18:25 | Small subset of customers impacted and notified directly; HCP Terraform stays suspended for security hardening | [HashiCorp bulletin](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-11-2026/78844) |
| 9 Dec, 16:13 | Unauthorized access found inside HCP Terraform; update posted saying the service had been suspended (the exact stop time is not published). Status page lists HCP Terraform and HCP Waypoint as affected components | Bulletin; [status page](https://status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W) |
| 8 Dec, 21:49 | No evidence the Signore1 signing key was compromised or exfiltrated; no unauthorized successful release signing 4–8 Dec; Vault binaries verified | Bulletin |
| 7 Dec, 18:51 | Bulletin published; new releases restricted; IOCs and customer precautions issued | Bulletin |
| 7 Dec | Two HashiCorp bot accounts reported pushing secret-stealing workflows to 12 repositories | [Aikido](https://aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk) (third party) |
| 5 Dec, from 13:59 | Malicious branches pushed from the bot accounts; HashiCorp detects the CI activity the same day | Aikido, [Corgea](https://corgea.com/research/hashicorp-ci-bot-accounts-release-signing-secrets-theft-december-2026) (third party); bulletin |
| 10–12 Nov | wfx-loot: 4,837 hijacked GitHub accounts probe 61,764 repositories for write access to plant a CI secret stealer. Separate campaign, same technique, no public link to HashiCorp | [BleepingComputer](https://bleepingcomputer.com/news/security/hackers-compromise-4-800-github-accounts-to-steal-cloud-credentials) (third party) |

### Scope as HashiCorp states it

| Area | Status |
| --- | --- |
| HCP Terraform | Unauthorized access confirmed; suspended since 9 Dec; affected customers notified |
| HCP Waypoint | Affected component on the status page; the bulletin does not mention it |
| HashiCorp CI systems | Malicious activity on 5 Dec; affected credentials being rotated, completion not stated |
| Self-managed Vault, Terraform, Packer, Boundary, Consul, Nomad | Not impacted by the HCP Terraform access |
| releases.hashicorp.com and IBM Passport Advantage | Releases verified authentic |
| HashiCorp-maintained providers (AWS, Azure, GCP) and Vault plugins | Release integrity verified |
| Third-party, community and partner providers | Out of scope, so not assessed by HashiCorp |

### Indicators of compromise

Only the first five rows are HashiCorp's official IOCs. The rest come from third-party analysis and HashiCorp has not confirmed them; CodeAnt reports a third account and 13 repositories, so sources disagree on the count.

| Indicator | Type | Where to hunt | Source |
| --- | --- | --- | --- |
| 154.192.25\[.\]245 | IP | Cloud audit source IPs, proxy, firewall, DNS | HashiCorp |
| 32.197.127\[.\]15 | IP (exfil on ports 8443, 18739) | Same, plus CI runner egress | HashiCorp; Aikido |
| 84.75.40\[.\]249 | IP | Same | HashiCorp |
| euploading\[.\]com | Domain | DNS, proxy, CI job logs | HashiCorp |
| app.lhr\[.\]life (and subdomains) | Tunnel domain | DNS, proxy, CI job logs | HashiCorp; Aikido |
| hc-github-team-secure-vault-core, hashibot-web | HashiCorp bot accounts | GitHub audit log: any action in enterprise orgs | Aikido |
| 82.47.0\[.\]124 | IP | Cloud audit, proxy | Aikido |
| webhook.site | Exfil endpoint | DNS, proxy, CI job logs | Aikido |
| probe-NNNN-\*, ci/envprobe-\*, ci/awsex-\*, ci/preview-env-\* | Branch patterns | GitHub branches, workflow runs | Aikido |
| zz-probe-\*.yml, ci-exfil-17396.yml | Workflow files | Repository history, run history | Aikido |
| curl/8.18.0 | User agent | Cloud audit user agent | Aikido |
| wfx-docs branch; PR title "docs: dependency audit notes" | wfx-loot pattern | GitHub audit log, PR history | [techjacksolutions](https://techjacksolutions.com/?p=107755) |
| 89695abb392d5cfd4972672961e644bb46baa98aa1ed7173c2a2816c762735cf | wfx-loot stealer SHA-256 | Repository content, runner file scans | techjacksolutions |

### What the CI compromise put at risk

Aikido's run-log analysis reports release keys, Signore credentials, an Artifactory token and a Terraform Registry sync token leaving CI, plus payloads that requested GitHub OIDC tokens for AWS, Azure, Google Cloud and HashiCorp's CI Vault. HashiCorp's 8 Dec review found no unauthorized signing, so the residual supply-chain risk sits in releases after that window and in channels HashiCorp did not verify: third-party providers, mirrors and unpinned GitHub Actions.

### Unknowns that shape the hunt

- How the attacker entered HCP Terraform, and whether that connects to the CI compromise.
- Which customer data was accessed: state, workspace variables, variable sets, API tokens, VCS OAuth tokens, agent tokens.
- Whether HCP Terraform's workload-identity signing keys, which cloud roles trust for dynamic credentials, were within reach. The bulletin is silent.
- When the access began.
- Whether rotation of the stolen CI credentials is finished.
- When service returns; until then customers cannot pull HCP Terraform audit trails or run history themselves.

### Enterprise exposure paths

| Path | Why it matters | Where it is hunted |
| --- | --- | --- |
| Secrets held in HCP Terraform: sensitive variables, variable sets, state, tokens | They sit in the breached service | W6, W7; rotation decision |
| Dynamic-credential trust in app.terraform.io | Cloud roles accept tokens HCP Terraform signs; abuse looks like a normal run | W1–W3: role use with no run, and any use after the suspension (reported at 9 Dec 16:13) |
| VCS connection (GitHub OAuth app or GitHub App) | HCP Terraform holds tokens that reach enterprise repositories | W5: integration activity outside runs, any write by it |
| Self-hosted HCP Terraform agents | Agents run inside the enterprise network with local credentials | W6: agent pools, agent tokens, agent hosts |
| Supply chain: providers, binaries, setup-terraform and other actions | Release credentials stolen; third-party providers not assessed | W6, Scenario I |
| The same technique against enterprise GitHub | Automation tokens push branch workflows that harvest secrets and OIDC tokens; wfx-loot ran inside the window | W5, Scenario D |

## Investigation architecture

Every cloud API call by an automation identity is tested against one question: was it made by the expected identity, from the expected execution environment, under the expected authorization, as part of the expected workflow? The answer comes from rebuilding the chain below for each call. A matching identity name alone proves nothing.

&#91;embedded content: provenance chain · 8 links, 7 join keys\]

Each arrow names the record field that joins two links. When telemetry lacks a join key, the call is reported as a telemetry gap, never cleared.

### Unified event model: native field mapping

| Unified field | AWS CloudTrail | Azure Activity Log / Entra | Google Cloud Audit Logs | Alibaba ActionTrail | GitHub audit log |
| --- | --- | --- | --- | --- | --- |
| Time (UTC) | eventTime | time / createdDateTime | timestamp | eventTime | @timestamp (ms) |
| Principal | userIdentity.arn; sessionContext.sessionIssuer.arn | Claims appid + objectidentifier; Entra initiatedBy | authenticationInfo.principalEmail or principalSubject | userIdentity.principalId, userName | actor |
| Principal type | userIdentity.type | Claims idtyp; sign-in event type | gserviceaccount.com suffix; principal:// prefix | userIdentity.type | programmatic\_access\_type |
| Session key | userIdentity.accessKeyId | Claims uti = sign-in UniqueTokenIdentifier | serviceAccountDelegationInfo | userIdentity.accessKeyId | hashed\_token |
| Federated subject | userName when type is WebIdentityUser | Federated credential (sign-in credential type) | principalSubject (raw sub on token exchange); principal:// form in metadata.mapped\_principal | AssumeRoleWithOIDC request | Not logged (GitHub is the issuer) |
| Source IP | sourceIPAddress | callerIpAddress / ipAddress | requestMetadata.callerIp | sourceIpAddress | actor\_ip (IP disclosure must be on) |
| User agent | userAgent | Sign-in userAgent only | requestMetadata.callerSuppliedUserAgent | userAgent | user\_agent |
| Operation | eventSource + eventName | operationName / activityDisplayName | serviceName + methodName | serviceName + eventName | action |
| Target | resources\[\], requestParameters | resourceId / targetResources | resourceName | referenced resources, requestParameters | repo, org |
| Result | errorCode | status / result | status.code | errorCode | — |
| Record ID | eventID | eventDataId, correlationId / id | insertId | eventId | \_document\_id |

### Attribution states

| State | Meaning | Default class |
| --- | --- | --- |
| Attributed and approved | Every link holds, change record in scope | Legitimate; Legitimate but unusual if a rule also fired |
| Attributed, no change | Run found, no change record covers it | Suspicious until the change owner confirms |
| Unattributed | Automation identity acted with no run inside tolerance, and run history for that identity is complete | Suspicious (Scenario A) |
| Insufficient evidence | Run history or a join key is missing | Telemetry gap |
| Not applicable | Human or unknown principal | Assessed by other rules |

### Classification and confidence

- **Confirmed malicious** is an analyst decision. It needs two independent lines of evidence, for example an IOC match plus a privileged action with no run behind it.
- **Suspicious:** a rule fired and attribution failed, or the deviation has no explanation yet.
- **Legitimate but unusual:** a rule fired but every link holds, or an emergency change is independently evidenced.
- **Unverified exposure:** a credential or dataset could have been exposed (for example a secret held in HCP Terraform) and there is no evidence of use.
- **Telemetry gap:** the question cannot be answered from the logs available.
- **Confidence:** High needs at least two independent signals and a complete chain; Medium is one strong signal with complete telemetry; Low is a single heuristic or partial telemetry.
- **Time tolerance:** run windows are widened by 15 minutes each side by default, configurable per platform for clock skew and delivery delay.

## Evidence preservation comes first

Evidence from the 5 Dec CI compromise has already aged out of 7-day stores, and the HCP Terraform audit trail drops it on 19 Dec while customers cannot reach the service. Preservation therefore runs before, and alongside, every hunt.

&#91;embedded content: vendor documentation, default retention per store · as of 14 Dec 2026\]

The HCP Terraform clock assumes retention keeps running during the suspension; HashiCorp has not said either way. Events from the start of the hunting window (1 Nov) and from wfx-loot (10–12 Nov) survive in 30-day stores only where they were already exported to a SIEM or archive.

| Store | Preserve now | Notes | Owner |
| --- | --- | --- | --- |
| HCP Terraform audit trail, runs, state versions | Ask HashiCorp in writing to preserve and hand over the organization's audit trail, run history and state-version history from 1 Nov; pull them through the API as soon as service returns | Audit trail exists only on Standard and Premium editions and needs an organization or audit-trail token | Terraform platform owner |
| GitHub Git events | Confirm the enterprise audit-log stream and its SIEM retention; export what remains | Without streaming, Git events before 7 Dec are gone | DevSecOps |
| GitHub audit log, web events | Export JSON from 1 Nov, including workflows.\* events, which only the API, stream and exports carry | Enterprise endpoint needs a classic PAT with read:audit\_log; 1,750 queries per hour | DevSecOps |
| GitHub Actions logs and artifacts | Download logs for every run in the window that touched cloud credentials or OIDC | Retention follows the org or repository setting; search workflows.delete\_workflow\_run for removed runs | DevSecOps |
| Entra ID sign-in and audit logs | Export service-principal and managed-identity sign-ins plus audit logs; confirm Log Analytics retention | Free tenants keep 7 days, so most enterprises rely on P1/P2 or an export | IAM |
| Google Cloud \_Default bucket | Copy Data Access entries for IAM credentials, STS, Secret Manager and Cloud Storage to a locked bucket or BigQuery | Data Access logs are off by default except BigQuery, so many projects hold none | Cloud security |
| Google Cloud \_Required bucket | Export Admin Activity entries for analysis | Fixed 400-day retention; not at risk | Cloud security |
| AWS CloudTrail | Confirm organization-trail S3 or CloudTrail Lake retention for every account and Region | Event History is per Region and management events only; data events exist only where configured | Cloud security |
| Azure Activity Log | Confirm the diagnostic setting to Log Analytics or storage per subscription | Activity Log carries control-plane operations only | Cloud security |
| Alibaba Cloud ActionTrail | Confirm trail delivery to Simple Log Service or OSS | Event query is per region; keep mainland-China copies in region | China cloud owner |

All collection in the first pass is read-only, writes each raw export once, and records its SHA-256 in the evidence manifest before any analysis touches it.

## B. Enterprise exposure assessment

Exposure has to be established one path at a time from the enterprise's own records. HCP Terraform cannot be queried while it is suspended. Answer the nine questions below, then rate each path; the rating decides hunt priority and rotation.

| # | Question | Evidence while HCP Terraform is down | Toolkit | Exposed if |
| --- | --- | --- | --- | --- |
| 1 | Did HashiCorp notify us as one of the impacted customers? | Vendor notice to account contacts; support case | None | Yes: treat every secret held in HCP Terraform as exposed, and rotate it once evidence is preserved |
| 2 | Which workspaces and variable sets hold static cloud or SaaS credentials? | Infrastructure code (tfe provider), secret-manager records, CMDB | `NHI-001` (`--tfc-inventory` once the API returns) | Any static credential |
| 3 | Which cloud roles trust app.terraform.io tokens, and how broadly? | AWS role trust policies, Entra federated credentials, GCP workload identity providers | `review-trust`, `NHI-003` | Subject matches more than one workspace, or no organization condition |
| 4 | Does Terraform state hold secrets? | State copies in backups or other backends | `scan-state`, `NHI-002` (paths only, never values) | Any secret-bearing attribute |
| 5 | Is HCP Terraform connected to our VCS, and with what scope? | GitHub App installations and OAuth grants | `GH-APP-001`, `GH-INT-001` | Write access to repositories |
| 6 | Do we run HCP Terraform agents? | Agent pools, agent hosts | `TFC-TOK-001` | Agents present: their tokens and host credentials are in scope |
| 7 | Did we fetch HashiCorp binaries, providers, Vault plugins or actions from 4 Dec to the run date? | Lock files, artifact proxy logs, CI logs | `scan-repo` (`CI-SUP-001`, `CI-SUP-002`) | Unpinned, or versions changed in the window |
| 8 | Do we use HCP Waypoint? | HCP organization settings | None | Yes: HashiCorp's status page lists it as affected |
| 9 | Can our own branch workflows obtain cloud credentials? | Workflow files, OIDC trust conditions | `CI-SUP-003`, `XC-D-001` | Yes: hunt Scenario D |

For question 7, HashiCorp advises lock-file pinning, official download channels only, and pausing automated upgrades while the investigation runs ([bulletin](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-11-2026/78844)). Third-party providers are outside HashiCorp's release verification, so verify them yourself.

### Exposure rating

| Rating | Criteria | Action |
| --- | --- | --- |
| Confirmed | HashiCorp notification, or evidence that an exposed credential was used | Incident response; rotate once evidence is preserved |
| Probable | Static credentials or secrets held in HCP Terraform; trust broader than one workspace | Record last-used data, then rotate; hunt to closure |
| Possible | Tight dynamic-credential trust; VCS integration with write access; agents | Hunt; rotate only on findings |
| Not exposed | Path absent, shown by records | Keep the evidence that shows it |

Record last-used data before deleting any credential, for example AWS `GetAccessKeyLastUsed`. Deactivate first where the platform allows it, so use after rotation still shows up as failures.

## C. Hunting playbook

Each workstream follows the same order: federation events first, then what each session did, then sensitive changes by any principal. Every rule below is in the matrix sheet with its log fields, logic, expected evidence and false-positive criteria. Its query is in the toolkit's `queries/` folder under the same rule ID.

### W1 AWS CloudTrail

Hunt AWS from the organization trail in S3 (Athena) or CloudTrail Lake. Event History is a fallback only: it covers 90 days of management events per Region, at 2 lookups per second.

1. List every `AssumeRoleWithWebIdentity` into an inventoried role since 1 Nov, by `userIdentity.identityProvider` and token subject (`userIdentity.userName`). Rules: `AWS-STS-001`, `AWS-STS-002`.
2. Any HCP Terraform federation after 9 Dec 16:13 UTC, when HashiCorp reported the suspension, is critical. The actual stop time is not published, so federation in the hours before gets no benefit of the doubt either (`AWS-STS-003`).
3. Follow each issued key (`responseElements.credentials.accessKeyId`) to the calls that carry it (`userIdentity.accessKeyId`). Attribute them to the run window, plus or minus 15 minutes.
4. Run the sensitive-action rules across all principals. Automation identities are attributed to runs; human principals stay pseudonymized.
5. Check each automation user's static keys: last use, network, Region and client (`AWS-IDN-005`).

| Theme | Rules | Looks for |
| --- | --- | --- |
| Federation and sessions | `AWS-STS-001` to `004`, `AWS-IDN-006` | Federation with no run, foreign subject, use during the suspension, unexpected caller, identity checks outside runs |
| Persistence and escalation | `AWS-IAM-001` to `005`, `AWS-ORG-001` | New keys, users or roles; trust or OIDC provider changes; wider policies; weaker organization guardrails |
| Defense evasion | `AWS-LOG-001`, `AWS-LOG-002` | Trails stopped, deleted or narrowed; detection services disabled |
| Secrets and state | `AWS-SEC-001`, `AWS-STATE-001` | Secret and parameter reads, state-bucket access outside runs |
| Exposure | `AWS-NET-001`, `AWS-S3-001`, `AWS-KMS-001`, `AWS-EC2-001`, `AWS-EXF-001` | Security groups opened, bucket and key policies changed, instance access set up, snapshots shared out |
| Identity context | `AWS-IDN-001` to `005`, `AWS-REC-001` | Console use, unexpected network, Region or client, bursts of denied calls |

Watch for three blind spots. State-bucket reads appear only where S3 data events are configured; otherwise `AWS-STATE-001` becomes gap `GAP-003`. Trails that log write events only miss `GetSecretValue` and `GetCallerIdentity`. HCP-hosted run workers do not use enterprise address ranges, so source-IP checks apply only to agents and self-hosted runners.

Queries: `queries/aws/athena_cloudtrail.sql`, `queries/aws/cli.sh`, `queries/splunk/hunts.spl`.

### W2 Azure Activity Log and Entra ID

Hunt Azure by joining Entra service-principal sign-ins to the Activity Log through the token identifier. Entra keeps sign-in and audit logs for 7 days on Free tenants and 30 days on P1/P2, so export them first.

1. List sign-ins by inventoried applications (`AADServicePrincipalSignInLogs` and `AADManagedIdentitySignInLogs`, or Graph sign-ins filtered to service-principal and managed-identity events). HCP Terraform dynamic credentials sign in with a federated credential named in `FederatedCredentialId`; any other credential type, or an unknown credential ID, raises `AZ-SIGNIN-002`.
2. Any HCP Terraform-federated sign-in after 9 Dec 16:13 UTC, when the suspension was reported, is critical (`AZ-SIGNIN-006`).
3. Join each sign-in's `UniqueTokenIdentifier` to `claims.uti` in the Activity Log to see what the token did, then attribute it to a run (`AZ-SIGNIN-004`, `AZ-DEP-001`).
4. Run the Entra audit rules: credentials, federated credentials and owners added to automation apps; privileged permissions granted.
5. Run the Azure control-plane rules across all principals.

| Theme | Rules | Looks for |
| --- | --- | --- |
| Sign-ins | `AZ-SIGNIN-001` to `006` | Unexpected network or credential, failure bursts, sign-in with no run, interactive use of an automation account, use during the suspension |
| Entra persistence and escalation | `AZ-ENTRA-001` to `004` | Secrets or certificates added, federated credentials changed, owners added, app roles or directory roles granted |
| Azure RBAC | `AZ-RBAC-001` to `003` | Role assignments by automation, privileged roles by anyone, custom role changes |
| Secrets and keys | `AZ-KV-001`, `AZ-KV-002`, `AZ-STG-001`, `AZ-STG-002` | Key Vault access changes, secret reads outside runs, storage keys listed or regenerated |
| Defense evasion | `AZ-LOG-001`, `AZ-LOG-002` | Diagnostic settings removed; Defender plans, policy assignments or locks weakened |
| Exposure and execution | `AZ-NET-001`, `AZ-VM-001`, `AZ-MI-001`, `AZ-DEP-001` | NSG rules opened, run command or extensions, managed-identity federation, deployments with no run |

The join fields are `claims.appid`, the object-ID claim (`http://schemas.microsoft.com/identity/claims/objectidentifier`) and `claims.uti` on the Activity Log side. On the sign-in side they are `AppId`, `ServicePrincipalId`, `UniqueTokenIdentifier`, `ClientCredentialType`, `ServicePrincipalCredentialKeyId` and, for federated sign-ins, `FederatedCredentialId`.

Watch for three blind spots. Key Vault secret reads exist only where Key Vault diagnostic settings send `AuditEvent` logs; otherwise `AZ-KV-002` becomes `GAP-003`. The Activity Log carries no data-plane reads, so state in blob storage needs storage diagnostic logs. Reviewing a named person's sign-ins is high-risk processing and needs a DPIA first; the toolkit drops location fields and pseudonymizes people by default.

Queries: `queries/azure/sentinel.kql` (uses the `hcsec_automation` watchlist from `export-identities`), `queries/azure/resource_graph.kql`, `queries/azure/cli.sh`. The PowerShell exporter `Export-HcsecAzureEvidence.ps1` is untested.

### W3 Google Cloud Audit Logs

In Google Cloud the evidence of token minting sits in Data Access logs. These are off by default except for BigQuery, and the `_Default` bucket keeps them for 30 days unless its retention was changed. Check the bucket's setting: at the default, entries from before about 14 Nov are gone unless a sink routed them elsewhere. Admin Activity logs stay 400 days in `_Required`.

1. Confirm Data Access logging in every project. Token minting (`GenerateAccessToken`) needs DATA\_READ on the IAM API, which also governs the IAM credentials API; token exchange needs ADMIN\_READ on the IAM and STS APIs; Secret Manager and Cloud Storage need their own DATA\_READ. Where it is off, the dependent rules return `GAP-003` rather than a clean result.
2. List token exchanges and service-account token minting for inventoried accounts, using `authenticationInfo.principalSubject` and `serviceAccountDelegationInfo` (token-exchange entries hold the raw `sub` claim there and the `principal://` form in `metadata.mapped_principal`). Rules: `GCP-STS-001`, `GCP-IMP-001`, `GCP-IMP-002`.
3. Treat HCP Terraform workload identity used after the suspension was reported (9 Dec 16:13 UTC) as critical (`GCP-IMP-003`).
4. Follow what each minted identity did, and attribute it to the run window.
5. Run the sensitive-change rules across all principals. For IAM policy changes, read the `policyDelta`: added bindings name the role and member.

| Theme | Rules | Looks for |
| --- | --- | --- |
| Token minting and federation | `GCP-STS-001`, `GCP-IMP-001` to `003` | Tokens minted with no run, an unexpected subject or caller, use during the suspension |
| IAM persistence and escalation | `GCP-IAM-001` to `004` | Keys created or uploaded, privileged roles granted, service accounts or custom roles changed, workload identity pools or providers changed |
| Secrets and state | `GCP-SEC-001`, `GCP-STATE-001` | Secret Manager access and state-object access outside runs |
| Defense evasion | `GCP-LOG-001`, `GCP-ORG-001` | Sinks deleted or redirected, exclusions added, audit configuration removed, organization policy relaxed |
| Exposure and execution | `GCP-NET-001`, `GCP-CMP-001` | Firewall rules open to the internet; SSH keys or startup scripts pushed through metadata |
| Identity context | `GCP-IDN-001`, `GCP-IDN-002`, `GCP-REC-001` | Unexpected network or client, keys used by keyless identities, bursts of denied calls |

Compute Engine leaves metadata values out of the audit log. `GCP-CMP-001` therefore shows that metadata changed, not what was added. Read the current instance or project metadata to see SSH keys or startup scripts.

Copy the Data Access entries you still hold to a locked bucket or BigQuery before the 30-day window closes on them. The toolkit's collector reads with `entries:list` only, at about one request per second.

Queries: `queries/gcp/logging_filters.txt` (Logs Explorer), `queries/gcp/bigquery.sql` (log sinks to BigQuery).

### W4 Alibaba Cloud ActionTrail and the mainland-China boundary

Mainland-China workloads are hunted inside mainland China, by a separate run of the toolkit. Only results without personal data leave the region. Mainland means every `cn-*` region except `cn-hongkong`. The toolkit keys residency on each event's region, not on the account, because one account can hold resources on both sides.

| Boundary | Mainland China regions | Other regions |
| --- | --- | --- |
| Where analysis runs | A host inside mainland China, with `residency.run_location: cn-mainland` | The global run, which skips mainland events and records `GAP-005` |
| Endpoints | ActionTrail endpoints in the mainland region; RAM has one endpoint for every region (ram.aliyuncs.com), called from the in-region host | Regional endpoints |
| Log store | Trail delivery to Simple Log Service or OSS in a mainland region | Trail delivery per region |
| What may leave | Rule IDs, counts, automation identity keys, evidence hashes, gap statements | Not applicable |
| What stays | Raw events, human principals, IP addresses, anything about an individual | Not applicable |
| Cross-cloud matching | Bring the IOC list into China. Send IPs seen in the global run only if the DPIA covers that transfer; never send mainland IPs out | Matched in the global run |

Global events, such as RAM changes, are recorded in one region only: China (Hangzhou) for China-site accounts and Singapore for international-site accounts. Query that region for `ALI-RAM-001` to `004`; the mainland run owns the Hangzhou copy.

The hunt order matches W1. Start with role assumptions and AccessKey use by automation identities (`ALI-STS-001`, `ALI-AK-001`). An `STS.` prefix on `userIdentity.accessKeyId` marks a temporary token. Then run the sensitive-change rules. `LookupEvents` covers 90 days per region and returns at most 50 events a call, so use the trail's log store for anything longer.

| Theme | Rules | Looks for |
| --- | --- | --- |
| RAM persistence and escalation | `ALI-RAM-001` to `004` | AccessKeys created or re-enabled, policies attached or re-versioned, role trust changed, OIDC or SAML providers changed |
| Sessions and keys | `ALI-STS-001`, `ALI-AK-001`, `ALI-REC-001` | Role assumed with no run, keys from an unexpected network or region, bursts of permission errors |
| Defense evasion | `ALI-LOG-001` | Trails stopped, changed or deleted; log stores or projects deleted |
| Exposure and execution | `ALI-ECS-001`, `ALI-ECS-002`, `ALI-OSS-001` | Security groups opened, Cloud Assistant commands or key pairs pushed, bucket ACL or policy changed |
| Secrets and keys | `ALI-KMS-001`, `ALI-KMS-002` | Secrets read outside runs; keys disabled or scheduled for deletion |

ActionTrail logs OIDC and SAML provider changes, and some AccessKey and user events, under the `Ims` service code rather than `Ram`, so filter on both. Security-group requests now carry `Permissions.N.SourceCidrIp`, while older ones use the top-level `SourceCidrIp`.

If Terraform reaches Alibaba Cloud with AccessKeys stored in HCP Terraform variables, treat those keys as exposed (`NHI-001`). Rotate them once their recent use is on record.

The collector runs only allow-listed read commands through the `aliyun` CLI, and refuses mainland regions unless the run location is `cn-mainland`. Queries: `queries/alibaba/sls_actiontrail.sql` (not syntax-checked), `queries/alibaba/cli.sh`.

### W5 GitHub audit log

Hunt GitHub for the technique HashiCorp suffered: an automation token pushes a short-lived branch, and that branch's workflow harvests secrets and OIDC tokens. The audit log keeps 180 days; Git events keep 7 days unless streamed.

1. Pull `workflows.*` events through the audit-log API, stream or export; the web view does not carry them. `workflows.prepared_workflow_job` gives `secrets_passed`, `job_workflow_ref`, `environment_name`, the runner and `is_hosted_runner`.
2. Flag jobs that received secrets from an unprotected ref (`GH-WF-001`), and automation accounts starting workflows on short-lived branches (`GH-WF-003`). Compare branch names with the third-party patterns in the IOC table (`probe-NNNN-*`, `ci/envprobe-*`, `ci/awsex-*`, `ci/preview-env-*`) and with wfx-loot's `wfx-docs` branch.
3. Prove OIDC use from the cloud side: find federation events whose subject names the repository and branch (`repo:ORG/REPO:ref:refs/heads/BRANCH`). `XC-D-001` joins the two.
4. Check the HCP Terraform VCS integration. It should read code and post statuses during runs; any write, or activity outside runs, raises `GH-INT-001`.
5. Run the settings and persistence rules.

| Theme | Rules | Looks for |
| --- | --- | --- |
| Workflow abuse | `GH-WF-001` to `005` | Secrets passed to unprotected refs, workflow runs deleted, automation on short-lived branches, unexpected dispatcher or runner |
| Protection weakened | `GH-ENV-001`, `GH-BP-001`, `GH-ACT-001` | Environment rules, branch protection or rulesets, Actions settings and log retention |
| Credentials and access | `GH-SEC-001`, `GH-TOK-001`, `GH-KEY-001`, `GH-APP-001`, `GH-OAUTH-001`, `GH-ORG-001` | Secrets or variables changed, token grants, deploy keys, app installs, OAuth restrictions, member roles |
| Runners | `GH-RUN-001` | Self-hosted runners registered, runner groups changed |
| Data exposure | `GH-REPO-001`, `GH-GIT-001` | Visibility changes, transfers, archive downloads, clone bursts |
| HCP Terraform integration | `GH-INT-001` | Integration acting outside runs or writing |

The enterprise audit-log endpoint needs a classic token with `read:audit_log`. It allows 1,750 queries an hour, so collect by time slice. Actor IP addresses appear only where IP disclosure is enabled. When they do appear they are personal data, and the toolkit pseudonymizes them.

Queries: `queries/github/cli.sh` (`gh api` audit-log phrases per rule).

### W6 CI/CD and HCP Terraform run history

Run history is the reference that marks cloud activity as explained or unexplained, so it is collected before any cloud hunt. Without it, the toolkit reports `insufficient_evidence` rather than `unattributed`, and raises `GAP-002`.

A run alone does not count as approval. HCP Terraform itself was breached and stolen tokens can start runs, so the toolkit also requires a covering change record by default (`require_change_for_routine: true`). Relax that only where production runs carry no change records, and only for runs with no `TFC-RUN-001` finding.

| Run source | How it is collected | Attribution keys |
| --- | --- | --- |
| HCP Terraform runs | `collect hcp-terraform` once service returns; HashiCorp export until then | Organization, project, workspace, run ID, plan and apply phase windows, source, creator, change reference in the run message |
| GitHub Actions | `collect github --with-jobs` | Repository, ref, environment, workflow, runner, job window |
| Azure DevOps, GitLab, Jenkins | Export to the generic `ci_runs` CSV | Pipeline, branch, run window, identities used |

The HCP Terraform audit trail records who changed workspaces, variables, tokens and integrations. It keeps 14 days, needs the Standard or Premium edition, and accepts only organization or audit-trail tokens.

| Rule | Looks for | Why it matters now |
| --- | --- | --- |
| `TFC-RUN-002` | Any run activity after the suspension was reported (9 Dec 16:13 UTC) | Service was suspended, so activity needs HashiCorp's explanation |
| `TFC-RUN-001` | Runs from an unexpected source or creator, such as an API run on a VCS-driven production workspace | Stolen tokens start runs through the API |
| `TFC-VAR-001` | Workspace variables created, changed or deleted; variable sets have no audit event, so compare them through the API inventory | Credential swap or injection |
| `TFC-TOK-001` | API tokens created (`authentication_token.create`); agent tokens have no create event, so review agent pools through the inventory | Persistence in HCP Terraform |
| `TFC-VCS-001` | VCS connections, run tasks or notification destinations changed | Run tasks (`workspace_task`) and notifications can send run data to outside addresses |
| `TFC-STATE-001` | State version created outside a run | Manual state push can plant resources or drift |
| `TFC-REG-001` | Private registry modules or providers published or changed | Supply-chain foothold inside the organization |
| `TFC-AUTH-001` | Impersonated actions | Needs a named reason from HashiCorp or an administrator |

Across all pipelines, `CI-PIPE-001` flags privileged runs from unapproved branches. `CI-PIPE-002` flags runs that executed a workflow definition not on the default branch. The repository scanner adds three supply-chain checks:

- `CI-SUP-001`: HashiCorp actions or providers not pinned to a commit SHA or lock-file hash
- `CI-SUP-002`: Terraform or provider versions changed during the window
- `CI-SUP-003`: `pull_request_target` or `workflow_run` triggers combined with cloud credentials

Queries: `queries/hcp_terraform/api.sh` (read-only API calls), plus the scanner commands `scan-repo`, `scan-state` and `review-trust`.

### W7 Privileged non-human identities

Every automation identity gets one row in the identity inventory, and the hunt works through them by privilege tier. Tier-0 identities whose static credentials sat in HCP Terraform come first. Tier 0 can change identity or organization-wide controls, tier 1 has broad infrastructure rights, and tier 2 is scoped.

Each row records the credential type, issuer and allowed token subjects. It also records the runs allowed to use the identity, its expected networks, regions and clients, its deployment windows, and where its credentials are held. `export-identities` turns the inventory into the Athena table, Sentinel watchlist and Splunk lookup that the query packs join on.

| Rule | Finds | Class when found |
| --- | --- | --- |
| `NHI-001` | Static credential stored in HCP Terraform; critical when not marked sensitive | Unverified exposure until use is found |
| `NHI-002` | Secret-bearing attributes in Terraform state, reported by path only | Unverified exposure |
| `NHI-003` | Dynamic-credential trust broader than one organization or workspace | Unverified exposure; over-broad trust |
| `NHI-004` | Identity idle in the baseline period and active again in the window | Suspicious until attributed |
| `NHI-005` | Identity used through more than one authentication path, such as federation and a static key | Suspicious until explained |

#### Trust breadth

`review-trust` reads role trust policies, Entra federated credentials and Google Cloud workload identity providers. It sorts each into tight or over-broad. HashiCorp's guidance is to check both the audience and the organization in every trust condition.

| Trust | Tight | Over-broad |
| --- | --- | --- |
| AWS role trusting app.terraform.io | Audience `aws.workload.identity`; subject pinned to `organization:ORG:project:PROJ:workspace:WS:run_phase:*` | Subject wildcard across projects or workspaces; no subject condition at all, which admits any HCP Terraform organization |
| Entra federated credential | One credential per workspace and run phase, exact subject | A credential whose subject or pattern spans workspaces; a credential added outside a change |
| Google Cloud workload identity provider | Attribute condition pins the organization and workspace | No attribute condition, or an impersonation grant to the whole pool |
| GitHub OIDC trust, any cloud | Subject pinned to repository and protected branch or environment | Repository or ref wildcards; pull-request subjects |

Scoring adds weight when a persistence or escalation finding lands on a tier-0 identity. Narrow over-broad trust only after its recent use is captured, because the change itself alters what later logs can show.

## Correlation scenarios A to J

Each scenario joins findings across platforms into one question an analyst can close. No scenario is closed as malicious on one signal. The fourth column says when a finding becomes suspicious. Confirmation needs a second, independent line on top, such as an IOC match. Ruling a scenario out needs the evidence named in the last column, not an absence of alerts. An approved run means a run with a covering change record, the expected source and creator, and no `TFC-RUN-001` finding.

| Scenario | Pattern | Main rules | Raises to suspicious | Rules out |
| --- | --- | --- | --- | --- |
| A. Automation active with no approved run | Federation, token or key use that no run or change explains | `XC-A-001`; `AWS-STS-001`, `AZ-SIGNIN-004`, `GCP-IMP-001`, `ALI-STS-001`; suspension rules | No matching run in complete run history, plus an IOC, foreign subject or sensitive action | An approved run, or an independently evidenced emergency change, covering the session within 15 minutes |
| B. Credential used from an unexpected context | Unexpected subject, network, region, client or auth path; bursts of denied calls | `AWS-STS-002`, `AWS-IDN-*`, `AZ-SIGNIN-001` to `003`, `GCP-STS-001`, `GCP-IDN-*`, `ALI-AK-001`, `NHI-004`, `NHI-005` | Deviation with no run, or denied calls mapping permissions | A documented baseline change, such as a new runner range or workspace |
| C. Unauthorized change or data exposure | Resources opened, data shared or copied, state written | `AWS-NET-001`, `AWS-EXF-001`, `AZ-NET-001`, `GCP-NET-001`, `ALI-OSS-001`, `GH-REPO-001`, `GH-GIT-001`, `TFC-STATE-001` | Change with no run or change record | Plan or apply output of an approved run that contains the change |
| D. CI pipeline abuse | Unprotected branch or unapproved workflow obtains secrets or OIDC tokens | `XC-D-001`, `GH-WF-*`, `CI-PIPE-001`, `CI-PIPE-002`, `CI-SUP-003` | Job with secrets or OIDC on an unprotected ref, then cloud calls with that ref's subject | Protected ref or approved environment; excluded bot branches |
| E. Privilege escalation | Roles, policies or trust widened | `AWS-IAM-003` to `005`, `AZ-RBAC-*`, `AZ-ENTRA-004`, `GCP-IAM-002`, `ALI-RAM-002`, `NHI-003` | Grant with no run or change, then use of the new rights | An approved run whose plan contains the grant |
| F. Persistence | New keys, credentials, identities, owners or federation trust | `AWS-IAM-001`, `AZ-ENTRA-001` to `003`, `AZ-MI-001`, `GCP-IAM-001`, `ALI-RAM-001`, `GH-TOK-001`, `GH-KEY-001`, `TFC-TOK-001` | New credential outside a change, and any later use of it | Scheduled rotation or a change naming the credential |
| G. Defense evasion | Logging, detection or guardrails weakened; runs deleted | `AWS-LOG-*`, `AZ-LOG-*`, `GCP-LOG-001`, `ALI-LOG-001`, `GH-WF-002`, `GH-ACT-001`, `GH-BP-001` | Unexpected loss of logging is a high-severity alert on its own | An approved change; logging loss is still reported, never quiet |
| H. Secret and state access | Secrets or state read outside runs | `AWS-SEC-001`, `AWS-STATE-001`, `AZ-KV-002`, `GCP-SEC-001`, `GCP-STATE-001`, `ALI-KMS-001`, `NHI-001`, `NHI-002` | Read by an automation identity with no run, with data-plane logs present | A covering run; where data-plane logs are absent the answer is `GAP-003`, not clean |
| I. Supply-chain tampering | Unpinned or changed HashiCorp dependencies; registry changes | `CI-SUP-001`, `CI-SUP-002`, `TFC-REG-001` | Hash mismatch against official checksums, once a lock file merely missing a platform's hashes is ruled out | Hashes match the lock file and HashiCorp's verified releases |
| J. Cross-cloud campaign | One lineage or source behind suspicious findings in two or more clouds within 6 hours | `XC-J-001`, `XC-J-002` | Same workspace or repository lineage, or same source IP, across clouds | A documented shared egress such as a NAT gateway or runner pool |

Cloud activity that cannot be tied to a run is classified suspicious and routed for investigation. It is not reported as malicious. A Terraform-related identity is never evidence on its own.

## D. Toolkit and validation status

`hcsec-hunt` 0.1.0 is a read-only Python toolkit with query packs for each platform's SIEM or CLI. Its logic passes 443 tests on synthetic data. **Nothing has been run against production logs or a live tenant.**

1. **Collect:** allow-listed read calls only, per platform. Each raw response is written once to an evidence store. A hash-chained SHA-256 manifest and a collection log record timestamps, failures and missing permissions.
2. **Normalize:** each platform's records go into the unified event model.
3. **Correlate:** sessions are tied to runs and change records, and each event gets an attribution state.
4. **Detect:** the 126 catalogue rules, scenarios A to J, and telemetry gaps run over the normalized events.
5. **Score and report:** the findings register, timeline, identity exposure inventory, gap report and executive summary are written out.

### Validation status

| Category | What it covers | Status |
| --- | --- | --- |
| Tested logic | Normalizers, correlation, all 126 rules (a positive and a negative sample each), scenarios, scoring, scanners, evidence store, privacy controls; collectors against mocked APIs | 443 tests pass on synthetic data |
| Documentation-validated | Event names and field paths: an independent re-check of 84 rules against vendor docs confirmed 44, corrected 26 and could not confirm 14. Query syntax: Athena and BigQuery SQL parsed with sqlglot; Sentinel and Resource Graph KQL parsed with Microsoft's Kusto parser; shell scripts pass `bash -n` and shellcheck; the SQL half of the SLS queries parsed | Parsed and checked, not executed |
| Needs live validation | Every collector and query pack; the 26 rules marked Confirm live in the matrix; Logs Explorer filters and Splunk searches, which have no offline parser; the PowerShell exporter, which was neither parsed nor run | Before any result is relied on |
| Blocked by missing telemetry | S3 data events; Google Cloud Data Access logs; Key Vault and storage diagnostics; Entra sign-ins beyond their retention; GitHub Git events before 7 Dec; GitHub actor IPs where disclosure is off; HCP Terraform audit trail during the suspension | Reported as gaps, never as clean |

### Required test cases

| # | Synthetic input | Outcome the test asserts |
| --- | --- | --- |
| 1 | Approved Terraform deployment | No unauthorized-activity finding. Its sensitive role creation is reported as legitimate but unusual, citing the change |
| 2 | Terraform role used with no run | Suspicious; the new access key in that session has high confidence |
| 3 | Emergency change, independently evidenced | Legitimate but unusual, citing the emergency change |
| 4 | New credential on a privileged service principal | Suspicious at P1 or P2; the human initiator pseudonymized |
| 5 | CloudTrail logging stopped | Critical and suspicious |
| 6 | Workflow from an unprotected branch | Suspicious, plus a third-party branch-pattern IOC |
| 7 | Automation identity from an unexpected IP | Suspicious identity anomaly |
| 8 | Twelve denied privileged calls | Suspicious reconnaissance candidate |
| 9 | In-scope account with no audit events | Telemetry gap, plus data-plane gaps |
| 10 | Cloud activity with incomplete run history | Suspicious at low confidence, with its limitation stated; nothing classed malicious |

Further tests cover use during the suspension, official IOC matches, unprotected-branch tokens used in a cloud, cross-cloud lineage, mainland-China events skipped outside the region, and duplicate removal. The full method, corrections and sources of the documentation re-check are in the toolkit's `docs/verification.md`.

## E. Reporting and negative findings

Every finding is reported with its evidence chain, class, confidence and limits. A negative finding is a bounded statement about the telemetry, never a claim that nothing happened.

### Findings register

`analyze` writes `findings_register.csv` and `.json`. Each row carries:

- **Identity:** finding ID, rule ID, title, workstream, scenarios, ATT&CK
- **Judgement:** priority, risk score and its factors, class, confidence, severity
- **Activity:** first and last seen (UTC), platform, scope, identity, principal, operation, target, source IP, client, event count
- **Provenance:** attribution state, lineage, reasons, limitations, and pointers to the raw evidence files and their SHA-256 hashes

Code never sets `confirmed_malicious`. The incident lead sets it, citing two independent lines of evidence.

### Risk prioritization

A score from 0 to 100 orders the work queue; it is never evidence of compromise. Priority bands are P1 at 70 or more, P2 at 50 to 69, P3 at 30 to 49 and P4 below 30. Each finding lists the factors behind its score.

| Factor | Points |
| --- | --- |
| Rule severity | Critical 40, high 30, medium 20 |
| Identity privilege tier | Tier 0: 20, tier 1: 10 |
| Asset criticality, from configured patterns | Critical 15, high 8, medium 4 |
| Deviation signals such as unexpected network, region, client or subject | 8 each, up to 3 |
| Attribution | Unattributed 15; run without change record 5; approved run and change minus 20 |
| Indicator match | 25 |
| Persistence or escalation on a tier-0 identity, classed suspicious | 15 |
| Class | Legitimate but unusual minus 15; telemetry gap minus 10 |
| Confidence | High 5, low minus 5 |
| Evidence chain incomplete | Minus 5 |

### Wording a negative finding

A platform may be reported as **"No suspicious activity observed within available telemetry"** only when all four conditions hold:

1. Telemetry for that platform was loaded and the evidence manifest verifies.
2. Every in-scope account, subscription, project or region has events for the full window, or its gap is listed.
3. Run history covers every automation identity whose activity was assessed.
4. No finding on that platform is classed suspicious.

The statement always carries its window and its gaps. For example: *"No suspicious activity observed within available telemetry: AWS management events, 1 Nov to 14 Dec 2026, \<n> of \<n> in-scope accounts. S3 data events were not available for the state bucket, so state access is not assessed."* Where a platform has no telemetry, the report says "Not assessed".

### Executive report template

```markdown
# HCSEC-2026-64 investigation: <status> as of <date, UTC>

## Bottom line
<One sentence: exposure rating, count of suspicious findings at P1/P2, whether any is confirmed malicious.>

## What HashiCorp has stated
<Latest bulletin update and time; affected services; what remains unknown.>

## Our exposure
<Each exposure path with its rating: confirmed, probable, possible or not exposed, and the evidence behind it.>

## Findings that need action
<P1 and P2 findings: what happened, identity, first seen, evidence, owner, next step.>

## Statement per platform
<Bounded statement per platform, with window, scope covered and gaps.>

## Telemetry gaps
<Each gap and the question it leaves open; what would close it.>

## Actions taken and decisions needed
<Preservation, rotation, containment done; decisions for leadership, such as rotation timing or vendor escalation.>

## Next update
<Time of the next update and what it will add.>
```

`executive_summary.md` from `analyze` fills the counts, per-platform statements and top findings. The analyst writes the bottom line.

## Suggested order of work

Preservation runs before analysis because the evidence clock runs out first. Hunts for activity after the vendor's cutoff come next, because they need no run history and any hit is critical. Day 0 is the day the vendor discloses. The roles are typical owners; map them to your own teams.

1. **Day 0 · Terraform platform owner:** ask the vendor in writing to preserve the audit trail, run history and state-version history from the start of the hunting window.
2. **Day 0 · DevSecOps:** export the GitHub audit log with `workflows.*` events, and confirm the audit-log stream.
3. **Day 0 · IAM:** export Entra service-principal and managed-identity sign-ins and audit logs.
4. **Day 0 · Cloud security:** copy Google Cloud Data Access entries out of `_Default`. Each day's delay loses another day of entries.
5. **Day 1 · Incident lead:** request a DPIA from your privacy office. Until it is approved, hold cross-source joins of people, IP matching across clouds (scenario J) and any transfer of IPs across residency boundaries.
6. **Day 1 · Incident lead:** answer the nine exposure questions and rate each path.
7. **Day 1 · SOC:** run the cutoff hunts `AWS-STS-003`, `AZ-SIGNIN-006` and `GCP-IMP-003`. Run `TFC-RUN-002` on a vendor export, or once service returns.
8. **Day 1 · Cloud security and IAM:** build the identity inventory and change-record extract; pass `validate-config`.
9. **Day 2 · IAM:** run `review-trust` and `NHI-001` to `003`; record last-used data; schedule rotation of probable exposures.
10. **Day 2 · SOC:** run the W1 to W5 query packs in the SIEM and feed the exports to `analyze`.
11. **Day 2 · Alibaba Cloud owner (if in scope):** run the mainland-China pass inside the region.
12. **Before the shortest retention runs out · Terraform platform owner:** if the vendor service is back, pull its audit trail at once. In HCSEC-2026-64, 5 Dec events expired on 19 Dec.
13. **On restoration · Terraform platform owner:** collect the audit trail, runs, state versions and inventory, then re-run `analyze`.
14. **Before relying on output · SOC:** feed the recorded logs of one past approved HCP Terraform apply and one past GitHub deploy through `analyze`, without starting a new deployment, and confirm both come out attributed and quiet.

## Sources

The incident facts were checked on 14 Dec 2026. The platform facts were checked against vendor documentation the same day, by the author and by two independent reviews.

**HashiCorp**

- [HCSEC-2026-64 bulletin, updated 11 Dec 2026](https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-11-2026/78844)
- [HashiCorp status page: HCP Terraform and HCP Waypoint incident](https://status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W)
- [HCP Terraform audit trails API](https://developer.hashicorp.com/terraform/cloud-docs/api-docs/audit-trails)

**Third-party research** (not confirmed by HashiCorp)

- [Aikido: stolen HashiCorp release keys](https://aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk)
- [Corgea: HashiCorp CI bot accounts and release-signing secrets](https://corgea.com/research/hashicorp-ci-bot-accounts-release-signing-secrets-theft-december-2026)
- [BleepingComputer: 4,800 GitHub accounts compromised to steal cloud credentials](https://bleepingcomputer.com/news/security/hackers-compromise-4-800-github-accounts-to-steal-cloud-credentials)
- [TechJack Solutions write-up](https://techjacksolutions.com/?p=107755)

**AWS**

- [CloudTrail PutEventSelectors](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventSelectors.html) and [DeleteEventDataStore](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteEventDataStore.html)
- [Secrets Manager BatchGetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html); [Systems Manager GetParameters](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameters.html)
- [EC2 ModifySecurityGroupRules](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifySecurityGroupRules.html)

**Microsoft Azure and Entra ID**

- [Activity log schema](https://learn.microsoft.com/azure/azure-monitor/essentials/activity-log-schema)
- [AADManagedIdentitySignInLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs)
- [Entra audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Azure permissions: monitor](https://learn.microsoft.com/azure/role-based-access-control/permissions/monitor) and [storage](https://learn.microsoft.com/azure/role-based-access-control/permissions/storage)

**Google Cloud**

- [IAM credentials audit logging](https://docs.cloud.google.com/iam/docs/audit-logging/audit-logging-iamcreds); [workload identity federation log examples](https://docs.cloud.google.com/iam/docs/audit-logging/examples-workload-identity)
- [Log storage and retention](https://docs.cloud.google.com/logging/docs/store-log-entries)
- [Resource Manager audit logging](https://docs.cloud.google.com/resource-manager/docs/audit-logging); [Compute Engine audit logging](https://docs.cloud.google.com/compute/docs/logging/audit-logging)

**Alibaba Cloud**

- [RAM API endpoint](https://www.alibabacloud.com/help/en/ram/developer-reference/api-ram-2015-05-01-endpoint)
- [Querying events in the ActionTrail console](https://www.alibabacloud.com/help/en/actiontrail/user-guide/query-events-in-the-actiontrail-console); [ActionTrail audit events of IMS](https://www.alibabacloud.com/help/en/actiontrail/product-overview/audit-events-of-ims)
- [SLS DeleteLogStore](https://www.alibabacloud.com/help/en/sls/developer-reference/api-sls-2020-12-30-deletelogstore); [ECS AuthorizeSecurityGroup](https://www.alibabacloud.com/help/en/ecs/developer-reference/api-ecs-2014-05-26-authorizesecuritygroup)

**GitHub**

- [Audit log events for your enterprise](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise)

**Companion artifacts**

- [Threat-hunting matrix](https://github.com/Jitendrak-in/hcsec-hunt/blob/main/docs/HCSEC-2026-64%20threat-hunting%20matrix.xlsx)
- Toolkit `hcsec-hunt` 0.1.0, including `docs/verification.md`
