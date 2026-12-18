# HCSEC-2026-64 investigation: index

As of 14 Dec 2026. This is a worked example of a vendor-breach investigation, using HCSEC-2026-64 as the case: design, hunting procedures and a tested toolkit. It is not a record of any organization's investigation and holds no enterprise data or findings.

## Where things are

- Playbook (doc): `docs/HCSEC-2026-64 multi-cloud investigation playbook.md` (also as .docx). It covers the incident baseline, exposure assessment, hunting workstreams W1 to W7, correlation scenarios A to J, reporting standards and a suggested order of work.
- Threat-hunting matrix (sheet): `docs/HCSEC-2026-64 threat-hunting matrix.xlsx`. It has 126 rules, each with log fields, detection logic, expected evidence, false-positive criteria and query references.
- Toolkit: `hcsec-hunt` 0.1.0, in this repository. It is read-only Python, with query packs for Athena, Sentinel, Logs Explorer, BigQuery, SLS, Splunk and the GitHub and HCP Terraform APIs.

## Incident facts (HashiCorp bulletin, update of 11 Dec 18:25 UTC)

| When (UTC) | What |
| --- | --- |
| 5 Dec | Malicious activity in HashiCorp CI identified |
| 7 Dec 18:51 | Bulletin published; releases restricted; IOCs listed |
| 8 Dec 21:49 | No sign the release-signing key was compromised; no unauthorized signing 4 to 8 Dec |
| 9 Dec 16:13 | Update reports unauthorized access in HCP Terraform and its suspension; the stop time is not published |
| 11 Dec 18:25 | A small subset of customers impacted and notified directly; service still suspended |

Official IOCs: 154.192.25[.]245, 32.197.127[.]15, 84.75.40[.]249, euploading[.]com, app.lhr[.]life.

Bulletin: https://discuss.hashicorp.com/t/hcsec-2026-64-security-update-regarding-hashicorp-ci-systems-updated-december-11-2026/78844
Status page: https://status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W

## Time-critical evidence

- The HCP Terraform audit trail keeps 14 days, and 5 Dec events expire on 19 Dec. Customers cannot pull it while the service is suspended, so ask HashiCorp in writing to preserve it from 1 Nov.
- GitHub Git events keep 7 days, Entra sign-ins keep 7 or 30 days, and Google Cloud `_Default` Data Access logs keep 30 days by default. Export them now.

## Validation status of the toolkit

- 443 tests pass on synthetic data. These include the brief's ten required cases and a positive and a negative sample for every rule. Nothing has been run against production logs.
- An independent reviewer re-checked the event names and fields of 84 rules against vendor documentation. 44 were confirmed, 26 were corrected and 14 remain unconfirmed. 26 rules are marked "Confirm live" in the matrix.
- Query syntax was parsed for Athena, BigQuery, Sentinel and Resource Graph, and for the shell scripts. Logs Explorer filters and Splunk searches have no offline parser. The PowerShell exporter is untested.
- By default a run alone is not approval: a change record must also cover it, because HCP Terraform itself was breached.

## Constraints that apply to every run

- The investigation is read-only and keeps the original evidence (SHA-256 manifest, hash-chained).
- Correlating human identities needs a DPIA through your privacy office first. The toolkit pseudonymizes people by default.
- Mainland-China (`cn-*` except `cn-hongkong`) logs are processed in region. Only results without personal data leave.
- A negative finding reads "No suspicious activity observed within available telemetry", together with its window and gaps.
