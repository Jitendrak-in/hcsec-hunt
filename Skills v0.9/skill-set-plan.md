# Skill-set plan: vendor supply-chain incident response (from the HCSEC-2026-64 project)

Status: **confirmed 14 Dec 2026** by Jitendra Kumar (inventory, boundaries and pilots approved). No skill has been written yet.

## Overview
- **Project / domain:** investigating an enterprise's exposure when a CI/CD or IaC vendor is breached. The worked example is HCSEC-2026-64 (HashiCorp CI compromise and HCP Terraform suspension, December 2026). Skills are written for the general case; HCSEC-2026-64 appears only as a worked example in references.
- **Audience and surface:** security architects, SOC analysts, cloud platform teams, and other organizations through public sharing. Surfaces: claude.ai with code execution, Claude Code, and the API / Agent SDK. Bundled scripts must run with only the Python standard library plus PyYAML. Each skill must say what to do when code execution is unavailable.
- **Source material reviewed:**
  - Playbook doc *HCSEC-2026-64 multi-cloud investigation playbook*: sections A–E, W1–W7, scenarios A–J, priorities and sources.
  - Threat-hunting matrix sheet: 126 rules with log fields, logic, expected evidence and false-positive criteria.
  - `hcsec-hunt` 0.1.0 toolkit: catalogue, normalizers, correlation, scanners, collectors, query packs, 443 tests, `docs/verification.md`.
  - Two independent reviews from 14 Dec. One found 26 wrong event or field names; the other found 13 playbook errors. These are the best gotcha source we have.
  - The project index doc.
- **Total candidate skills:** 10. Privacy and residency rules are a shared asset, not a skill (see Shared assets).

## Inventory table

| # | Skill name | One-sentence purpose | Trigger phrases | Inputs | Output | Scripts needed | Owner |
|---|---|---|---|---|---|---|---|
| 1 | `establishing-incident-baseline` | Turns vendor bulletins, status pages and third-party research into a dated, sourced baseline: timeline, scope, IOCs, unknowns. Official and third-party claims stay separate. | "what do we know about the X breach", "build the incident timeline", "which IOCs are official", "has the vendor updated the bulletin" | Bulletin URL, status page, research links | Timeline, scope and IOC tables with sources and as-of time | IOC defang and normalize | Jitendra Kumar |
| 2 | `preserving-audit-evidence` | Finds which logs will age out first and preserves them before analysis. | "preserve evidence", "what logs expire first", "write a preservation request to the vendor", "export audit logs before retention" | Platforms in scope, incident dates, licence tiers | Retention-clock table, dated export tasks, vendor preservation-request draft, hash-chained evidence store | Evidence store and manifest verify (`evidence.py`) | Jitendra Kumar |
| 3 | `assessing-vendor-breach-exposure` | Works out, one exposure path at a time, whether the enterprise is exposed to a breached vendor, and rates each path. | "are we exposed to", "assess our exposure", "which secrets did the vendor hold", "rate our exposure" | Vendor notification status, infrastructure-code repos, secret-manager records, VCS integrations | Exposure questionnaire with evidence, ratings (confirmed, probable, possible, not exposed) and rotation order | None | Jitendra Kumar |
| 4 | `reviewing-workload-identity-trust` | Classes OIDC federation trust as tight or over-broad. Covers AWS role trust, Entra federated credentials, GCP workload identity providers and GitHub OIDC subjects. | "review our OIDC trust", "is this trust policy too broad", "audit federated credentials", "check workload identity conditions" | Trust policies, FIC exports, provider configs | Per-trust verdict with the condition to tighten | `review-trust` (trust_review.py) | Jitendra Kumar |
| 5 | `scanning-iac-supply-chain` | Statically scans repos and Terraform state for supply-chain and secret exposure: unpinned actions and providers, lock-file drift, risky triggers, secret-bearing state paths. Never reads out values. | "scan our repos for unpinned actions", "check lock files", "does our state hold secrets", "find pull_request_target risks" | Repo checkout, state files | Findings by path and rule ID | `scan-repo`, `scan-state` | Jitendra Kumar |
| 6 | `hunting-automation-identity-misuse` | Runs and adapts hunts for misuse of automation identities in cloud and CI audit logs, one platform at a time. | "hunt CloudTrail for", "query Sentinel for federated sign-ins", "find token use after suspension", "hunt GitHub workflows for secret theft" | Platform, time window, identity inventory, query engine | Queries to run, hit list, telemetry gaps | Query packs per engine; identity export (`export-identities`) | Jitendra Kumar |
| 7 | `triaging-automation-activity` | Judges whether a piece of automation activity is explained. Ties it to a run and a change record, then gives a class, confidence, scenario and priority. | "is this activity legitimate", "attribute this session to a run", "triage this finding", "which scenario is this" | Events, run history, change records | Attribution state, class, confidence, scenario A–J, priority with factors | `correlate.py`, `score.py` (via `analyze`) | Jitendra Kumar |
| 8 | `authoring-detection-rules` | Writes a detection rule as one matrix row: log source, event names, logic, key fields, expected evidence, false-positive criteria, and query per engine. | "write a detection for", "add a rule to the matrix", "turn this TTP into a hunt query", "what false positives would this have" | TTP or scenario, platform | Catalogue entry and query blocks with `@rule` anchors | Catalogue lint | Jitendra Kumar |
| 9 | `validating-detection-content` | Proves detection content before release. Checks names against vendor docs (independent pass), runs positive and negative synthetic tests and the required cases, and parses queries. Labels what is tested, doc-checked, needs-live or blocked by telemetry. | "validate these detections", "are these event names right", "test the rule against synthetic data", "parse the KQL" | Catalogue, query packs | Validation report with per-rule basis; failing items | pytest harness, sqlglot and Kusto parse, shellcheck | Jitendra Kumar |
| 10 | `reporting-investigation-findings` | Writes the findings register, bounded negative findings and the executive report. | "write the exec summary", "can we say we're not compromised", "draft the findings report", "word the negative finding" | Findings register, gap report | Executive report, bounded per-platform statements | `report.py` template fill | Jitendra Kumar |

**Scoping check:** each candidate is one sentence with no "and also". Skill 6 is the widest: six platforms, but a single activity. It keeps one description and loads one reference file per platform (`references/aws.md`, `azure.md`, `gcp.md`, `alibaba-china.md`, `github.md`, `hcp-terraform.md`), so the description stays at four trigger contexts.

**Dropped or merged:**
- *Planning execution priorities* is not a separate skill. Skill 2 owns the dated preservation tasks, and skill 3 owns rotation order.
- *Attribution* and *classification* are merged into skill 7, because every real request needs both.
- *Privacy/DPIA* is a shared asset (see below).

## Boundary map

- `establishing-incident-baseline` vs `assessing-vendor-breach-exposure`: baseline covers what the vendor and researchers say happened. Exposure covers whether **we** are affected.
- `preserving-audit-evidence` vs `hunting-automation-identity-misuse`: preservation copies logs before they expire and does not search them. Hunting searches logs that are already held.
- `assessing-vendor-breach-exposure` vs `reviewing-workload-identity-trust`: exposure asks whether trust is over-broad as one of its questions. Trust review does the condition-by-condition analysis, and is also used outside incidents for posture work.
- `assessing-vendor-breach-exposure` vs `scanning-iac-supply-chain`: the same split applies. Exposure asks the question; the scanner produces the evidence.
- `hunting-automation-identity-misuse` vs `triaging-automation-activity`: hunting decides **what to look for** and returns hits. Triage takes **one hit or session** and decides whether it is explained.
- `triaging-automation-activity` vs `reporting-investigation-findings`: triage judges findings one at a time. Reporting aggregates them and words statements for readers.
- `authoring-detection-rules` vs `hunting-automation-identity-misuse`: authoring creates or changes a reusable rule. Hunting runs or adapts existing rules for a live question.
- `authoring-detection-rules` vs `validating-detection-content`: authoring drafts. Validation must run as a separate pass, ideally by a reviewer that did not write the rule. The 26 corrected names show why.

## Shared assets

| Asset | Used by | Lives in |
|---|---|---|
| Unified event model and field-mapping table (per platform) | 6, 7, 8 | Duplicated as `references/event-model.md` |
| Finding classes, attribution states, negative-finding wording | 7, 10 (summary in 6) | Duplicated as `references/findings-vocabulary.md` |
| Approved-run definition (run plus change record plus expected source; `TFC-RUN-001` clean) | 7, 10 | Inside findings-vocabulary |
| Rule-entry template and `@rule` anchor convention | 8, 9 | `assets/rule-template.yaml` in skill 8, copied into skill 9 |
| Required test cases (the brief's ten) | 9 | Skill 9 |
| Retention table per platform | 2, 6 | Duplicated, with an as-of date and source links; must be re-checked on refresh |
| Privacy and residency rules: DPIA gating, pseudonymize by default, mainland-China processing in region, no IP transfer without DPIA | 2, 6, 7, 10 | Duplicated as `references/privacy-and-residency.md` with one owner, and diffed on each release |
| `hcsec-hunt` scripts | 2, 4, 5, 6, 7, 9, 10 | Each skill bundles only the scripts it runs. The full toolkit stays a separate repo |
| House style (names, description template) | All | `applying-skill-conventions` |

No skill reads another skill's files.

## Build order

1. **Pilots**
   - `hunting-automation-identity-misuse` (representative)
   - `validating-detection-content` (hard)
   - `preserving-audit-evidence` (simple)
2. **Wave 2:** `triaging-automation-activity`, `reporting-investigation-findings`, `assessing-vendor-breach-exposure`.
3. **Wave 3:** `authoring-detection-rules`, `reviewing-workload-identity-trust`, `scanning-iac-supply-chain`, `establishing-incident-baseline`.

After the pilots, run `testing-skill-collisions` on skills 6, 7 and 8. They are the likeliest pair to compete ("find suspicious token use" could trigger either 6 or 7).

## Risks and open questions

- **May not earn their place (run a baseline without the skill first):**
  - `establishing-incident-baseline`: Claude summarizes bulletins reasonably unaided. Its value is the discipline: separating official from third-party claims, and treating "reported at" as different from "happened at". Keep it only if the baseline run shows those mistakes. Our own playbook made them.
  - `authoring-detection-rules`: possibly folds into 9, if a baseline shows drafting is fine and only validation fails.
- **Source gaps:**
  - No real enterprise logs. Live-validation lessons (the 26 "Confirm live" rules) are not yet available, so plan a refresh after the first production run.
  - No team runbooks or past incident reports beyond this project.
- **Public sharing:** skills will be shared outside the organization. No organization-specific process names go into skill text; write "your privacy office / DPIA process" instead. Organization rules become configurable guardrails.
- **Sensitive data:** the project holds no enterprise data, and skills must not either. No real account names, workspace names, identity inventories or findings go into skills. They reference *where* to find them. Personal data stays out of skill files and examples entirely; examples use `example.invalid` and `111111111111` placeholders.
- **Staffing:** one owner (Jitendra Kumar) for all 10 skills. That is the main maintenance risk. Suggested cadence: retention facts and vendor names quarterly; the incident example on each new major vendor incident. If you can only staff 5, build the pilots plus `triaging-automation-activity` and `reporting-investigation-findings`.
- **Time-bound content:** HCSEC-2026-64 facts (IOCs, dates, suspension) go only in `references/example-hcsec-2026-64.md` with an as-of date. Core instructions must stay vendor-neutral.
