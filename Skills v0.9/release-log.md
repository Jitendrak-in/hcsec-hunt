# Release log

| Date | Skill | Version | Owner | Notes |
|------|-------|---------|-------|-------|
| 2026-12-14 | assessing-vendor-breach-exposure | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: none. Public 1.0 after two more eval cases. |
| 2026-12-14 | authoring-detection-rules | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: check_catalogue.py . Public 1.0 after two more eval cases. |
| 2026-12-14 | establishing-incident-baseline | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: normalize_iocs.py . Public 1.0 after two more eval cases. |
| 2026-12-14 | hunting-automation-identity-misuse | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: export_identities.py render_queries.py . Public 1.0 after two more eval cases. |
| 2026-12-14 | preserving-audit-evidence | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: evidence_store.py retention_clock.py . Public 1.0 after two more eval cases. |
| 2026-12-14 | reporting-investigation-findings | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: none. Public 1.0 after two more eval cases. |
| 2026-12-14 | reviewing-workload-identity-trust | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: review_trust.py . Public 1.0 after two more eval cases. |
| 2026-12-14 | scanning-iac-supply-chain | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: scan_repo.py scan_state.py . Public 1.0 after two more eval cases. |
| 2026-12-14 | triaging-automation-activity | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: attribute.py score_finding.py . Public 1.0 after two more eval cases. |
| 2026-12-14 | validating-detection-content | 0.9.0 | Jitendra Kumar | Internal pre-release. Reviewed APPROVE WITH CHANGES (changes applied); collision test 200/200 simulated. Bundled scripts: check_catalogue.py check_query_syntax.py parse_kql.js . Public 1.0 after two more eval cases. |

## 0.9.0 rollout (14 Dec 2026)

- **Who gets it:** Jitendra Kumar's security architecture and SOC colleagues (internal only). Each person uploads the `.skill` files where their organisation manages skills. Nothing updates automatically.
- **Scripts:** 8 packages bundle scripts. They are read-only and make no network calls. They need the Python standard library, plus PyYAML for four of them; `validating-detection-content` also bundles a Node.js KQL parser. Reviewers should read them before installing.
- **Rollback:** reinstall the previous package. Keep the last two packages of each skill in `dist/`. 0.9.0 is the first release, so rolling back means removing the skill.
- **Next refresh:** 1.0.0 for public sharing, after two more eval cases per skill have been run with and without the skill. Re-check retention facts and vendor names quarterly. Refresh the incident example when a new major vendor incident happens.
