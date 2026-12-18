"""Command line: collect (read-only, live), analyze (offline), scanners, evidence verification, matrix export."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import load_config, window_bounds
from .evidence import EvidenceStore
from .privacy import ResidencyGuard
from .report import export_matrix
from .rules.engine import load_catalog


def _split(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def cmd_analyze(args) -> int:
    from .pipeline import analyze
    cfg = load_config(args.config)
    inputs = []
    for item in args.input or []:
        path, _, source = item.partition(":") if ":" in item and not Path(item).exists() else (item, "", "")
        inputs.append((path, source or None))
    default_workflows = None
    if args.repo_scan:
        default_workflows = {}
        for path in args.repo_scan:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            if data.get("full_name"):
                default_workflows[data["full_name"]] = data.get("default_branch_workflows", [])
    exposure = {"tfc_inventory": args.tfc_inventory or [], "state": args.state or [], "trust": args.trust or [],
                "repo_scan": args.repo_scan or []}
    result = analyze(cfg, inputs, args.evidence, args.out, exposure, default_workflows)
    summary = {k: v for k, v in result.stats.items() if k != "source_counts"}
    print(json.dumps(summary, indent=1))
    print(f"reports written to {args.out}")
    return 0


def cmd_verify(args) -> int:
    store = EvidenceStore(args.evidence, "verify")
    results = store.verify()
    bad = [r for r in results if not r["ok"]]
    print(json.dumps({"files": len(results), "failed": bad}, indent=1))
    return 1 if bad else 0


def cmd_matrix(args) -> int:
    path = export_matrix(load_catalog(), Path(args.out))
    print(f"matrix written to {path}")
    return 0


def cmd_scan_state(args) -> int:
    from .scanners import scan_state_file
    rows = [row for path in args.files for row in scan_state_file(path)]
    Path(args.out).write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(f"{len(rows)} secret-bearing attribute(s) listed in {args.out}; no values were written")
    return 0


def cmd_scan_repo(args) -> int:
    from .scanners import scan_repo
    result = scan_repo(args.path, args.since, args.until)
    if args.full_name:
        result["full_name"] = args.full_name
    Path(args.out).write_text(json.dumps(result, indent=1), encoding="utf-8")
    print(f"{len(result['findings'])} finding(s) written to {args.out}")
    return 0


def cmd_review_trust(args) -> int:
    from .scanners import review_file
    rows = [dict(row, source_file=path) for path in args.files for row in review_file(path, args.hcp_hostname)]
    Path(args.out).write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(f"{len(rows)} trust finding(s) written to {args.out}")
    return 0


def cmd_export_identities(args) -> int:
    """Inventory as CSV for the Athena table, Sentinel watchlist and Splunk lookup the query packs use."""
    import csv
    from .baseline import IdentityInventory
    cfg = load_config(args.config)
    inv = IdentityInventory.load(cfg["baseline"].get("identities"))
    rows = 0
    with open(args.out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["identity_key", "platform", "pattern", "credential", "privilege_tier", "issuer"])
        for ident in inv.identities:
            values = [(ident.platform, p) for p in ident.principal_patterns]
            if ident.platform == "azure":
                values = [("azure", a) for a in ident.app_ids] + [("azure-user", p) for p in ident.principal_patterns if "@" in p]
            values += [(ident.platform, login) for login in ident.logins]
            for platform, pattern in values:
                writer.writerow([ident.key, platform, pattern, ident.credential, ident.privilege_tier, ident.issuer or ""])
                rows += 1
    print(f"{rows} pattern row(s) written to {args.out}")
    return 0


def cmd_validate(args) -> int:
    from .baseline import ChangeRecords, IdentityInventory
    from .privacy import Pseudonymizer
    cfg = load_config(args.config)
    inv = IdentityInventory.load(cfg["baseline"].get("identities"))
    changes = ChangeRecords.load(cfg["baseline"].get("change_records"), cfg["correlation"]["approved_change_states"])
    Pseudonymizer.from_config(cfg["privacy"])
    print(json.dumps({"identities": len(inv.identities), "change_records": len(changes.records),
                      "window": [str(t) for t in window_bounds(cfg)], "rules": len(load_catalog())}, indent=1))
    return 0


def cmd_collect(args) -> int:
    cfg = load_config(args.config)
    start, end = window_bounds(cfg)
    store = EvidenceStore(args.evidence, cfg["case_id"], collector=f"hcsec-hunt {__version__} {args.platform}")
    if args.platform == "github":
        from .collectors import github as gh
        client = gh.make_client(store, args.base_url)
        if args.org or args.enterprise:
            gh.collect_audit_log(client, store, args.org, start, end, args.enterprise, args.base_url)
        for repo in _split(args.repos):
            gh.collect_runs(client, store, repo, start, end, args.base_url, args.with_jobs)
    elif args.platform == "hcp-terraform":
        from .collectors import hcp_terraform as tfc
        host = cfg["hcp_terraform"]["hostname"]
        client = tfc.make_client(store, host)
        if not args.skip_audit:
            tfc.collect_audit_trail(client, store, host, args.org, start, end)
        workspaces, _ = tfc.collect_workspaces(client, host, args.org)
        tfc.collect_runs(client, store, host, args.org, workspaces, start, end, args.with_commits)
        tfc.collect_state_versions(client, store, host, args.org, workspaces, start, end)
        if args.inventory:
            tfc.collect_inventory(client, store, host, args.org, workspaces)
    elif args.platform == "azure":
        from .collectors import azure as az
        arm, graph = az.make_clients(store)
        for sub in _split(args.subscriptions):
            az.collect_activity_log(arm, store, sub, start, end)
        if args.tenant:
            az.collect_directory_audits(graph, store, args.tenant, start, end)
            az.collect_workload_signins(graph, store, args.tenant, start, end)
            if args.fic:
                az.collect_app_federation(graph, store, args.tenant)
    elif args.platform == "gcp":
        from .collectors import gcp
        client = gcp.make_client(store)
        for project in _split(args.projects):
            gcp.collect_audit_logs(client, store, project, start, end, args.filter or "")
    elif args.platform == "aws":
        import boto3
        from .collectors import aws
        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        attrs = [("EventName", n) for n in _catalog_operations("cloudtrail")] if args.catalog_events else None
        if args.event_sources:
            attrs = [("EventSource", s) for s in _split(args.event_sources)]
        for region in _split(args.regions):
            client = aws.make_client(session, "cloudtrail", region)
            aws.collect_lookup_events(client, store, args.account, region, start, end, attrs)
        if args.iam_trust:
            aws.collect_iam_trust(aws.make_client(session, "iam"), store, args.account)
    elif args.platform == "alibaba":
        from .collectors import alibaba
        guard = ResidencyGuard(cfg["residency"]["run_location"])
        names = _catalog_operations("actiontrail") if args.catalog_events else None
        for region in _split(args.regions):
            alibaba.collect_lookup_events(store, args.account, region, start, end, guard, names, profile=args.profile)
    print(f"collection finished; evidence in {args.evidence} (verify with: hcsec-hunt verify-evidence --evidence {args.evidence})")
    return 0


def _catalog_operations(source: str) -> list[str]:
    ops: set[str] = set()
    for rule in load_catalog():
        match = rule.spec.get("match") or {}
        if source in match.get("source", []):
            ops.update(match.get("operations", []))
    return sorted(ops)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hcsec-hunt", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze", help="offline analysis of evidence and imported exports")
    p.add_argument("--config", required=True)
    p.add_argument("--evidence")
    p.add_argument("--input", action="append", help="PATH or PATH:SOURCE (sources: see README)")
    p.add_argument("--tfc-inventory", action="append")
    p.add_argument("--state", action="append", help="Terraform state JSON to scan for secret-bearing attributes")
    p.add_argument("--trust", action="append", help="role or federation export for trust review")
    p.add_argument("--repo-scan", action="append", help="output of scan-repo")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("verify-evidence", help="re-hash evidence and check the manifest chain")
    p.add_argument("--evidence", required=True)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("export-matrix", help="write the threat-hunting matrix from the rule catalogue")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_matrix)

    p = sub.add_parser("scan-state", help="list secret-bearing attributes in Terraform state (no values)")
    p.add_argument("files", nargs="+")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_scan_state)

    p = sub.add_parser("scan-repo", help="workflow pinning, risky triggers, lock files and git changes")
    p.add_argument("path")
    p.add_argument("--full-name", help="owner/repo, used to match Actions runs")
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_scan_repo)

    p = sub.add_parser("review-trust", help="review OIDC trust (AWS roles, Entra FICs, GCP WIF providers)")
    p.add_argument("files", nargs="+")
    p.add_argument("--hcp-hostname", default="app.terraform.io")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_review_trust)

    p = sub.add_parser("export-identities", help="inventory CSV for the Athena table, Sentinel watchlist and Splunk lookup")
    p.add_argument("--config", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_export_identities)

    p = sub.add_parser("validate-config", help="load and check configuration, inventory and change records")
    p.add_argument("--config", required=True)
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("collect", help="read-only live collection into an evidence directory")
    p.add_argument("platform", choices=["aws", "azure", "gcp", "alibaba", "github", "hcp-terraform"])
    p.add_argument("--config", required=True)
    p.add_argument("--evidence", required=True)
    p.add_argument("--org")
    p.add_argument("--enterprise")
    p.add_argument("--repos")
    p.add_argument("--base-url", default="https://api.github.com")
    p.add_argument("--with-jobs", action="store_true")
    p.add_argument("--with-commits", action="store_true")
    p.add_argument("--inventory", action="store_true")
    p.add_argument("--skip-audit", action="store_true")
    p.add_argument("--subscriptions")
    p.add_argument("--tenant")
    p.add_argument("--fic", action="store_true")
    p.add_argument("--projects")
    p.add_argument("--filter")
    p.add_argument("--account")
    p.add_argument("--regions")
    p.add_argument("--profile")
    p.add_argument("--catalog-events", action="store_true", help="look up every event name the catalogue uses")
    p.add_argument("--event-sources")
    p.add_argument("--iam-trust", action="store_true")
    p.set_defaults(func=cmd_collect)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from .baseline import BaselineError
    from .collectors.base import ReadOnlyViolation
    from .config import ConfigError
    from .evidence import EvidenceError
    from .normalize.common import NormalizeError
    from .privacy import PrivacyConfigError, ResidencyError
    from .rules.engine import CatalogError
    try:
        return args.func(args)
    except (ConfigError, BaselineError, PrivacyConfigError, ResidencyError, EvidenceError, NormalizeError,
            CatalogError, ReadOnlyViolation) as exc:
        print(f"hcsec-hunt: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
