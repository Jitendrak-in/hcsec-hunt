"""Collector tests against scripted HTTP responses, botocore's Stubber and a fake aliyun CLI. No network."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import boto3
import pytest
import requests
from botocore.stub import Stubber

from hcsec_hunt.collectors import alibaba, aws, azure, gcp, github, hcp_terraform
from hcsec_hunt.collectors.base import Allow, ReadOnlyClient, ReadOnlyViolation
from hcsec_hunt.evidence import EvidenceStore
from hcsec_hunt.privacy import ResidencyError, ResidencyGuard

START = datetime(2026, 12, 1, tzinfo=timezone.utc)
END = datetime(2026, 12, 2, tzinfo=timezone.utc)


def response(status=200, body=None, headers=None, url="https://example.invalid/"):
    resp = requests.Response()
    resp.status_code = status
    resp._content = json.dumps(body if body is not None else {}).encode()
    resp.headers.update(headers or {})
    resp.url = url
    return resp


class FakeSession:
    """Returns scripted responses in order; records every request made."""

    def __init__(self, scripted):
        self.scripted = list(scripted)
        self.calls = []

    def request(self, method, url, params=None, json=None, headers=None, timeout=None):
        self.calls.append({"method": method, "url": url, "params": params, "json": json, "headers": headers})
        if not self.scripted:
            raise AssertionError(f"unexpected request {method} {url}")
        return self.scripted.pop(0)


@pytest.fixture
def store(tmp_path):
    return EvidenceStore(tmp_path / "evidence", "TEST")


@pytest.fixture(autouse=True)
def tokens(monkeypatch):
    for name in ("GITHUB_TOKEN", "TFE_TOKEN", "AZURE_ARM_TOKEN", "GRAPH_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN"):
        monkeypatch.setenv(name, "test-token")


def coverage(store):
    return [c for c in store.collection_log() if c.get("type") == "coverage"]


def test_read_only_client_blocks_unlisted_calls(store):
    client = ReadOnlyClient("x", [Allow("GET", r"https://api\.example\.invalid/read")], store, session=FakeSession([]))
    with pytest.raises(ReadOnlyViolation):
        client.request("DELETE", "https://api.example.invalid/read")
    with pytest.raises(ReadOnlyViolation):
        client.request("GET", "https://api.example.invalid/write")
    with pytest.raises(ReadOnlyViolation):
        client.request("POST", "https://api.example.invalid/read")


def test_retry_after_is_honoured_and_logged(store):
    sleeps = []
    session = FakeSession([response(429, {}, {"Retry-After": "7"}), response(200, [])])
    client = ReadOnlyClient("x", [Allow("GET", r"https://api\.example\.invalid/r")], store, session=session,
                            sleep=sleeps.append)
    resp = client.get("https://api.example.invalid/r")
    assert resp.status_code == 200 and 7.0 in sleeps and len(session.calls) == 2
    assert any(e.get("status") == 429 for e in store.collection_log())


def test_github_audit_log_pagination_and_coverage(store):
    page1 = response(200, [{"action": "repo.access", "@timestamp": 1}],
                     {"Link": '<https://api.github.com/orgs/example-org/audit-log?after=abc>; rel="next"'})
    page2 = response(200, [{"action": "repo.access", "@timestamp": 2}])
    session = FakeSession([page1, page2])
    client = github.make_client(store, session=session, sleep=lambda s: None)
    assert github.collect_audit_log(client, store, "example-org", START, END) == 2
    assert session.calls[0]["params"]["phrase"].startswith("created:2026-12-01..2026-12-02")
    assert session.calls[1]["params"] is None and "after=abc" in session.calls[1]["url"]
    assert len(store.manifest()) == 2 and coverage(store)[0]["complete"] is True


def test_github_permission_error_marks_coverage_incomplete(store):
    session = FakeSession([response(403, {"message": "Must have admin rights"})])
    client = github.make_client(store, session=session, sleep=lambda s: None)
    github.collect_audit_log(client, store, "example-org", START, END)
    assert coverage(store)[0]["complete"] is False
    assert any(e.get("type") == "error" for e in store.collection_log())


def test_github_runs_split_when_over_result_cap(store):
    big = response(200, {"total_count": 1500, "workflow_runs": []})
    half = response(200, {"total_count": 10, "workflow_runs": [{"id": i} for i in range(10)]})
    session = FakeSession([big, half, half])
    client = github.make_client(store, session=session, sleep=lambda s: None)
    total = github.collect_runs(client, store, "example-org/infra", START, START)
    assert total == 20 and len(session.calls) == 3
    assert coverage(store)[0]["complete"] is True


def test_hcp_terraform_inventory_never_writes_values(store):
    session = FakeSession([
        response(200, {"data": [{"id": "var-1", "attributes": {"key": "AWS_SECRET_ACCESS_KEY", "value": "super-secret-value",
                                                                "category": "env", "sensitive": False}}]}),
        response(200, {"data": [], "meta": {"pagination": {"next-page": None}}}),
        response(200, {"data": []}),
        response(200, {"data": []}),
    ])
    client = hcp_terraform.make_client(store, session=session, sleep=lambda s: None)
    inv = hcp_terraform.collect_inventory(client, store, "app.terraform.io", "EXAMPLE-ORG", [{"id": "ws-1", "name": "prod"}])
    raw = b"".join(p.read_bytes() for p in store.raw_files())
    assert b"super-secret-value" not in raw
    assert inv["variables"][0]["value"] == hcp_terraform.REDACTED
    assert store.manifest()[0]["redactions"] == ["variable values removed before write"]


def test_hcp_terraform_audit_trail_pagination(store):
    session = FakeSession([response(200, {"data": [{"id": "a"}], "pagination": {"next_page": 2}}),
                           response(200, {"data": [{"id": "b"}], "pagination": {"next_page": None}})])
    client = hcp_terraform.make_client(store, session=session, sleep=lambda s: None)
    assert hcp_terraform.collect_audit_trail(client, store, "app.terraform.io", "EXAMPLE-ORG", START, END) == 2
    assert session.calls[1]["params"]["page[number]"] == 2 and session.calls[0]["params"]["page[size]"] == 1000


def test_azure_activity_and_graph_next_links(store):
    arm_session = FakeSession([response(200, {"value": [{"a": 1}], "nextLink": "https://management.azure.com/subscriptions/s1/providers/Microsoft.Insights/eventtypes/management/values?skiptoken=x"}),
                               response(200, {"value": [{"a": 2}]})])
    arm, _ = azure.make_clients(store, session=arm_session, sleep=lambda s: None)
    assert azure.collect_activity_log(arm, store, "s1", START, END) == 2
    assert "eventTimestamp ge '2026-12-01T00:00:00Z'" in arm_session.calls[0]["params"]["$filter"]
    graph_session = FakeSession([response(200, {"value": [{"id": "s"}]}), response(200, {"value": []})])
    _, graph = azure.make_clients(store, session=graph_session, sleep=lambda s: None)
    assert azure.collect_workload_signins(graph, store, "tenant", START, END) == 1
    assert "signInEventTypes/any(t: t eq 'servicePrincipal')" in graph_session.calls[0]["params"]["$filter"]


def test_gcp_post_pagination_is_the_only_write_verb_allowed(store):
    session = FakeSession([response(200, {"entries": [{"insertId": "1"}], "nextPageToken": "t2"}),
                           response(200, {"entries": [{"insertId": "2"}]})])
    client = gcp.make_client(store, session=session, sleep=lambda s: None)
    assert gcp.collect_audit_logs(client, store, "example-project", START, END) == 2
    assert session.calls[1]["json"]["pageToken"] == "t2" and session.calls[0]["method"] == "POST"
    with pytest.raises(ReadOnlyViolation):
        client.request("POST", "https://logging.googleapis.com/v2/entries:write")


def test_aws_lookup_events_pagination_and_guard(store):
    client = aws.make_client(boto3.Session(region_name="eu-west-1", aws_access_key_id="x", aws_secret_access_key="y"),
                             "cloudtrail", "eu-west-1")
    stub = Stubber(client)
    event = {"EventId": "e1", "EventName": "CreateAccessKey", "CloudTrailEvent": "{}"}
    stub.add_response("lookup_events", {"Events": [event], "NextToken": "n2"})
    stub.add_response("lookup_events", {"Events": [event]})
    with stub:
        total = aws.collect_lookup_events(client, store, "111111111111", "eu-west-1", START, END,
                                          [("EventName", "CreateAccessKey")], sleep=lambda s: None)
    assert total == 2 and coverage(store)[0]["complete"] is True
    with pytest.raises(ReadOnlyViolation):
        client.stop_logging(Name="trail")


def test_aws_guard_blocks_iam_writes():
    client = aws.make_client(boto3.Session(region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y"), "iam")
    with pytest.raises(ReadOnlyViolation):
        client.create_access_key(UserName="x")


class FakeProc:
    def __init__(self, stdout, returncode=0):
        self.stdout, self.returncode, self.stderr = stdout, returncode, ""


def test_alibaba_cli_pagination_and_allow_list(store):
    pages = [json.dumps({"Events": [{"eventId": "1"}], "NextToken": "t"}), json.dumps({"Events": [{"eventId": "2"}]})]
    seen = []

    def runner(argv, **kwargs):
        seen.append(argv)
        return FakeProc(pages.pop(0))
    total = alibaba.collect_lookup_events(store, "5000000000000001", "eu-central-1", START, END,
                                          ResidencyGuard("global"), ["CreateAccessKey"], runner=runner)
    assert total == 2 and seen[1][-2:] == ["--NextToken", "t"]
    with pytest.raises(ReadOnlyViolation):
        alibaba.run_cli(["aliyun", "ram", "CreateAccessKey"], runner=runner)


def test_alibaba_refuses_mainland_regions_outside_china(store):
    with pytest.raises(ResidencyError):
        alibaba.collect_lookup_events(store, "5000000000000001", "cn-hangzhou", START, END, ResidencyGuard("global"),
                                      runner=lambda *a, **k: FakeProc("{}"))
    total = alibaba.collect_lookup_events(store, "5000000000000001", "cn-hongkong", START, END, ResidencyGuard("global"),
                                          runner=lambda *a, **k: FakeProc(json.dumps({"Events": []})))
    assert total == 0


def test_static_read_only_allow_lists():
    """Every REST allow-list entry is GET except Cloud Logging's entries:list read API."""
    import inspect
    from hcsec_hunt.collectors import azure as az, gcp as g, github as gh, hcp_terraform as tfc
    for module in (az, g, gh, tfc):
        source = inspect.getsource(module)
        for method in ("PUT", "PATCH", "DELETE"):
            assert f'Allow("{method}"' not in source
    assert inspect.getsource(gh).count('Allow("POST"') == 0
    assert inspect.getsource(g).count('Allow("POST"') == 1 and "entries:list" in inspect.getsource(g)
    for service, ops in aws.READ_OPERATIONS.items():
        assert all(op.startswith(("List", "Get", "Describe", "Lookup")) for op in ops), service
