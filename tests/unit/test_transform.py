import copy
import json
import os
from datetime import datetime, timezone

import pytest

from dd_sync.config import Settings
from dd_sync.transform import (derive_status, engagement_source, name_source, parse_ts,
                               repo_and_source, repo_source, scm_source, to_row, tombstone_row)

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "fixtures", "finding_open.json")
SYNCED = datetime(2026, 12, 11, 5, 30, 12, 345678, tzinfo=timezone.utc)


def finding(**over):
    with open(FIXTURE) as fh:
        f = json.load(fh)
    f.update(over)
    return f


def row(f=None, division_map=None, public_url="http://dd.local:8080"):
    return to_row(f or finding(), division_map or {}, public_url, SYNCED)


FLAGS = dict(false_p=False, out_of_scope=False, risk_accepted=False, is_mitigated=False, active=False)


@pytest.mark.parametrize(
    "flags,expected",
    [
        (dict(false_p=True), "false_positive"),
        (dict(out_of_scope=True), "out_of_scope"),
        (dict(risk_accepted=True), "risk_accepted"),
        (dict(is_mitigated=True), "mitigated"),
        (dict(active=True), "open"),
        (dict(), "inactive"),
        (dict(false_p=True, is_mitigated=True, active=False), "false_positive"),
        (dict(risk_accepted=True, is_mitigated=True), "risk_accepted"),
        (dict(out_of_scope=True, risk_accepted=True, active=True), "out_of_scope"),
        (dict(is_mitigated=True, active=True), "mitigated"),
    ],
)
def test_status_precedence(flags, expected):
    f = dict(FLAGS)
    f.update(flags)
    assert derive_status(f) == expected


def test_to_row_maps_hierarchy():
    r = row()
    assert r["finding_id"] == 42
    assert r["product_suite"] == "gateway"
    assert r["product"] == "Gateway Core"
    assert r["product_id"] == 9
    assert r["repo"] == "payments-api"
    assert r["defect_type"] == "Trivy Scan"
    assert r["severity"] == "high"
    assert r["vulnerability_ids"] == ["CVE-2024-1"]
    assert r["is_deleted"] == 0
    assert r["status"] == "open"
    assert r["active"] == 1 and r["verified"] == 0
    assert r["found_at"] == "2026-12-01 00:00:00"
    assert r["created_at"] == "2026-12-01 08:15:30"
    assert r["last_status_update"] == "2026-12-02 09:00:00"
    assert r["synced_at"] == "2026-12-11 05:30:12.345"
    assert set(r) == {
        "finding_id", "division", "product_suite", "product_id", "product", "repo",
        "source", "defect_type", "title", "severity", "status", "active", "verified", "false_p",
        "is_mitigated", "risk_accepted", "out_of_scope", "cwe", "vulnerability_ids",
        "component_name", "component_version", "file_path", "line", "found_at",
        "created_at", "last_status_update", "mitigated_at", "finding_url", "synced_at",
        "is_deleted",
    }


@pytest.mark.parametrize(
    "tags,expected",
    [
        (None, ""),
        ([], ""),
        (["scm:gitlab"], "gitlab"),
        (["team-a", "scm:azure-devops", "prod"], "azure-devops"),
        (["SCM:GitLab "], "gitlab"),
        (["scm:"], ""),
        (["scmgitlab", "source:gitlab"], ""),
        (["scm:gitlab", "scm:gitlab"], "gitlab"),
        (["scm:gitlab", "scm:azure-devops"], "azure-devops,gitlab"),
    ],
)
def test_scm_source(tags, expected):
    assert scm_source(tags) == expected


@pytest.mark.parametrize(
    "name,expected",
    [
        ("gitlab:billing-api", "gitlab"),
        ("gitlab:group/sub/billing-api", "gitlab"),
        ("azure:project/billing-api", "azure-devops"),
        ("azure-devops:billing-api", "azure-devops"),
        (" GitLab :billing-api", "gitlab"),
        ("AZURE:billing-api", "azure-devops"),
        ("billing-api", ""),
        ("gitlab", ""),
        (":billing-api", ""),
        ("github:billing-api", ""),
        ("gitlb:billing-api", ""),
        ("https://gitlab.example/billing-api", ""),
        ("", ""),
        (None, ""),
    ],
)
def test_name_source(name, expected):
    assert name_source(name) == expected


@pytest.mark.parametrize(
    "name,tags,expected",
    [
        ("gitlab:billing-api", None, "gitlab"),
        ("gitlab:billing-api", ["scm:azure-devops"], "gitlab"),  # the name wins
        ("billing-api", ["scm:azure-devops"], "azure-devops"),  # no prefix: the tag
        ("github:billing-api", ["scm:gitlab"], "gitlab"),  # unknown prefix: the tag
        ("billing-api", [], ""),
    ],
)
def test_repo_source(name, tags, expected):
    assert repo_source(name, tags) == expected


def test_to_row_source():
    assert row()["source"] == ""
    assert row(finding(tags=["scm:gitlab", "pci"]))["source"] == "gitlab"
    f = finding(tags=["scm:azure-devops"])
    f["related_fields"]["test"]["engagement"]["name"] = "gitlab:payments-api"
    r = row(f)
    assert (r["source"], r["repo"]) == ("gitlab", "gitlab:payments-api")  # repo keeps the prefix


@pytest.mark.parametrize(
    "name,expected",
    [
        ("gitlab", "gitlab"),
        ("azure", "azure-devops"),
        ("azure-devops", "azure-devops"),
        (" GitLab ", "gitlab"),
        ("AZURE", "azure-devops"),
        ("gitlab:billing-api", ""),  # the earlier layout: a prefix, not the whole name
        ("gitlb", ""),
        ("github", ""),
        ("gitlab ci", ""),
        ("", ""),
        (None, ""),
    ],
)
def test_engagement_source(name, expected):
    assert engagement_source(name) == expected


@pytest.mark.parametrize(
    "product,engagement,tags,expected",
    [
        # Product = <suite>:<repo>, Engagement = the source system
        ("gateway:billing-api", "gitlab", None, ("billing-api", "gitlab")),
        ("gateway:billing-api", "Azure", None, ("billing-api", "azure-devops")),
        ("gateway:billing-api", "gitlab", ["scm:azure-devops"], ("billing-api", "gitlab")),
        ("gateway:group/billing:api", "gitlab", None, ("group/billing:api", "gitlab")),  # first colon
        ("gateway: billing-api ", "gitlab", None, ("billing-api", "gitlab")),
        ("billing-api", "gitlab", None, ("billing-api", "gitlab")),  # no colon: the whole name
        ("gateway:", "gitlab", None, ("gateway:", "gitlab")),  # nothing after it: the whole name
        # Engagement is not a source system: the earlier layout, Engagement = repo
        ("Gateway Core", "gitlab:billing-api", None, ("gitlab:billing-api", "gitlab")),
        ("Gateway Core", "billing-api", ["scm:gitlab"], ("billing-api", "gitlab")),
        ("gateway:billing-api", "gitlb", None, ("gitlb", "")),  # a typo stays visible
    ],
)
def test_repo_and_source(product, engagement, tags, expected):
    assert repo_and_source(product, engagement, tags) == expected


def test_to_row_suite_repo_layout():
    f = finding()
    engagement = f["related_fields"]["test"]["engagement"]
    engagement["name"] = "gitlab"
    engagement["product"]["name"] = "gateway:billing-api"
    r = row(f)
    assert (r["product_suite"], r["product"], r["repo"], r["source"]) == \
        ("gateway", "gateway:billing-api", "billing-api", "gitlab")


def test_duplicate_becomes_tombstone_row():
    assert row(finding(duplicate=True))["is_deleted"] == 1


def test_division_lookup_is_exact():
    m = {"gateway": "payments"}

    def with_suite(name):
        f = finding()
        f = copy.deepcopy(f)
        f["related_fields"]["test"]["engagement"]["product"]["prod_type"]["name"] = name
        return row(f, m)

    assert with_suite("gateway")["division"] == "payments"
    assert with_suite("Gateway")["division"] == ""
    assert with_suite("gateway ")["division"] == ""


def test_url_only_from_id():
    r = row(finding(title='"><script>'), public_url="http://dd.local:8080/")
    assert r["finding_url"] == "http://dd.local:8080/finding/42"


def test_parse_ts_variants():
    a = parse_ts("2026-12-11T05:30:12.123456Z")
    b = parse_ts("2026-12-11T13:30:12.123456+08:00")
    assert a == b
    assert a.utcoffset().total_seconds() == 0
    assert parse_ts("2026-12-11T05:30:12Z") == parse_ts("2026-12-11T13:30:12+08:00")
    assert parse_ts(None) is None


def test_nulls_become_defaults():
    r = row(finding(cwe=None, line=None, file_path=None, mitigated=None,
                    component_name=None, component_version=None, last_status_update=None))
    assert (r["cwe"], r["line"], r["file_path"], r["mitigated_at"]) == (0, 0, "", None)
    assert r["component_name"] == "" and r["component_version"] == ""
    assert r["last_status_update"] is None


def test_mitigated_timestamp_formatted():
    r = row(finding(mitigated="2026-12-03T10:00:00+02:00", is_mitigated=True, active=False))
    assert r["mitigated_at"] == "2026-12-03 08:00:00"
    assert r["status"] == "mitigated"


def test_to_row_on_real_page():
    # A real /api/v2/findings/?related_fields=true page from DefectDojo 2.40.3 (make defectdojo-seed).
    path = os.path.join(os.path.dirname(__file__), "..", "fixtures", "findings_page_real.json")
    with open(path) as fh:
        page = json.load(fh)
    assert page["results"]
    for f in page["results"]:
        r = to_row(f, {"gateway": "payments"}, "http://localhost:8080", SYNCED)
        for col in ("product_suite", "product", "repo", "defect_type"):
            assert r[col], (f["id"], col)
        assert r["finding_url"] == "http://localhost:8080/finding/%d" % f["id"]


def test_tombstone_row():
    t = tombstone_row(7, SYNCED)
    assert t == {"finding_id": 7, "synced_at": "2026-12-11 05:30:12.345", "is_deleted": 1}


def test_settings_from_env():
    base = {"DD_API_URL": "http://dd:8080", "CLICKHOUSE_HOST": "ch", "CLICKHOUSE_PORT": "8123",
            "CLICKHOUSE_SYNC_USER": "dd_sync", "CLICKHOUSE_SYNC_PASSWORD": "pw"}
    with pytest.raises(ValueError):
        Settings.from_env(base)
    with pytest.raises(ValueError):
        Settings.from_env(dict(base, DD_SYNC_USER="u"))
    s = Settings.from_env(dict(base, DD_API_TOKEN="tok"))
    assert s.dd_token == "tok"
    assert s.dd_public_url == "http://dd:8080"
    assert s.ch_url == "http://ch:8123"
    assert s.ch_user == "dd_sync" and s.ch_password == "pw"
    assert s.dd_verify is True and s.ch_verify is True
    assert (s.page_size, s.overlap_minutes, s.guard_ratio) == (500, 30, 0.8)
    s = Settings.from_env(dict(base, DD_SYNC_USER="u", DD_SYNC_PASSWORD="p", DD_PUBLIC_URL="http://pub",
                               DD_VERIFY="/ca.pem", CLICKHOUSE_VERIFY="false",
                               CLICKHOUSE_SYNC_URL="https://ch:8443", DD_SYNC_GUARD_RATIO="0.5"))
    assert s.dd_token is None and s.dd_user == "u" and s.dd_password == "p"
    assert s.dd_public_url == "http://pub"
    assert s.dd_verify == "/ca.pem" and s.ch_verify is False
    assert s.ch_url == "https://ch:8443" and s.guard_ratio == 0.5


@pytest.mark.parametrize("ratio", ["0", "-0.5", "1.5", "nan", "inf", "abc"])
def test_settings_from_env_rejects_bad_guard_ratio(ratio):
    env = {"DD_API_URL": "http://dd:8080", "DD_API_TOKEN": "tok", "CLICKHOUSE_SYNC_USER": "u",
           "CLICKHOUSE_SYNC_PASSWORD": "p", "DD_SYNC_GUARD_RATIO": ratio}
    with pytest.raises(ValueError, match="DD_SYNC_GUARD_RATIO|guard_ratio"):
        Settings.from_env(env)


@pytest.mark.parametrize("ratio", ["1", "0.01", " 0.5 "])
def test_settings_from_env_accepts_guard_ratio(ratio):
    env = {"DD_API_URL": "http://dd:8080", "DD_API_TOKEN": "tok", "CLICKHOUSE_SYNC_USER": "u",
           "CLICKHOUSE_SYNC_PASSWORD": "p", "DD_SYNC_GUARD_RATIO": ratio}
    assert Settings.from_env(env).guard_ratio == float(ratio)
