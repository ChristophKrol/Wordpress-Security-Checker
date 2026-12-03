import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from neo4j.exceptions import ServiceUnavailable

from vullink_checker import service
from vullink_checker.app import create_app
from vullink_checker.auth import hash_token, new_token
from vullink_checker.config import Settings, parse_tokens
from wpcrawler.matching.vullink import cypher_str

FIXTURE = Path(__file__).resolve().parents[2] / "VulLink-Crawler" / "tests" / "fixtures" / "inventory.json"
TOKEN, DIGEST = new_token()
AUTH = {"Authorization": f"Bearer {TOKEN}"}


class FakeGraph:
    """Answers the matcher's queries for a few products; everything else has no vulnerabilities."""
    ROWS = {
        "wordpress": [{"id": "CVE-2099-1", "cve": "CVE-2099-1", "title": "Core XSS", "wfCvss": 6.1, "nvdCvss": None,
                       "severity": "Medium", "kev": False, "links": [], "ranges": ["<6.9.5"], "exact": [],
                       "patched": ["6.9.5"], "hasPatch": True, "product": "wordpress",
                       "vendorRanges": [], "vendorVersions": []}],
        "npm:jquery": [{"id": "CVE-2020-11023", "cve": "CVE-2020-11023", "title": "Potential XSS in jQuery",
                        "wfCvss": None, "nvdCvss": 6.9, "severity": "MODERATE", "kev": True, "links": [],
                        "ranges": [">=1.0.3 <3.5.0"], "exact": [], "patched": ["3.5.0"], "hasPatch": True,
                        "product": "npm:jquery", "vendorRanges": [], "vendorVersions": []}],
    }

    def __init__(self, fail=False):
        self.fail = fail
        self.queries = []

    def query(self, cypher):
        self.queries.append(cypher)
        if self.fail:
            raise ServiceUnavailable("down")
        if "DataSource" in cypher:
            return [{"name": "nvd", "lastSync": "2026-12-01T07:56:06+00:00"}]
        for product, rows in self.ROWS.items():
            if f"productName: {cypher_str(product)}" in cypher:
                return [dict(r) for r in rows]
        return []


def make(fail=False, **overrides):
    graph = FakeGraph(fail)
    settings = Settings(tokens={DIGEST: "dashboard-test"}, **overrides)
    return TestClient(create_app(settings, client=graph), raise_server_exceptions=False), graph


def inventory(**changes):
    data = json.loads(FIXTURE.read_text())
    data["libraries"].append({"ecosystem": "npm", "name": "jquery", "version": "1.12.4", "in": "plugin:x"})
    data["environment"]["administrators"] = {"count": 1, "logins": ["secret-admin-name"]}
    data.update(changes)
    return data


def test_health_needs_no_token_and_reveals_nothing():
    client, _ = make()
    r = client.get("/v1/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert "server" not in {k.lower() for k in r.headers} or "uvicorn" not in r.headers.get("server", "")


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": TOKEN},
                                     {"Authorization": "Basic " + TOKEN}])
def test_check_and_status_require_a_valid_token(headers):
    client, graph = make()
    assert client.post("/v1/check", json=inventory(), headers=headers).status_code == 401
    assert client.get("/v1/status", headers=headers).status_code == 401
    assert graph.queries == []                              # nothing reached the database


def test_check_result():
    client, _ = make()
    r = client.post("/v1/check", json=inventory(), headers=AUTH)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["schema"] == "vullink-check/1" and body["site"]["url"] == "https://example.com"
    s = body["summary"]
    assert s["vulnerableComponents"] == 2 and s["activelyExploited"] == 1
    assert s["vulnerabilities"]["medium"] == 2              # CVSS 6.1 and 6.9 -> medium
    comps = {c["type"] + ":" + c["slug"]: c for c in body["components"]}
    assert comps["core:wordpress"]["upgradeTo"] == "6.9.5"
    assert comps["library:js:jquery"]["vulnerabilities"][0]["severity_level"] == "medium"
    assert comps["library:js:jquery"]["in"] == ["plugin:x"]
    assert {f["id"] for f in body["findings"]} >= {"inactive-plugins"}
    assert body["dataSources"] == [{"name": "nvd", "lastSync": "2026-12-01T07:56:06+00:00"}]
    assert "secret-admin-name" not in r.text                # environment data is not echoed back
    assert "facts" not in body and "environment" not in body


@pytest.mark.parametrize("payload,ctype,status", [
    (b"not json", "application/json", 400),
    (b"[1, 2]", "application/json", 422),
    (json.dumps({"schema": "other"}).encode(), "application/json", 422),
    (json.dumps({"schema": "vullink-inventory/1", "components": "x"}).encode(), "application/json", 422),
    (json.dumps({"schema": "vullink-inventory/1"}).encode(), "text/plain", 415),
])
def test_bad_requests(payload, ctype, status):
    client, _ = make()
    r = client.post("/v1/check", content=payload, headers={**AUTH, "Content-Type": ctype})
    assert r.status_code == status, r.text
    assert "Traceback" not in r.text


def test_size_limits():
    client, _ = make(max_body_bytes=2000, max_components=3)
    assert client.post("/v1/check", json=inventory(), headers=AUTH).status_code == 413     # body
    client, _ = make(max_components=3)
    assert client.post("/v1/check", json=inventory(), headers=AUTH).status_code == 413     # component count


def test_rate_limit():
    client, _ = make(rate_per_minute=2)
    codes = [client.get("/v1/status", headers=AUTH).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_database_down_is_503():
    client, _ = make(fail=True)
    r = client.post("/v1/check", json=inventory(), headers=AUTH)
    assert r.status_code == 503 and r.headers["retry-after"] == "60"


def test_docs_are_off_by_default():
    client, _ = make()
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404


def test_token_configuration():
    assert parse_tokens(f"a:{DIGEST}, b:{hash_token('x')}") == {DIGEST: "a", hash_token("x"): "b"}
    for bad in ("a", "a:123", f":{DIGEST}", "a:" + "g" * 64):
        with pytest.raises(ValueError):
            parse_tokens(bad)


@pytest.mark.parametrize("vuln,level", [
    ({"cvss": 9.8}, "critical"), ({"cvss": 7.0}, "high"), ({"cvss": 4.0}, "medium"), ({"cvss": 2.0}, "low"),
    ({"cvss": None, "severity": "MODERATE"}, "medium"), ({"severity": "High"}, "high"), ({}, "unknown"),
])
def test_severity_levels(vuln, level):
    assert service.severity_level(vuln) == level
