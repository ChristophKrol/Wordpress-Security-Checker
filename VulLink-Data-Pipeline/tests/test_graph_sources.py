"""Integration tests for sources/graph.py against the local Neo4j (skipped if it isn't reachable).

They use their own IDs (TEST-*, test-*) and source names, and remove everything they create.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sources import graph  # noqa: E402

VULN, PRODUCT = "TEST-GRAPH-0001", "test-graph-product"


@pytest.fixture(scope="module")
def driver():
    try:
        from sources.common import neo4j_driver
        drv = neo4j_driver()
    except Exception as exc:  # no database running / no password
        pytest.skip(f"Neo4j not available: {exc}")
    graph.ensure_schema(drv)
    yield drv
    with drv.session() as s:
        s.run("MATCH (v:Vulnerability {vulnID: $v}) DETACH DELETE v", v=VULN).consume()
        s.run("MATCH (p:Product {productName: $p}) DETACH DELETE p", p=PRODUCT).consume()
    drv.close()


def record(ranges, patched, edge=None, exact=()):
    return {"vulnID": VULN, "props": {"description": "test"},
            "affects": [{"productName": PRODUCT, "productType": "application", "vendorName": None,
                         "affectedVersion": list(exact), "versionRanges": ranges, "patchedVersions": patched,
                         "edgeProps": edge or {}}]}


def edge(driver):
    with driver.session() as s:
        rec = s.run("MATCH (:Vulnerability {vulnID: $v})-[r:AFFECTS]->(:Product {productName: $p}) RETURN r",
                    v=VULN, p=PRODUCT).single()
        return dict(rec["r"]) if rec else None


def test_sources_update_only_their_own_part_of_a_shared_edge(driver):
    graph.load_records(driver, "testa", [record(["<2.0"], ["2.0"], {"patched": True, "remediation": ["Update to 2.0"]})])
    graph.load_records(driver, "testb", [record(["<=1.9"], [], exact=["1.5"])])
    r = edge(driver)
    assert sorted(r["sources"]) == ["testa", "testb"]
    assert sorted(r["versionRanges"]) == ["<2.0", "<=1.9"]
    assert r["patchedVersions"] == ["2.0"] and r["patched"] is True and r["affectedVersion"] == ["1.5"]

    # source A changes its data: its old range/fix must disappear, B's must stay
    graph.load_records(driver, "testa", [record(["<3.0"], ["3.0"], {"patched": True, "remediation": ["Update to 3.0"]})])
    r = edge(driver)
    assert sorted(r["versionRanges"]) == ["<3.0", "<=1.9"]
    assert r["patchedVersions"] == ["3.0"]
    assert r["remediation"] == ["Update to 3.0"]
    assert r["numOfVersion"] == 1

    # reloading identical data changes nothing
    graph.load_records(driver, "testa", [record(["<3.0"], ["3.0"], {"patched": True, "remediation": ["Update to 3.0"]})])
    assert edge(driver) == r


def test_withdrawing_a_source_keeps_the_other_sources_data(driver):
    graph.remove_records(driver, "testa", [VULN])
    r = edge(driver)
    assert r["sources"] == ["testb"]
    assert r["versionRanges"] == ["<=1.9"] and r["patchedVersions"] == [] and r.get("patched") is None   # no source states it anymore -> property removed
    assert not any(k.startswith("src_testa_") for k in r)

    graph.remove_records(driver, "testb", [VULN])
    with driver.session() as s:
        assert s.run("MATCH (v:Vulnerability {vulnID: $v}) RETURN count(v) AS c", v=VULN).single()["c"] == 0
