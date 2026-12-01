"""Unit tests for the GitHub Advisory Database transform (no network, no Neo4j)."""
from sources import ghsa


def _adv(id_, package, events=None, aliases=("CVE-2099-0001",), **extra):
    affected = {"package": {"name": package, "ecosystem": "Packagist"}}
    if events is not None:
        affected["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    affected.update(extra.pop("affected_extra", {}))
    return {"id": id_, "aliases": list(aliases), "summary": "Example", "details": "Details",
            "published": "2025-01-02T00:00:00Z", "modified": "2025-01-03T00:00:00Z",
            "affected": [affected], "references": [{"url": "https://example.com/a"}],
            "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]}, **extra}


def test_ranges_from_osv_events():
    aff = {"ranges": [{"type": "ECOSYSTEM", "events": [
        {"introduced": "0"}, {"fixed": "1.2.3"}, {"introduced": "2.0"}, {"last_affected": "2.4"}]}]}
    assert ghsa.version_ranges(aff) == (["<1.2.3", ">=2.0 <=2.4"], ["1.2.3"])


def test_open_range_uses_last_known_affected_version():
    aff = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
           "database_specific": {"last_known_affected_version_range": "<= 5.2.1"}}
    assert ghsa.version_ranges(aff) == (["<=5.2.1"], [])
    assert ghsa.version_ranges({"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}) == (["*"], [])


def test_wordpress_packages_also_affect_the_plugin_product():
    rec = ghsa.transform("CVE-2099-0001", [_adv("GHSA-aaaa-bbbb-cccc", "WooCommerce/woocommerce",
                                                [{"introduced": "0"}, {"fixed": "9.1"}])])
    names = {a["productName"]: a for a in rec["affects"]}
    assert set(names) == {"composer:woocommerce/woocommerce", "wp-plugin:woocommerce"}
    assert names["wp-plugin:woocommerce"]["versionRanges"] == ["<9.1"]
    assert names["wp-plugin:woocommerce"]["slug"] == "woocommerce"
    assert rec["props"]["ghsaURLs"] == ["https://github.com/advisories/GHSA-aaaa-bbbb-cccc"]
    assert rec["weaknesses"] == ["79"]
    assert {a["productName"] for a in ghsa.transform("X", [_adv("GHSA-x", "wpackagist-theme/astra", [])])["affects"]} \
        == {"composer:wpackagist-theme/astra", "wp-theme:astra"}


def test_grouping_by_cve_and_withdrawn():
    advisories = {
        "GHSA-1": _adv("GHSA-1", "a/b", [{"introduced": "0"}, {"fixed": "1"}]),
        "GHSA-2": _adv("GHSA-2", "c/d", [{"introduced": "0"}, {"fixed": "2"}]),          # same CVE
        "GHSA-3": _adv("GHSA-3", "e/f", [{"introduced": "0"}, {"fixed": "3"}], aliases=()),
        "GHSA-4": _adv("GHSA-4", "g/h", [{"introduced": "0"}], withdrawn="2025-02-01T00:00:00Z"),
    }
    groups = ghsa.group_by_vuln(advisories)
    assert sorted(groups) == ["CVE-2099-0001", "GHSA-3"]
    assert [r["id"] for r in groups["CVE-2099-0001"]] == ["GHSA-1", "GHSA-2"]


def test_single_versions_without_ranges():
    rec = ghsa.transform("X", [_adv("GHSA-x", "a/b", affected_extra={"versions": ["2025.11"]})])
    assert rec["affects"][0]["affectedVersion"] == ["2025.11"]
    assert rec["affects"][0]["versionRanges"] == []


def test_hash_ignores_modified_timestamp():
    a = _adv("GHSA-1", "a/b", [{"introduced": "0"}, {"fixed": "1"}])
    b = dict(a, modified="2030-01-01T00:00:00Z")
    assert ghsa.content_hash([a]) == ghsa.content_hash([b])


def test_npm_advisories_map_to_npm_products_and_skip_other_ecosystems():
    rec = _adv("GHSA-j", "jquery", [{"introduced": "0"}, {"fixed": "3.5.0"}])
    rec["affected"][0]["package"]["ecosystem"] = "npm"
    rec["affected"].append({"package": {"name": "org.webjars.npm:jquery", "ecosystem": "Maven"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.0"}]}]})
    out = ghsa.transform("CVE-2099-0002", [rec])
    assert [(a["productName"], a["productType"], a["versionRanges"]) for a in out["affects"]] == \
        [("npm:jquery", "npm-package", ["<3.5.0"])]


def test_collector_libraries_are_all_queried():
    """Every JS library VulLink-Collector recognises must have its advisories loaded."""
    import re
    from pathlib import Path
    php = (Path(__file__).resolve().parents[2] / "VulLink-Collector" / "collect.php").read_text()
    block = php[php.index("$vl_js_signatures = array("):php.index("$vl_js_max_files")]
    libs = set(re.findall(r"^\s*'([^']+)'\s*=>\s*array\(", block, re.M))
    assert len(libs) > 30
    assert libs <= set(ghsa.NPM_PACKAGES), sorted(libs - set(ghsa.NPM_PACKAGES))
