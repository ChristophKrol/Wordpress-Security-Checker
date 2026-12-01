import json
from pathlib import Path

import pytest

from wpcrawler import inventory, report
from wpcrawler.matching import vullink

FIXTURE = Path(__file__).parent / "fixtures" / "inventory.json"


def test_load_inventory_components_and_findings():
    result = inventory.load(FIXTURE)
    assert result.mode == "server-inventory" and result.is_wordpress
    assert result.components["core:wordpress"].version == "6.9.1"
    cf7 = result.components["plugin:contact-form-7"]
    assert cf7.version == "5.8.4" and cf7.details["status"] == "inactive"
    assert cf7.version_evidence.confidence == "high"
    assert result.components["server:mariadb"].version == "10.11.6"
    assert [f.id for f in result.findings] == ["default-salts"]
    assert result.extra["libraries"][0]["name"] == "phpmailer/phpmailer"


def test_hostile_or_invalid_entries_are_dropped():
    result = inventory.load(FIXTURE)
    assert not any("passwd" in k for k in result.components)
    assert "unknown:x" not in result.components
    assert result.components["plugin:weird-version"].version is None   # invalid version discarded
    assert any("skipped invalid component" in e for e in result.errors)


def test_wrong_schema_is_rejected(tmp_path):
    bad = tmp_path / "x.json"
    bad.write_text(json.dumps({"schema": "something-else"}))
    with pytest.raises(ValueError):
        inventory.load(bad)


def test_report_shows_status_update_and_inventory_sections():
    text = report.render(inventory.load(FIXTURE), matched=False)
    assert "(inactive)" in text and "update available: 6.2.5" in text
    assert "Integrity (checksums against wordpress.org)" in text
    assert "Bundled libraries: 1 Composer packages" in text
    assert "mariadb-server 1:10.11.6-0+deb12u1" in text


def test_database_servers_map_to_vullink_products():
    assert vullink.SERVER_PRODUCTS["mariadb"] == [("mariadb", ["mariadb"])]
    assert vullink.SERVER_PRODUCTS["mysql"] == [("mysql", ["oracle"])]


def test_bundled_libraries_become_matchable_components():
    result = inventory.load(FIXTURE)
    lib = result.components["library:phpmailer/phpmailer"]
    assert lib.version == "6.8.0" and lib.details["in"] == ["plugin:some-plugin"]
    assert vullink.products_for(lib) == [("composer:phpmailer/phpmailer", None)]
    vullink.build_query("composer:phpmailer/phpmailer", None)   # "/" passes the query encoder


def test_same_library_in_two_versions_and_hostile_names(tmp_path):
    data = json.loads(FIXTURE.read_text())
    data["libraries"] += [
        {"ecosystem": "composer", "name": "phpmailer/phpmailer", "version": "6.8.0", "in": "theme:t"},
        {"ecosystem": "composer", "name": "PHPMailer/PHPMailer", "version": "5.2.0", "in": "plugin:old"},
        {"ecosystem": "composer", "name": "x' OR 1=1 //", "version": "1.0", "in": "plugin:evil"},
    ]
    path = tmp_path / "inv.json"
    path.write_text(json.dumps(data))
    result = inventory.load(path)
    assert result.components["library:phpmailer/phpmailer"].details["in"] == ["plugin:some-plugin", "theme:t"]
    old = result.components["library:phpmailer/phpmailer@5.2.0"]
    assert old.version == "5.2.0" and vullink.products_for(old) == [("composer:phpmailer/phpmailer", None)]
    assert any("skipped invalid library" in e for e in result.errors)
    assert not any("OR" in k for k in result.components)


def test_javascript_libraries_map_to_npm_products(tmp_path):
    data = json.loads(FIXTURE.read_text())
    data["libraries"] += [
        {"ecosystem": "npm", "name": "jquery", "version": "1.12.4", "in": "plugin:old-slider", "file": "js/jquery.min.js"},
        {"ecosystem": "npm", "name": "@fancyapps/fancybox", "version": "3.5.7", "in": "theme:t", "file": "a.js"},
        {"ecosystem": "npm", "name": "<script>", "version": "1.0", "in": "plugin:evil"},
    ]
    path = tmp_path / "inv.json"
    path.write_text(json.dumps(data))
    result = inventory.load(path)
    jq = result.components["library:js:jquery"]
    assert jq.version == "1.12.4" and vullink.products_for(jq) == [("npm:jquery", None)]
    assert "js/jquery.min.js in plugin:old-slider" in jq.evidence[0].detail
    assert any("Node.js-only" in n for n in jq.notes)
    fancy = result.components["library:js:@fancyapps/fancybox"]
    vullink.build_query(vullink.products_for(fancy)[0][0], None)      # scoped name passes the encoder
    assert any("skipped invalid library: npm:<script>" in e for e in result.errors)
    assert "1 Composer packages, 2 JavaScript libraries" in report.render(result, matched=False)
