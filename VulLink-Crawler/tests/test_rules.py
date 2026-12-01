import json
from pathlib import Path

import pytest

from wpcrawler import inventory, report
from wpcrawler.rules import engine as rules

FIXTURE = Path(__file__).parent / "fixtures" / "inventory.json"


def _rule(when, **kw):
    return rules.Rule(id=kw.pop("id", "r"), title=kw.pop("title", "T"), severity="low", when=when, **kw)


@pytest.mark.parametrize("cond,facts,expected", [
    ({"fact": "a", "equals": True}, {"a": True}, True),
    ({"fact": "a", "equals": True}, {"a": False}, False),
    ({"fact": "a", "equals": True}, {}, None),                              # missing = unknown, not false
    ({"fact": "a", "nonempty": True}, {"a": []}, False),
    ({"fact": "a", "intersects": ["Admin"]}, {"a": ["bob", "admin"]}, True),
    ({"fact": "a", "version_lt": "8.2"}, {"a": "8.1.29"}, True),
    ({"fact": "a", "version_gte": "8.2"}, {"a": "8.10.0"}, True),
    ({"fact": "a", "gt": 5}, {"a": 6}, True),
    ({"fact": "a", "any_bits": "0004"}, {"a": "0644"}, True),
    ({"fact": "a", "any_bits": "0004"}, {"a": "0640"}, False),
    ({"all": [{"fact": "a", "equals": 1}, {"fact": "b", "equals": 1}]}, {"a": 0}, False),   # false wins over unknown
    ({"all": [{"fact": "a", "equals": 1}, {"fact": "b", "equals": 1}]}, {"a": 1}, None),
    ({"any": [{"fact": "a", "equals": 1}, {"fact": "b", "equals": 1}]}, {"b": 1}, True),    # true wins over unknown
])
def test_conditions(cond, facts, expected):
    assert rules._check(cond, facts) is expected


def test_findings_render_placeholders_and_unchecked_rules():
    out = rules.evaluate([_rule({"fact": "x", "nonempty": True}, id="a", detail="items: {x}", where="{w}"),
                          _rule({"fact": "missing", "equals": True}, id="b")],
                         {"x": [str(i) for i in range(12)], "w": "here"})
    assert [f.id for f in out.findings] == ["a"] and out.unchecked == ["b"]
    assert out.findings[0].detail == "items: 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 (+2 more)"
    assert out.findings[0].url == "here"


def test_default_ruleset_is_valid():
    loaded = rules.load()
    assert len(loaded) >= 25 and len({r.id for r in loaded}) == len(loaded)


@pytest.mark.parametrize("bad", [
    "- {id: x, title: t, severity: urgent, when: {fact: a, equals: 1}}",
    "- {id: x, title: t, severity: low, when: {fact: a, matches: 1}}",
    "- {id: x, title: t, severity: low, when: {fact: a}}",
    "- {id: x, title: t, severity: low, when: {all: []}}",
    "- {id: x, title: t, severity: low, when: {fact: a, equals: 1}, typo: 1}",
])
def test_invalid_rules_are_rejected(tmp_path, bad):
    path = tmp_path / "r.yaml"
    path.write_text(bad)
    with pytest.raises(rules.RuleError):
        rules.load(path)


def test_server_inventory_rules(tmp_path):
    data = json.loads(FIXTURE.read_text())
    data["environment"].update({
        "wpConfig": {"WP_DEBUG": True, "WP_DEBUG_DISPLAY": True, "DISALLOW_FILE_EDIT": False,
                     "DISALLOW_FILE_MODS": False, "base_prefix": "wp_", "xmlrpc_enabled": False,
                     "default_salts": [], "file_mode": "0644", "file": "/var/www/html/wp-config.php",
                     "debug_log_public": False, "AUTOMATIC_UPDATER_DISABLED": False},
        "php": {"allow_url_include": "0"},
        "administrators": {"count": 2, "logins": ["Admin", "jane"]},
    })
    data["findings"] = []
    path = tmp_path / "inv.json"
    path.write_text(json.dumps(data))
    result = inventory.load(path)
    rules.apply(result)
    ids = {f.id for f in result.findings}
    assert ids >= {"debug-display", "file-edit-enabled", "wp-config-world-readable", "guessable-admin-login",
                   "default-table-prefix", "inactive-plugins"}
    assert not ids & {"default-salts", "xmlrpc-enabled", "php-allow-url-include", "wp-config-world-writable",
                      "core-modified", "many-admins"}
    readable = next(f for f in result.findings if f.id == "wp-config-world-readable")
    assert readable.url == "/var/www/html/wp-config.php" and "0644" in readable.detail
    assert "no-hsts" in result.rules["unchecked"]                   # website-only rule
    text = report.render(result, matched=False)
    assert "fix: define('DISALLOW_FILE_EDIT', true);" in text and "not checked" in text


def test_rule_findings_replace_old_collector_findings_with_same_id():
    result = inventory.load(FIXTURE)          # old-style inventory: finding "default-salts" from the collector
    result.facts["wp.default_salts"] = ["AUTH_KEY"]
    rules.apply(result)
    assert [f.id for f in result.findings].count("default-salts") == 1
    assert "AUTH_KEY" in next(f for f in result.findings if f.id == "default-salts").detail
