"""Load a server-side inventory (VulLink-Collector, schema vullink-inventory/1) as a ScanResult.

The inventory comes from a server you control, but it is still treated as untrusted input: slugs and
versions pass the same validation as crawled values before they reach a query.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional, Union

from .fingerprint.parsers import clean_slug, clean_version
from .models import Evidence, Finding, ScanResult

SCHEMA = "vullink-inventory/1"
COMPONENT_TYPES = {"core", "plugin", "theme", "server"}
# Composer package names (getcomposer.org schema), lower-cased.
COMPOSER_NAME = re.compile(r"^[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*$")
# npm package names, optionally scoped (@scope/name), lower-cased.
NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
LIBRARY_NAMES = {"composer": COMPOSER_NAME, "npm": NPM_NAME}
NPM_NOTE = ("npm advisories often concern Node.js-only features (HTTP adapters, server rendering) that a copy "
            "bundled for the browser never uses; check each advisory before acting on it.")


def load(path: Union[str, Path]) -> ScanResult:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    try:
        return from_dict(data)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from None


def from_dict(data: dict) -> ScanResult:
    """Build a ScanResult from an already parsed inventory (e.g. received by the VulLink Check API)."""
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        got = data.get("schema") if isinstance(data, dict) else type(data).__name__
        raise ValueError(f"not a VulLink inventory (expected schema {SCHEMA!r}, got {got!r})")
    for key, kind in (("site", dict), ("components", list), ("libraries", list), ("findings", list),
                      ("packages", list), ("integrity", dict), ("environment", dict), ("errors", list)):
        if key in data and not isinstance(data[key], kind):
            raise ValueError(f"'{key}' must be a {kind.__name__}")

    site = data.get("site", {})
    result = ScanResult(target=site.get("url", ""), final_url=site.get("url", ""),
                        scanned_at=data.get("collectedAt", ""), mode="server-inventory", is_wordpress=True)

    for c in data.get("components", []):
        if not isinstance(c, dict):
            result.errors.append("skipped invalid component entry")
            continue
        type_, slug = c.get("type"), clean_slug(str(c.get("slug", "")))
        if type_ not in COMPONENT_TYPES or not slug:
            result.errors.append(f"skipped invalid component: {c.get('type')}:{c.get('slug')}")
            continue
        comp = result.component(type_, slug, c.get("name"))
        version = clean_version(c.get("version"))
        comp.add(Evidence("server-inventory", c.get("source", ""), version, "high"))
        comp.details = c.get("details") if isinstance(c.get("details"), dict) else {}
        comp.notes.extend(n for n in (c.get("notes") or []) if isinstance(n, str) and n not in comp.notes)

    _add_libraries(result, data.get("libraries", []))

    for f in data.get("findings", []):
        if not isinstance(f, dict):
            continue
        result.findings.append(Finding(f.get("id", ""), f.get("title", ""), f.get("severity", "info"),
                                       f.get("url", ""), f.get("detail", "")))

    result.extra = {
        "packages": data.get("packages", []),
        "libraries": data.get("libraries", []),
        "integrity": data.get("integrity", {}),
        "environment": data.get("environment", {}),
    }
    result.facts = server_facts(data)
    result.errors.extend(str(e) for e in data.get("errors", []))
    return result


def _ini_bool(value) -> Optional[bool]:
    if value is None:
        return None
    return str(value).strip().lower() in ("1", "on", "true", "yes")


def server_facts(data: dict) -> dict:
    """Configuration facts for the ruleset (rules/default.yaml) from the collector's environment/integrity.
    Facts an older collector didn't record stay missing, so their rules count as "not checked"."""
    def d(value) -> dict:  # inventories come from outside: tolerate wrong types instead of crashing
        return value if isinstance(value, dict) else {}

    env = d(data.get("environment"))
    cfg = d(env.get("wpConfig"))
    php = d(env.get("php"))
    admins = d(env.get("administrators"))
    integrity = d(data.get("integrity"))
    site = d(data.get("site"))

    def has(d, k):
        return isinstance(d, dict) and k in d

    facts = {
        "wp.site_url": site.get("url"),
        "wp.https": str(site.get("url", "")).lower().startswith("https://") if site.get("url") else None,
        "wp.config_file": cfg.get("file", "wp-config.php"),
        "wp.debug": cfg.get("WP_DEBUG"),
        "wp.debug_display": cfg.get("WP_DEBUG_DISPLAY"),
        "wp.debug_log_public": cfg.get("debug_log_public"),
        "wp.file_edit_disabled": (bool(cfg.get("DISALLOW_FILE_EDIT")) or bool(cfg.get("DISALLOW_FILE_MODS")))
        if has(cfg, "DISALLOW_FILE_EDIT") else None,
        "wp.file_mods_disabled": cfg.get("DISALLOW_FILE_MODS"),
        "wp.table_prefix": cfg.get("base_prefix", cfg.get("table_prefix")),
        "wp.xmlrpc_enabled": cfg.get("xmlrpc_enabled"),
        "wp.force_ssl_admin": cfg.get("FORCE_SSL_ADMIN"),
        "wp.automatic_updater_disabled": cfg.get("AUTOMATIC_UPDATER_DISABLED"),
        "wp.auto_update_core": cfg.get("WP_AUTO_UPDATE_CORE"),
        "wp.default_salts": cfg.get("default_salts"),
        "wp.config_mode": cfg.get("file_mode"),
        "wp.admins": admins.get("logins"),
        "wp.admin_count": admins.get("count"),
        "php.display_errors": _ini_bool(php.get("display_errors")),
        "php.allow_url_include": _ini_bool(php.get("allow_url_include")),
        "php.expose_php": _ini_bool(php.get("expose_php")),
        "php.session_cookie_httponly": _ini_bool(php.get("session.cookie_httponly")),
        "integrity.php_in_uploads": integrity.get("phpInUploads"),
    }
    if not integrity.get("skipped"):
        core, plugins = integrity.get("core"), integrity.get("plugins")
        if isinstance(core, dict) and "ok" in core:
            facts["integrity.core_modified"] = not core["ok"]
            facts["integrity.core_messages"] = core.get("messages", [])[:5]
        if isinstance(plugins, dict) and "mismatches" in plugins:
            facts["integrity.plugins_modified"] = sorted({str(m.get("plugin_name", "?")) for m in plugins["mismatches"]
                                                          if isinstance(m, dict)})
    return {k: v for k, v in facts.items() if v is not None}


def _add_libraries(result: ScanResult, libraries: list) -> None:
    """Bundled Composer packages and JavaScript libraries (npm names) become "library" components, one per
    package and version (the same library can ship in several plugins, in different versions)."""
    first_version: dict = {}
    for lib in libraries:
        if not isinstance(lib, dict):
            continue
        name = str(lib.get("name", "")).strip().lower()
        ecosystem = lib.get("ecosystem", "composer")
        pattern = LIBRARY_NAMES.get(ecosystem)
        if not pattern or not pattern.match(name) or len(name) > 120:
            result.errors.append(f"skipped invalid library: {ecosystem}:{lib.get('name')}")
            continue
        version = clean_version(lib.get("version"))
        key = f"{ecosystem}:{name}"
        first_version.setdefault(key, version)
        slug = name if first_version[key] == version else f"{name}@{version or 'unknown'}"
        if ecosystem == "npm":
            slug = f"js:{slug}"
        comp = result.component("library", slug)
        where = lib.get("file") or "vendor/composer/installed.json"
        comp.add(Evidence("server-inventory", f"{where} in {lib.get('in', '?')}", version, "high"))
        comp.details.setdefault("package", name)
        comp.details.setdefault("ecosystem", ecosystem)
        owners = comp.details.setdefault("in", [])
        if lib.get("in") and lib["in"] not in owners:
            owners.append(lib["in"])
        if ecosystem == "npm" and NPM_NOTE not in comp.notes:
            comp.notes.append(NPM_NOTE)
