"""Aggressive detectors: probe paths a normal visitor would never request.

Only run against sites you own or have written permission to test (the CLI enforces --authorized).
Nothing here sends data, logs in, or tries to exploit anything; it only issues GET requests and
never stores the content of sensitive files it finds, only the fact that they are reachable.
"""
from __future__ import annotations

import re
import secrets
from typing import Iterable

from ..http import Fetcher
from ..models import Evidence, ScanResult
from . import parsers as p


def enumerate_plugins(result: ScanResult, fetcher: Fetcher, slugs: Iterable[str]) -> int:
    """Probe /wp-content/plugins/<slug>/readme.txt for each slug. Returns the number of plugins found."""
    # Soft-404 guard: if a random slug also "exists", every probe would be a false positive.
    canary = fetcher.get(f"/wp-content/plugins/zz-{secrets.token_hex(6)}/readme.txt")
    if canary and canary.ok and any(p.parse_readme(canary.text)):
        result.errors.append("plugin enumeration skipped: server answers 200 with a readme for nonexistent plugins")
        return 0

    found = 0
    known = {c.slug for c in result.components.values() if c.type == "plugin"}
    for raw in slugs:
        slug = p.clean_slug(raw)
        if not slug or slug in known:
            continue
        resp = fetcher.get(f"/wp-content/plugins/{slug}/readme.txt")
        if not (resp and resp.ok):
            continue
        name, stable, changelog = p.parse_readme(resp.text)
        if not (name or stable or changelog):
            continue
        found += 1
        comp = result.component("plugin", slug, name)
        comp.add(Evidence("readme-probe", resp.url, None, "high"))
        if stable and changelog and stable == changelog:
            comp.add(Evidence("readme.txt", resp.url, stable, "high"))
        else:
            if stable:
                comp.add(Evidence("readme.txt:stable-tag", resp.url, stable, "medium"))
            if changelog:
                comp.add(Evidence("readme.txt:changelog", resp.url, changelog, "medium"))
    return found


def check_core_files(result: ScanResult, fetcher: Fetcher) -> None:
    resp = fetcher.get("/readme.html")
    if resp is not None:
        result.facts["http.readme_html"] = bool(resp.ok and "wordpress" in resp.text.lower())
    if resp and resp.ok and "wordpress" in resp.text.lower():
        ver = p.readme_html_version(resp.text)
        if ver:
            result.component("core", "wordpress", "WordPress").add(Evidence("readme.html", resp.url, ver, "medium"))


WP_CONFIG_BACKUPS = ("/wp-config.php.bak", "/wp-config.php~", "/wp-config.old", "/wp-config.php.save",
                     "/wp-config.txt", "/.wp-config.php.swp")


def config_checks(result: ScanResult, fetcher: Fetcher) -> None:
    """Probe configuration-relevant paths and record the answers as ruleset facts (rules/default.yaml).
    A fact is only set when the request got an answer, so failed requests count as "not checked"."""
    facts = result.facts

    resp = fetcher.get("/xmlrpc.php")
    if resp is not None:
        facts["http.xmlrpc_reachable"] = resp.status == 405 and "XML-RPC server accepts POST requests only" in resp.text

    users, answered = set(), False
    # /wp-json/ only works with pretty permalinks; ?rest_route= works on every site.
    for path in ("/wp-json/wp/v2/users", "/?rest_route=/wp/v2/users"):
        resp = fetcher.get(path)
        if resp is None:
            continue
        answered = True
        if resp.ok and resp.text.lstrip().startswith("["):
            users.update(re.findall(r'"slug"\s*:\s*"([^"]{1,60})"', resp.text))
            break
    if answered:
        facts["http.rest_users"] = sorted(users)

    resp = fetcher.get("/?author=1", allow_redirects=False)
    if resp is not None:
        redirect = resp.status in (301, 302) and "/author/" in resp.headers.get("location", "")
        # plain permalinks: no redirect, the author archive is served directly (body class "author-<slug>")
        archive = resp.ok and re.search(r'<body[^>]*class="[^"]*\bauthor-[a-z0-9_.-]+', resp.text) is not None
        facts["http.author_enumeration"] = bool(redirect or archive)

    resp = fetcher.get("/wp-content/uploads/")
    if resp is not None:
        facts["http.uploads_listing"] = bool(resp.ok and "<title>Index of" in resp.text)

    resp = fetcher.get("/wp-content/debug.log")
    if resp is not None:
        facts["http.debug_log_exposed"] = bool(
            resp.ok and re.search(r"PHP (Notice|Warning|Fatal error|Deprecated)", resp.text[:20000]))

    backups, answered = [], False
    for path in WP_CONFIG_BACKUPS:
        resp = fetcher.get(path)
        if resp is not None:
            answered = True
            if resp.ok and "DB_PASSWORD" in resp.text:   # content is never stored, only the URL
                backups.append(resp.url)
    if answered:
        facts["http.wp_config_backups"] = backups
