"""GitHub Advisory Database connector (reviewed advisories: Composer/PHP, plus selected JavaScript libraries).

Sources (both via OSV, no token needed; GitHub's own REST API allows 60 requests/hour without one):
- Composer: OSV's export of the Packagist ecosystem, https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip
  (one OSV JSON file per advisory; only the GHSA-* entries are used), a full snapshot of ~11 MB.
- npm: the front-end libraries that WordPress plugins and themes bundle (NPM_PACKAGES, the libraries
  VulLink-Collector recognises), one query per package to https://api.osv.dev/v1/query. The whole npm
  export is far larger and mostly irrelevant (server-side packages, malware reports).

Why only reviewed Composer advisories: GitHub's *unreviewed* advisories, which include most WordPress plugin
CVEs, are copies of NVD records without package or version data, so they add nothing NVD + Wordfence don't
already have. The reviewed ones carry exact version ranges for PHP libraries that plugins and themes bundle
(matched against VulLink-Collector's `libraries`) and for a few plugins published on Packagist.

Graph: every package becomes (:Product {productName: "composer:<vendor/package>", productType: "composer-package"})
or (:Product {productName: "npm:<package>", productType: "npm-package"});
packages that are WordPress plugins/themes/core also get an AFFECTS edge to the existing wp-plugin:/wp-theme:/
wordpress product. vulnID = the advisory's CVE, else "GHSA-xxxx-xxxx-xxxx"; several GHSAs can share a CVE.

Licence: the GitHub Advisory Database is CC-BY 4.0 (attribution: link to the advisory, stored as ghsaURLs).
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import re
import time
import zipfile
from collections import defaultdict
from datetime import date, datetime
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .common import RAW_DIR, HttpClient, save_raw

log = logging.getLogger("sources.ghsa")

SOURCE = "ghsa"
DUMP_URL = "https://osv-vulnerabilities.storage.googleapis.com/Packagist/all.zip"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
ADVISORY_URL = "https://github.com/advisories/{id}"
MAX_DESCRIPTION_BYTES = 4_000
MIN_EXPECTED_ADVISORIES = 3_000  # sanity floor: never treat a truncated dump as mass withdrawal
MIN_EXPECTED_NPM = 50

# JavaScript libraries bundled by plugins/themes (npm names). Must contain every library that
# VulLink-Collector/collect.php recognises ($vl_js_signatures); tests/test_ghsa.py checks that.
NPM_PACKAGES = sorted({
    "jquery", "jquery-ui", "jquery-migrate", "jquery-validation", "bootstrap", "popper.js", "@popperjs/core",
    "lodash", "underscore", "backbone", "moment", "handlebars", "vue", "angular", "react", "dompurify", "select2",
    "chart.js", "swiper", "slick-carousel", "owl.carousel", "magnific-popup", "isotope-layout", "masonry-layout",
    "imagesloaded", "flickity", "sweetalert2", "datatables.net", "@fancyapps/fancybox", "clipboard", "video.js",
    "js-cookie", "photoswipe", "lightbox2", "axios",
    # also common in plugins, found via shipped node_modules/package.json
    "jquery-ui-dist", "tinymce", "ckeditor4", "highlight.js", "prismjs", "marked", "showdown", "mediaelement",
})
ECOSYSTEMS = {"Packagist": "composer", "npm": "npm"}

# Composer packages that are WordPress itself, or plugins published on Packagist under their own vendor.
# Only mappings checked by hand (same project, same slug on wordpress.org); wpackagist-* is mapped generically.
CORE_PACKAGES = {"johnpbloch/wordpress-core", "johnpbloch/wordpress", "roots/wordpress",
                 "roots/wordpress-no-content", "roots/wordpress-full", "wordpress/wordpress"}
PLUGIN_PACKAGES = {
    "woocommerce/woocommerce": "woocommerce",
    "wpglobus/wpglobus": "wpglobus",
    "wp-graphql/wp-graphql": "wp-graphql",
    "johnbillion/wp-crontrol": "wp-crontrol",
    "mainwp/mainwp": "mainwp",
    "wpmetabox/meta-box": "meta-box",
    "wp-premium/gravityforms": "gravityforms",
    "wpcloud/wp-stateless": "wp-stateless",
    "auth0/wordpress": "auth0",
    "bmarshall511/wordpress_zero_spam": "zero-spam",
}


def make_client() -> HttpClient:
    return HttpClient({}, min_interval=1.0, timeout=300, max_retries=4)


def fetch(client: HttpClient, tag: str) -> Dict[str, Dict]:
    """Download the Packagist dump and return {GHSA id: OSV record}. The zip is kept in data/raw/ghsa/."""
    resp = client.session.get(DUMP_URL, timeout=client.timeout)
    resp.raise_for_status()
    out = RAW_DIR / SOURCE / tag / "Packagist-all.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(resp.content)
    return read_zip(io.BytesIO(resp.content))


def fetch_npm(client: HttpClient, tag: str, packages=NPM_PACKAGES) -> Dict[str, Dict]:
    """GitHub advisories for the given npm packages, {GHSA id: OSV record}. Raises if any query fails,
    so a partial result is never mistaken for withdrawn advisories."""
    advisories: Dict[str, Dict] = {}
    for name in packages:
        token = None
        for attempt in range(4):
            body = {"package": {"name": name, "ecosystem": "npm"}, **({"page_token": token} if token else {})}
            try:
                resp = client.session.post(OSV_QUERY_URL, json=body, timeout=60)
            except Exception as exc:  # network error: retry with backoff
                err = str(exc)
            else:
                if resp.status_code == 200:
                    data = resp.json()
                    for rec in data.get("vulns") or []:
                        if rec.get("id", "").startswith("GHSA-"):
                            advisories[rec["id"]] = rec
                    token = data.get("next_page_token")
                    if not token:
                        break
                    continue
                err = f"HTTP {resp.status_code}: {resp.text[:200]}"
            log.warning("OSV query for npm:%s failed (%s), retrying", name, err)
            time.sleep(2 ** attempt)
        else:
            raise RuntimeError(f"OSV query for npm:{name} failed: {err}")
    save_raw(SOURCE, f"{tag}/npm", advisories)
    log.info("GitHub advisories (npm, %d packages): %d", len(packages), len(advisories))
    return advisories


def read_zip(file) -> Dict[str, Dict]:
    advisories = {}
    with zipfile.ZipFile(file) as z:
        for name in z.namelist():
            if name.startswith("GHSA-") and name.endswith(".json"):
                rec = json.loads(z.read(name))
                advisories[rec["id"]] = rec
    log.info("GitHub advisories (Composer, reviewed): %d", len(advisories))
    return advisories


# --------------------------------------------------------------------------- transform

def cve_of(rec: Dict) -> Optional[str]:
    cves = sorted(a for a in rec.get("aliases") or [] if a.startswith("CVE-"))
    return cves[0] if cves else None


def group_by_vuln(advisories: Dict[str, Dict]) -> Dict[str, List[Dict]]:
    """vulnID -> advisories; withdrawn advisories are left out (= withdrawn from the graph)."""
    groups: Dict[str, List[Dict]] = defaultdict(list)
    for rec in advisories.values():
        if rec.get("withdrawn"):
            continue
        groups[cve_of(rec) or rec["id"]].append(rec)
    for recs in groups.values():
        recs.sort(key=lambda r: r["id"])
    return groups


def content_hash(recs: List[Dict]) -> str:
    # "modified" changes when OSV re-exports without content changes; leave it out.
    stable = [{k: v for k, v in r.items() if k != "modified"} for r in recs]
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()


def _norm_range(text: str) -> str:
    """GitHub's '<= 2.0' / '>= 1.0, < 2.0' -> '<=2.0' / '>=1.0 <2.0'."""
    parts = [re.sub(r"\s+", "", p) for p in text.split(",") if p.strip()]
    return " ".join(parts) or "*"


def version_ranges(affected: Dict) -> Tuple[List[str], List[str]]:
    """OSV events -> (ranges in VulLink notation, fixed versions)."""
    ranges, fixed = set(), set()
    for r in affected.get("ranges") or []:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        lo = None
        is_open = False
        for ev in r.get("events") or []:
            if "introduced" in ev:
                lo = None if ev["introduced"] == "0" else ev["introduced"]
                is_open = True
            elif "fixed" in ev or "last_affected" in ev:
                hi = ("<" + ev["fixed"]) if "fixed" in ev else ("<=" + ev["last_affected"])
                ranges.add(" ".join(filter(None, [f">={lo}" if lo else None, hi])))
                if "fixed" in ev:
                    fixed.add(ev["fixed"])
                is_open = False
        if is_open:  # no fix: GitHub often states the last known affected version separately
            known = (affected.get("database_specific") or {}).get("last_known_affected_version_range")
            hi = _norm_range(known) if known else None
            ranges.add(" ".join(filter(None, [f">={lo}" if lo else None, hi])) or "*")
    return sorted(ranges), sorted(fixed)


def products_for(package: str, ecosystem: str = "Packagist") -> List[Tuple[str, str, Optional[str], Optional[str], Dict]]:
    """(productName, productType, vendorName, slug, productProps) for a Composer or npm package name."""
    package = package.lower()
    if ecosystem == "npm":
        return [(f"npm:{package}", "npm-package", None, package, {"ecosystem": "npm"})]
    out = [(f"composer:{package}", "composer-package", None, package, {"ecosystem": "composer"})]
    vendor, _, name = package.partition("/")
    if package in CORE_PACKAGES:
        out.append(("wordpress", "application", "wordpress", None, {}))
    elif vendor == "wpackagist-plugin" or package in PLUGIN_PACKAGES:
        slug = PLUGIN_PACKAGES.get(package, name)
        out.append((f"wp-plugin:{slug}", "wordpress-plugin", None, slug, {"wpType": "plugin"}))
    elif vendor == "wpackagist-theme":
        out.append((f"wp-theme:{name}", "wordpress-theme", None, name, {"wpType": "theme"}))
    return out


def _date(value: Optional[str]) -> Optional[date]:
    return datetime.fromisoformat(value[:10]).date() if value else None


def _datetime(value: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(value[:19]) if value else None


SEVERITY_ORDER = {"LOW": 1, "MODERATE": 2, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def transform(vuln_id: str, recs: List[Dict]) -> Dict:
    primary = max(recs, key=lambda r: SEVERITY_ORDER.get((r.get("database_specific") or {}).get("severity"), 0))
    db = primary.get("database_specific") or {}
    cve = cve_of(primary)
    vector = next((s["score"] for s in primary.get("severity") or [] if s.get("type", "").startswith("CVSS_V3")),
                  next((s["score"] for s in primary.get("severity") or []), None))

    props = {
        "ghsaIDs": [r["id"] for r in recs],
        "ghsaSummary": primary.get("summary"),
        "ghsaDetails": primary.get("details"),
        "ghsaURLs": [ADVISORY_URL.format(id=r["id"]) for r in recs],
        "ghsaSeverity": db.get("severity"),
        "ghsaCvssVector": vector,
        "ghsaPublished": min((d for d in (_date(r.get("published")) for r in recs) if d), default=None),
        "ghsaModified": max((d for d in (_datetime(r.get("modified")) for r in recs) if d), default=None),
        "ghsaHash": content_hash(recs),
    }
    if cve:
        props["cveID"] = cve

    affects: Dict[str, Dict] = {}
    for r in recs:
        for aff in r.get("affected") or []:
            package = (aff.get("package") or {}).get("name")
            ecosystem = (aff.get("package") or {}).get("ecosystem")
            if not package or ecosystem not in ECOSYSTEMS:  # e.g. Maven/NuGet repackagings of an npm library
                continue
            ranges, fixed = version_ranges(aff)
            # Advisories that list single versions only (no ranges): keep those as exact versions.
            exact = [] if ranges else [str(x) for x in aff.get("versions") or []]
            for name, ptype, vendor, slug, pprops in products_for(package, ecosystem):
                a = affects.setdefault(name, {
                    "productName": name, "productType": ptype, "vendorName": vendor, "slug": slug,
                    "productProps": pprops,
                    "affectedVersion": set(), "versionRanges": set(), "patchedVersions": set(),
                    "edgeProps": {"patched": False, "packages": []},
                })
                a["versionRanges"].update(ranges)
                a["affectedVersion"].update(exact)
                a["patchedVersions"].update(fixed)
                a["edgeProps"]["patched"] = a["edgeProps"]["patched"] or bool(fixed)
                if package not in a["edgeProps"]["packages"]:
                    a["edgeProps"]["packages"].append(package)
    for a in affects.values():
        for k in ("affectedVersion", "versionRanges", "patchedVersions"):
            a[k] = sorted(a[k])
        if not a["productProps"]:
            del a["productProps"]

    cwes = sorted({c.split("-", 1)[1] for r in recs for c in (r.get("database_specific") or {}).get("cwe_ids") or []
                   if c.startswith("CWE-")})
    domains = sorted({(urlparse(ref.get("url", "")).hostname or "").lower()
                      for r in recs for ref in r.get("references") or []} - {""})
    description = "\n\n".join(filter(None, [primary.get("summary"), primary.get("details")]))
    # Vulnerability.description has a b-tree index (values must stay under ~8 KB); full text is in ghsaDetails.
    description = description.encode()[:MAX_DESCRIPTION_BYTES].decode(errors="ignore")

    return {
        "vulnID": vuln_id,
        "props": {k: v for k, v in props.items() if v is not None},
        "fallback": {k: v for k, v in {
            "description": description or None,
            "publishedDate": props.get("ghsaPublished"),
        }.items() if v is not None},
        "weaknesses": cwes,
        "domains": domains,
        "researchers": [],
        "affects": list(affects.values()),
    }


def licence_info() -> Dict:
    return {
        "displayName": "GitHub Advisory Database (reviewed: Composer, selected npm libraries)",
        "url": "https://github.com/advisories?query=ecosystem%3Acomposer",
        "dumpUrl": DUMP_URL,
        "license": "CC-BY-4.0",
        "licenseUrl": "https://creativecommons.org/licenses/by/4.0/",
        "attribution": "Link to the advisory (Vulnerability.ghsaURLs) and credit the GitHub Advisory Database.",
    }
