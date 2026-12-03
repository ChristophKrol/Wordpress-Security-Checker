"""One check: inventory (vullink-inventory/1) in, result (vullink-check/1) out.

Validation, matching and the configuration ruleset are the crawler's (wpcrawler); this module only
shapes the response. The response contains no facts or environment data of the inventory (admin names,
paths, package lists): the caller already has them, and they should not travel twice.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from wpcrawler import inventory
from wpcrawler.matching import vullink
from wpcrawler.rules import engine as rules

RESULT_SCHEMA = "vullink-check/1"
LEVELS = ("critical", "high", "medium", "low", "unknown")
FINDING_LEVELS = ("high", "medium", "low", "info")


class InventoryError(ValueError):
    """The request body is not a usable inventory (HTTP 422)."""


def severity_level(vuln: Dict) -> str:
    """One scale for all sources: CVSS score if known, else the source's rating."""
    score = vuln.get("cvss")
    if isinstance(score, (int, float)) and score > 0:
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    text = str(vuln.get("severity") or "").lower()
    return {"moderate": "medium"}.get(text, text) if text in ("critical", "high", "medium", "moderate", "low") \
        else "unknown"


def count_items(data: Dict) -> int:
    return sum(len(data.get(k) or []) for k in ("components", "libraries") if isinstance(data.get(k), list))


def check(data: Dict, client, ruleset: Optional[List[rules.Rule]] = None,
          data_sources: Optional[List[Dict]] = None) -> Dict:
    started = time.monotonic()
    try:
        result = inventory.from_dict(data)
    except ValueError as exc:
        raise InventoryError(str(exc)) from None

    vullink.match(result, client=client)
    outcome = rules.apply(result, ruleset)

    components, vuln_counts = [], dict.fromkeys(LEVELS, 0)
    vulnerable = exploited = unknown_version = 0
    for comp in result.to_dict()["components"]:
        vulns = []
        for v in comp["vulnerabilities"]:
            v = dict(v, severity_level=severity_level(v))
            vulns.append(v)
            if v["status"] == "affected":
                vuln_counts[v["severity_level"]] += 1
                exploited += bool(v.get("actively_exploited"))
            elif v["status"] == "unknown_version":
                unknown_version += 1
        affected = [v for v in vulns if v["status"] == "affected"]
        vulnerable += bool(affected)
        targets = [v["upgrade_to"] for v in affected if v.get("upgrade_to")]
        details = comp.get("details") or {}
        components.append({
            "type": comp["type"], "slug": comp["slug"], "name": comp["name"], "version": comp["version"],
            "status": details.get("status"), "updateVersion": details.get("updateVersion"),
            "in": details.get("in"), "notes": comp["notes"],
            "upgradeTo": max(targets, key=vullink.v._key) if targets else None,
            "vulnerabilities": vulns,
        })

    findings = [{"id": f.id, "title": f.title, "severity": f.severity, "location": f.url, "detail": f.detail,
                 "fix": f.fix} for f in result.findings]
    finding_counts = dict.fromkeys(FINDING_LEVELS, 0)
    for f in findings:
        finding_counts[f["severity"] if f["severity"] in finding_counts else "info"] += 1

    return {
        "schema": RESULT_SCHEMA,
        "checkedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "durationMs": int((time.monotonic() - started) * 1000),
        "site": {"url": result.target},
        "inventory": {"schema": data.get("schema"), "collector": data.get("collector"),
                      "collectedAt": data.get("collectedAt")},
        "summary": {
            "components": len(components),
            "vulnerableComponents": vulnerable,
            "vulnerabilities": vuln_counts,
            "activelyExploited": exploited,
            "unknownVersionVulnerabilities": unknown_version,
            "findings": finding_counts,
            "rulesChecked": len(outcome.checked),
            "rulesUnchecked": len(outcome.unchecked),
        },
        "components": components,
        "findings": findings,
        "rulesUnchecked": outcome.unchecked,
        "dataSources": data_sources or [],
        "errors": result.errors,
    }
