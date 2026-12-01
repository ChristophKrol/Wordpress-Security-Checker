"""A small, declarative ruleset for configuration checks.

Scanners only collect *facts* (flat dotted names -> values, e.g. "wp.debug_display": True, "http.hsts": False).
Rules (YAML, see default.yaml) turn facts into findings:

    - id: debug-display
      title: WP_DEBUG is on and errors are displayed
      severity: medium                      # info | low | medium | high
      where: "{wp.config_file}"             # optional location, {fact} placeholders allowed
      when:                                 # one condition, or all: [...] / any: [...] (nestable)
        all:
          - {fact: wp.debug, equals: true}
          - {fact: wp.debug_display, equals: true}
      detail: "..."                         # optional, {fact} placeholders allowed
      fix: "..."                            # what to do about it

A condition is {fact: <name>, <operator>: <value>}. Operators:
    equals / not_equals      exact comparison
    in                       fact value is one of a list
    intersects               fact (a list) shares an element with a list (case-insensitive)
    nonempty: true|false     list/string/dict has (or has no) content
    version_lt / version_gte fact is a version lower than / at least the given one
    gt / lt                  numeric comparison
    any_bits                 fact (octal string like "0644" or int) has any of the given bits set ("0004")

Missing facts are never treated as "false": a condition on a fact that wasn't collected is *unknown*,
and a rule whose outcome is unknown is reported as not checked instead of producing a finding.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml

from ..matching import version as v
from ..models import Finding, ScanResult

DEFAULT_RULES = Path(__file__).with_name("default.yaml")
SEVERITIES = ("info", "low", "medium", "high")
OPERATORS = ("equals", "not_equals", "in", "intersects", "nonempty", "version_lt", "version_gte", "gt", "lt",
             "any_bits")
PLACEHOLDER = re.compile(r"\{([a-z0-9_.]+)\}")
MISSING = object()


class RuleError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    when: Dict
    where: str = ""
    detail: str = ""
    fix: str = ""


@dataclass
class Outcome:
    findings: List[Finding]
    checked: List[str]        # rule ids that could be evaluated
    unchecked: List[str]      # rule ids that need facts this run didn't collect


# --------------------------------------------------------------------------- loading

def load(path: Union[str, Path, None] = None) -> List[Rule]:
    data = yaml.safe_load(Path(path or DEFAULT_RULES).read_text(encoding="utf-8"))
    raw = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(raw, list):
        raise RuleError(f"{path}: expected a list of rules (or a 'rules:' key)")
    rules, seen = [], set()
    for i, r in enumerate(raw):
        where = f"rule #{i + 1} ({r.get('id', '?') if isinstance(r, dict) else '?'})"
        if not isinstance(r, dict):
            raise RuleError(f"{where}: must be a mapping")
        for key in ("id", "title", "severity", "when"):
            if key not in r:
                raise RuleError(f"{where}: missing '{key}'")
        if r["severity"] not in SEVERITIES:
            raise RuleError(f"{where}: severity must be one of {SEVERITIES}")
        if r["id"] in seen:
            raise RuleError(f"{where}: duplicate id")
        unknown = set(r) - {"id", "title", "severity", "when", "where", "detail", "fix"}
        if unknown:
            raise RuleError(f"{where}: unknown keys {sorted(unknown)}")
        _validate(r["when"], where)
        seen.add(r["id"])
        rules.append(Rule(**{k: (str(val).strip() if k in ("where", "detail", "fix", "title") else val)
                             for k, val in r.items()}))
    return rules


def _validate(cond: Any, where: str) -> None:
    if not isinstance(cond, dict):
        raise RuleError(f"{where}: condition must be a mapping, got {cond!r}")
    if set(cond) in ({"all"}, {"any"}):
        items = next(iter(cond.values()))
        if not isinstance(items, list) or not items:
            raise RuleError(f"{where}: all/any needs a non-empty list")
        for c in items:
            _validate(c, where)
        return
    ops = set(cond) - {"fact"}
    if "fact" not in cond or len(ops) != 1 or not ops <= set(OPERATORS):
        raise RuleError(f"{where}: condition needs 'fact' and exactly one operator of {OPERATORS}: {cond!r}")


# --------------------------------------------------------------------------- evaluation

def _bits(value: Any) -> Optional[int]:
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"0?[0-7]{3,4}", value):
        return int(value, 8)
    return None


def _check(cond: Dict, facts: Dict[str, Any]) -> Optional[bool]:
    """True / False, or None when the fact is missing (unknown)."""
    if "all" in cond:
        results = [_check(c, facts) for c in cond["all"]]
        return False if False in results else (None if None in results else True)
    if "any" in cond:
        results = [_check(c, facts) for c in cond["any"]]
        return True if True in results else (None if None in results else False)

    value = facts.get(cond["fact"], MISSING)
    if value is MISSING or value is None:
        return None
    op = next(k for k in cond if k != "fact")
    arg = cond[op]
    if op == "equals":
        return value == arg
    if op == "not_equals":
        return value != arg
    if op == "in":
        return value in arg
    if op == "intersects":
        have = {str(x).lower() for x in (value if isinstance(value, (list, tuple, set)) else [value])}
        return bool(have & {str(x).lower() for x in arg})
    if op == "nonempty":
        return bool(value) is bool(arg)
    if op == "version_lt":
        return v.compare(str(value), str(arg)) < 0
    if op == "version_gte":
        return v.compare(str(value), str(arg)) >= 0
    if op in ("gt", "lt"):
        try:
            return float(value) > float(arg) if op == "gt" else float(value) < float(arg)
        except (TypeError, ValueError):
            return None
    if op == "any_bits":
        have, mask = _bits(value), _bits(arg)
        return None if have is None or mask is None else bool(have & mask)
    raise RuleError(f"unknown operator {op}")  # unreachable after validation


def _render(template: str, facts: Dict[str, Any]) -> str:
    def sub(m: re.Match) -> str:
        val = facts.get(m.group(1))
        if isinstance(val, (list, tuple, set)):
            items = [str(x) for x in val]
            return ", ".join(items[:10]) + (f" (+{len(items) - 10} more)" if len(items) > 10 else "")
        return "?" if val is None else str(val)
    return PLACEHOLDER.sub(sub, template)


def evaluate(rules: List[Rule], facts: Dict[str, Any]) -> Outcome:
    findings, checked, unchecked = [], [], []
    for rule in rules:
        result = _check(rule.when, facts)
        if result is None:
            unchecked.append(rule.id)
            continue
        checked.append(rule.id)
        if result:
            findings.append(Finding(rule.id, _render(rule.title, facts), rule.severity,
                                    _render(rule.where, facts), _render(rule.detail, facts), _render(rule.fix, facts)))
    return Outcome(findings, checked, unchecked)


def apply(result: ScanResult, rules: Optional[List[Rule]] = None) -> Outcome:
    """Evaluate the rules on a scan or inventory result; findings with the same id replace older ones."""
    outcome = evaluate(rules if rules is not None else load(), facts_for(result))
    new_ids = {f.id for f in outcome.findings}
    result.findings = [f for f in result.findings if f.id not in new_ids] + outcome.findings
    result.rules = {"checked": len(outcome.checked), "unchecked": outcome.unchecked}
    return outcome


def facts_for(result: ScanResult) -> Dict[str, Any]:
    """Facts collected by the scanners plus facts derived from the detected components."""
    facts = dict(result.facts)
    php = result.components.get("server:php")
    if php and php.version and "php.version" not in facts:
        facts["php.version"] = php.version
    core = result.components.get("core:wordpress")
    if core and core.version:
        facts["wp.version"] = core.version
    if result.mode == "server-inventory":  # status is only known from the server
        for kind in ("plugin", "theme"):
            facts[f"wp.{kind}s_inactive"] = sorted(
                c.slug for c in result.components.values()
                if c.type == kind and (c.details or {}).get("status") == "inactive")
    return facts
