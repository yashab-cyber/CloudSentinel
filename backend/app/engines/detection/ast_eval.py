"""Safe declarative JSON-AST evaluator for custom and built-in detection rules (zero eval)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

_PUBLIC_CIDRS = {"0.0.0.0/0", "::/0", "*", "internet"}
_SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433, 27017, 6379, 6443, 8080, 9090, 9200, 2375}


def extract_field(obj: Any, path: str) -> Any:
    """Resolve a dotted path (supporting list wildcard `[*]`) against resource data."""
    if not path:
        return obj
    parts = path.split(".")
    return _walk(obj, parts)


def _walk(curr: Any, parts: list[str]) -> Any:
    if not parts:
        return curr
    head, *tail = parts
    if head.endswith("[*]"):
        key = head[:-3]
        target = curr.get(key) if (key and isinstance(curr, dict)) else curr
        if not isinstance(target, list):
            return []
        results: list[Any] = []
        for elem in target:
            val = _walk(elem, tail)
            if isinstance(val, list):
                results.extend(val)
            elif val is not None:
                results.append(val)
        return results

    if isinstance(curr, dict):
        if head not in curr:
            return None
        return _walk(curr[head], tail)
    if isinstance(curr, list) and head.isdigit():
        idx = int(head)
        if 0 <= idx < len(curr):
            return _walk(curr[idx], tail)
        return None
    return None


def _days_since(iso_val: Any) -> float | None:
    if not iso_val or not isinstance(iso_val, str):
        return None
    try:
        dt = datetime.fromisoformat(iso_val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
    except ValueError:
        return None


def evaluate_ast(node: dict[str, Any], resource_doc: dict[str, Any]) -> bool:
    """Evaluate a declarative boolean condition AST against a resource dictionary.

    Returns True when the misconfiguration / violation condition MATCHES (i.e. rule FAILS).
    """
    if not node:
        return False

    if "all" in node:
        return all(evaluate_ast(child, resource_doc) for child in node["all"])
    if "any" in node:
        return any(evaluate_ast(child, resource_doc) for child in node["any"])
    if "not" in node:
        return not evaluate_ast(node["not"], resource_doc)

    op = node.get("op")
    field = node.get("field", "")
    expected = node.get("value")
    actual = extract_field(resource_doc, field)

    if op == "eq":
        return actual == expected
    if op == "neq":
        return actual != expected
    if op == "exists":
        return (actual is not None and actual != [] and actual != {}) is bool(
            True if expected is None else expected
        )
    if op == "in":
        return actual in (expected or [])
    if op == "contains":
        if isinstance(actual, (list, str, dict)):
            return expected in actual
        return False
    if op == "any_in":
        if not isinstance(actual, list):
            return False
        exp_set = set(expected or [])
        return any(item in exp_set for item in actual)
    if op == "gt":
        return isinstance(actual, (int, float)) and actual > expected
    if op == "gte":
        return isinstance(actual, (int, float)) and actual >= expected
    if op == "lt":
        return isinstance(actual, (int, float)) and actual < expected
    if op == "lte":
        return isinstance(actual, (int, float)) and actual <= expected
    if op == "regex_match":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        return re.search(expected, actual) is not None
    if op == "days_since_gt":
        days = _days_since(actual)
        return days is not None and days > float(expected)
    if op == "cidr_public":
        if isinstance(actual, list):
            return any(str(x).lower() in _PUBLIC_CIDRS for x in actual)
        return str(actual).lower() in _PUBLIC_CIDRS

    raise ValueError(f"Unsupported AST operator: {op}")
