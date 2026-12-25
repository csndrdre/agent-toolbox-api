"""
Tools 1-5: Data & Document Engineering
  1. json-repair      — Repair broken LLM JSON (fences, comments, trailing commas, single quotes, unclosed braces)
  2. json-diff        — Deep structural JSON diff + RFC-6902 JSON Patch + breaking-change detection
  3. cron-schedule    — Parse 5-field cron into human text + compute next N exact UTC run timestamps
  4. schema-validate  — Declarative JSON contract validator with per-field error codes
  5. text-diff        — Unified diff, similarity ratio, and line/word change stats
"""

from __future__ import annotations

import ast
import difflib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any


# ---------------------------------------------------------------------------
# Tool 1: JSON Repair
# ---------------------------------------------------------------------------
def repair_json(raw_text: str) -> dict[str, Any]:
    s = raw_text.strip()
    fixes: list[str] = []

    # Strip markdown ```json ... ``` fences
    fence = re.search(r"```(?:json|JSON)?\s*([\s\S]*?)```", s)
    if fence:
        s = fence.group(1).strip()
        fixes.append("Stripped markdown code fence")

    # Remove JS single-line and block comments outside quotes (best-effort)
    no_comments = re.sub(r"/\*[\s\S]*?\*/", "", s)
    no_comments = re.sub(r"(?m)^\s*//.*$", "", no_comments)
    if no_comments != s:
        s = no_comments.strip()
        fixes.append("Removed comments")

    # Normalize Python booleans/None & smart quotes
    repls = {"\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'"}
    for old, new in repls.items():
        if old in s:
            s = s.replace(old, new)
            fixes.append("Normalized smart quotes")

    # Remove trailing commas before } or ]
    no_trail = re.sub(r",\s*([}\]])", r"\1", s)
    if no_trail != s:
        s = no_trail
        fixes.append("Removed trailing commas")

    # Quote unquoted object keys: { foo: 1 } -> { "foo": 1 }
    quoted_keys = re.sub(r'([{\[,]\s*)([A-Za-z_][A-Za-z0-9_-]*)(\s*:)', r'\1"\2"\3', s)
    if quoted_keys != s:
        s = quoted_keys
        fixes.append("Quoted unquoted object keys")

    # Balance truncated braces/brackets
    stack: list[str] = []
    in_str = False
    str_ch = ""
    esc = False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == str_ch:
                in_str = False
        else:
            if ch in ('"', "'"):
                in_str = True
                str_ch = ch
            elif ch == "{":
                stack.append("}")
            elif ch == "[":
                stack.append("]")
            elif ch in ("}", "]") and stack and stack[-1] == ch:
                stack.pop()
    if in_str:
        s += str_ch
        fixes.append("Closed unterminated string")
    if stack:
        s += "".join(reversed(stack))
        fixes.append(f"Closed {len(stack)} unclosed bracket(s)/brace(s)")

    # Attempt strict json.loads first, then Python literal_eval fallback (handles single quotes, True/False/None)
    parsed: Any = None
    try:
        parsed = json.loads(s)
    except json.JSONDecodeError:
        py_candidate = re.sub(r"\btrue\b", "True", re.sub(r"\bfalse\b", "False", re.sub(r"\bnull\b", "None", s)))
        try:
            parsed = ast.literal_eval(py_candidate)
            fixes.append("Normalized single-quoted/Python-style literals")
        except Exception as exc:
            raise ValueError(f"Unable to repair JSON: {exc}") from exc

    return {
        "valid": True,
        "fixes_applied": list(dict.fromkeys(fixes)),
        "data": parsed,
        "canonical_json": json.dumps(parsed, indent=2, ensure_ascii=False),
    }


# ---------------------------------------------------------------------------
# Tool 2: Deep JSON Diff & RFC-6902 Patch
# ---------------------------------------------------------------------------
def _json_diff_walk(a: Any, b: Any, path: str, ops: list[dict[str, Any]], breaking: list[str]) -> None:
    if type(a) is not type(b):
        ops.append({"op": "replace", "path": path or "/", "old": a, "value": b})
        breaking.append(f"Type changed at {path or '/'}: {type(a).__name__} -> {type(b).__name__}")
        return
    if isinstance(a, dict):
        for k in sorted(set(a.keys()) | set(b.keys())):
            esc_k = str(k).replace("~", "~0").replace("/", "~1")
            p = f"{path}/{esc_k}"
            if k not in b:
                ops.append({"op": "remove", "path": p, "old": a[k]})
                breaking.append(f"Removed field {p}")
            elif k not in a:
                ops.append({"op": "add", "path": p, "value": b[k]})
            else:
                _json_diff_walk(a[k], b[k], p, ops, breaking)
    elif isinstance(a, list):
        common = min(len(a), len(b))
        for i in range(common):
            _json_diff_walk(a[i], b[i], f"{path}/{i}", ops, breaking)
        for i in range(common, len(b)):
            ops.append({"op": "add", "path": f"{path}/{i}", "value": b[i]})
        for i in range(len(a) - 1, common - 1, -1):
            ops.append({"op": "remove", "path": f"{path}/{i}", "old": a[i]})
    elif a != b:
        ops.append({"op": "replace", "path": path or "/", "old": a, "value": b})


def diff_json(before: Any, after: Any) -> dict[str, Any]:
    ops: list[dict[str, Any]] = []
    breaking: list[str] = []
    _json_diff_walk(before, after, "", ops, breaking)
    patch = [{k: v for k, v in op.items() if k != "old"} for op in ops]
    return {
        "identical": len(ops) == 0,
        "change_count": len(ops),
        "has_breaking_changes": len(breaking) > 0,
        "breaking_changes": breaking,
        "changes": ops,
        "rfc6902_patch": patch,
    }


# ---------------------------------------------------------------------------
# Tool 3: Cron Schedule Calculator
# ---------------------------------------------------------------------------
def _parse_cron_field(expr: str, lo: int, hi: int) -> set[int]:
    vals: set[int] = set()
    for part in expr.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Empty cron segment in '{expr}'")
        step = 1
        if "/" in part:
            base, step_s = part.split("/", 1)
            step = int(step_s)
            if step <= 0:
                raise ValueError("Cron step must be > 0")
        else:
            base = part
        if base == "*":
            start, end = lo, hi
        elif "-" in base:
            s_s, e_s = base.split("-", 1)
            start, end = int(s_s), int(e_s)
        else:
            start = int(base)
            end = hi if "/" in part else start
        if start < lo or end > hi or start > end:
            raise ValueError(f"Cron value out of range [{lo}..{hi}]: '{part}'")
        vals.update(range(start, end + 1, step))
    return vals


def calculate_cron_runs(expression: str, count: int = 5, start_iso: str | None = None) -> dict[str, Any]:
    count = max(1, min(25, count))
    parts = expression.strip().split()
    if len(parts) != 5:
        raise ValueError("Cron expression must have exactly 5 space-separated fields: min hour dom month dow")

    mins = _parse_cron_field(parts[0], 0, 59)
    hours = _parse_cron_field(parts[1], 0, 23)
    doms = _parse_cron_field(parts[2], 1, 31)
    months = _parse_cron_field(parts[3], 1, 12)
    dows_raw = _parse_cron_field(parts[4], 0, 7)
    # Normalize Sunday 7 -> 0; Python weekday(): Mon=0..Sun=6, Cron: Sun=0, Mon=1..Sat=6
    dows = {0 if d == 7 else d for d in dows_raw}
    dom_wild = parts[2] == "*"
    dow_wild = parts[4] == "*"

    if start_iso:
        dt = datetime.fromisoformat(start_iso.replace("Z", "+00:00")).astimezone(timezone.utc)
    else:
        dt = datetime.now(timezone.utc)
    cur = dt.replace(second=0, microsecond=0) + timedelta(minutes=1)

    runs: list[str] = []
    limit_dt = cur + timedelta(days=366 * 2)
    while len(runs) < count and cur < limit_dt:
        if cur.month not in months:
            cur = (cur.replace(day=1, hour=0, minute=0) + timedelta(days=32)).replace(day=1)
            continue
        cron_dow = (cur.weekday() + 1) % 7
        day_ok = (cur.day in doms and cron_dow in dows) if (dom_wild or dow_wild) else (cur.day in doms or cron_dow in dows)
        if not day_ok:
            cur = (cur + timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cur.hour not in hours:
            cur = (cur + timedelta(hours=1)).replace(minute=0)
            continue
        if cur.minute in mins:
            runs.append(cur.strftime("%Y-%m-%dT%H:%M:%SZ"))
        cur += timedelta(minutes=1)

    return {
        "expression": expression.strip(),
        "timezone": "UTC",
        "next_runs": runs,
        "summary": f"Matches {len(mins)} min/hr, {len(hours)} hr/day, {len(months)} mo/yr; next run: {runs[0] if runs else 'none'}",
    }


# ---------------------------------------------------------------------------
# Tool 4: Declarative JSON Contract / Schema Validator
# ---------------------------------------------------------------------------
def validate_json_contract(data: dict[str, Any], rules: dict[str, dict[str, Any]]) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    type_map = {
        "string": str,
        "integer": int,
        "number": (int, float),
        "boolean": bool,
        "array": list,
        "object": dict,
    }
    for field_name, spec in rules.items():
        req = bool(spec.get("required", False))
        if field_name not in data or data[field_name] is None:
            if req:
                errors.append({"field": field_name, "code": "missing_required", "message": f"Field '{field_name}' is required."})
            continue
        val = data[field_name]
        expected = spec.get("type")
        if expected in type_map:
            if expected in ("integer", "number") and isinstance(val, bool):
                errors.append({"field": field_name, "code": "type_mismatch", "message": f"Expected {expected}, got boolean."})
                continue
            if not isinstance(val, type_map[expected]):
                errors.append({"field": field_name, "code": "type_mismatch", "message": f"Expected {expected}, got {type(val).__name__}."})
                continue
        if "enum" in spec and val not in spec["enum"]:
            errors.append({"field": field_name, "code": "invalid_enum", "message": f"Value {val!r} not in allowed enum."})
        if "min" in spec and isinstance(val, (int, float)) and val < spec["min"]:
            errors.append({"field": field_name, "code": "below_min", "message": f"Value {val} < min {spec['min']}."})
        if "max" in spec and isinstance(val, (int, float)) and val > spec["max"]:
            errors.append({"field": field_name, "code": "above_max", "message": f"Value {val} > max {spec['max']}."})
        if "min_length" in spec and isinstance(val, (str, list)) and len(val) < spec["min_length"]:
            errors.append({"field": field_name, "code": "too_short", "message": f"Length {len(val)} < {spec['min_length']}."})
        if "pattern" in spec and isinstance(val, str):
            pat = str(spec["pattern"])
            if len(pat) > 150 or re.search(r"\([^)]*[+*][^)]*\)[+*?{]", pat):
                errors.append({"field": field_name, "code": "unsafe_pattern", "message": "Rejected unsafe regex pattern."})
            elif not re.search(pat, val):
                errors.append({"field": field_name, "code": "pattern_mismatch", "message": f"Value did not match pattern '{pat}'."})

    extra_fields = sorted(set(data.keys()) - set(rules.keys()))
    return {
        "valid": len(errors) == 0,
        "error_count": len(errors),
        "errors": errors,
        "extra_fields": extra_fields,
    }


# ---------------------------------------------------------------------------
# Tool 5: Unified Text Diff & Similarity
# ---------------------------------------------------------------------------
def diff_text(before: str, after: str, context_lines: int = 3) -> dict[str, Any]:
    a_lines = before.splitlines(keepends=True)
    b_lines = after.splitlines(keepends=True)
    unified = "".join(difflib.unified_diff(a_lines, b_lines, fromfile="before", tofile="after", n=max(0, min(10, context_lines))))
    ratio = round(difflib.SequenceMatcher(None, before, after).ratio(), 4)
    added = sum(1 for ln in unified.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in unified.splitlines() if ln.startswith("-") and not ln.startswith("---"))
    return {
        "identical": before == after,
        "similarity_ratio": ratio,
        "lines_added": added,
        "lines_removed": removed,
        "unified_diff": unified,
    }
