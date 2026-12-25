"""Template layer: parameters and repetition that expand to a core NSTL document.

Two constructs exist. A string of the form "${name}" is replaced by the parameter value (keeping its type),
and "${name}" inside a longer string is replaced by its text. A list element of the form
{"$repeat": {"count": N, "var": "i", "start": 0}, "$body": {...}} is replaced by N copies of the body with the
loop variable bound. Expansion is total and terminates because counts are integers fixed before expansion.
"""
from __future__ import annotations

import copy
import re
from typing import Any

import yaml

_FULL = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_PART = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
MAX_ITEMS = 1_000_000


class TemplateError(ValueError):
    pass


def _lookup(scope: dict, key: str) -> Any:
    if key not in scope:
        raise TemplateError(f"undefined parameter: {key}")
    return scope[key]


def _walk(obj: Any, scope: dict) -> Any:
    if isinstance(obj, str):
        m = _FULL.match(obj)
        if m:
            return copy.deepcopy(_lookup(scope, m.group(1)))
        return _PART.sub(lambda mm: str(_lookup(scope, mm.group(1))), obj)
    if isinstance(obj, list):
        out: list = []
        for item in obj:
            if isinstance(item, dict) and "$repeat" in item:
                spec = item["$repeat"]
                count = _walk(spec["count"], scope)
                if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                    raise TemplateError("repeat count must be a non-negative integer")
                if len(out) + count > MAX_ITEMS:
                    raise TemplateError("expansion too large")
                var = spec.get("var", "i")
                start = _walk(spec.get("start", 0), scope)
                for k in range(start, start + count):
                    out.append(_walk(item["$body"], {**scope, var: k}))
            else:
                out.append(_walk(item, scope))
        return out
    if isinstance(obj, dict):
        return {k: _walk(v, scope) for k, v in obj.items()}
    return obj


def expand(doc: dict, overrides: dict | None = None) -> dict:
    """Expand a template document into a core document (no params, no repeat blocks)."""
    params = dict(doc.get("params", {}))
    for k in (overrides or {}):
        if k not in params:
            raise TemplateError(f"override for undeclared parameter: {k}")
    params.update(overrides or {})
    body = {k: v for k, v in doc.items() if k != "params"}
    return _walk(body, params)


def load(path: str, overrides: dict | None = None) -> dict:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    return expand(yaml.safe_load(text), overrides)
