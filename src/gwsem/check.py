"""Run the four layers in order. Objects the schema or admission layer rejects are not seen by later layers."""
from __future__ import annotations

from . import cel, refs, schema, semantic
from .model import Finding, Store

LAYERS = ("schema", "admission", "refs", "semantic")


def admitted(docs: list[dict]) -> tuple[list[dict], list[Finding]]:
    """(defaulted objects the API server would store, schema and admission findings)."""
    out, kept = [], []
    for o in docs:
        fs = schema.check(o) + cel.check(o)
        out += fs
        if not fs:
            kept.append(schema.defaulted(o))
    return kept, out


def check(docs: list[dict]) -> list[Finding]:
    kept, out = admitted(docs)
    store = Store(kept)
    return out + refs.check(store) + semantic.check(store)


def by_object(findings: list[Finding]) -> dict[str, list[Finding]]:
    d: dict[str, list[Finding]] = {}
    for f in findings:
        d.setdefault(f.object, []).append(f)
    return d



