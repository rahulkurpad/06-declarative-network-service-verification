#!/usr/bin/env python3
"""Write the labels of the held-out set from the upstream script that labels it.

`hack/test-crds-validation.sh` of Gateway API v1.2.1 applies every file under `examples/standard/` and fails if any
is rejected, and applies every file under `hack/invalid-examples/` one at a time and fails unless the API server
rejects it. The labels below say exactly that and nothing more: an example object is expected to be admitted, and
an invalid-example file is expected to have at least one object rejected. They say nothing about status conditions
or runtime behaviour, so the reference and semantic layers are reported on the examples but not scored.

Writes data/independent/heldout/labels.csv. With --check, compares a rebuild with the committed file.
"""
from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
HO = ROOT / "data" / "independent" / "heldout"
UP = HO / "gateway-api-v1.2.1"
SCRIPT = "hack/test-crds-validation.sh"
GW_KINDS = {"Gateway", "HTTPRoute", "GRPCRoute", "ReferenceGrant", "GatewayClass"}
FIELDS = ["unit", "file", "object", "kind", "expected", "label_source"]


def line_of(text: str, needle: str) -> int:
    return next(i for i, ln in enumerate(text.splitlines(), 1) if needle in ln)


def load(path: Path) -> list[dict]:
    return [d for d in yaml.safe_load_all(path.read_text()) if isinstance(d, dict)]


def obj_key(o: dict) -> str:
    md = o.get("metadata") or {}
    ns = md.get("namespace") or "default"
    return f"{o.get('kind')}/{ns}/{md.get('name')}" if o.get("kind") != "GatewayClass" else \
        f"GatewayClass/{md.get('name')}"


def build() -> list[dict]:
    script = (UP / SCRIPT).read_text()
    ok_line = line_of(script, "kubectl apply --recursive -f examples/standard")
    bad_line = line_of(script, 'for file in $(find hack/invalid-examples -name "*.yaml")')
    rows = []
    for f in sorted((UP / "examples" / "standard").rglob("*.yaml")):
        rel = str(f.relative_to(UP))
        for o in load(f):
            if o.get("kind") in GW_KINDS:
                rows.append({"unit": "object", "file": rel, "object": obj_key(o), "kind": o.get("kind"),
                             "expected": "admitted", "label_source": f"{SCRIPT}:{ok_line}"})
    for f in sorted((UP / "hack" / "invalid-examples" / "standard").rglob("*.yaml")):
        rel = str(f.relative_to(UP))
        objs = [o for o in load(f) if o.get("kind") in GW_KINDS]
        rows.append({"unit": "file", "file": rel, "object": "|".join(obj_key(o) for o in objs),
                     "kind": "|".join(sorted({o.get("kind") for o in objs})), "expected": "rejected",
                     "label_source": f"{SCRIPT}:{bad_line}"})
    return rows


def table(rows) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def main() -> int:
    t = table(build())
    if "--check" in sys.argv:
        ok = t == (HO / "labels.csv").read_text()
        print(f"held-out labels rebuild matches: {ok}")
        return 0 if ok else 1
    (HO / "labels.csv").write_text(t)
    rows = build()
    print(f"{sum(r['unit'] == 'object' for r in rows)} admitted objects, "
          f"{sum(r['unit'] == 'file' for r in rows)} rejected files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
