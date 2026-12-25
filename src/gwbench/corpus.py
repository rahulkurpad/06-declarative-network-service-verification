"""The independent corpus: upstream conformance cases, their labels and the spec-derived mutants of the positive ones.

Case documents are rebuilt from the vendored upstream files and the operator table; `data/independent/cases.csv`
stores the SHA-256 of each rebuilt document so a rebuild can be checked against the frozen corpus.
"""
from __future__ import annotations

import csv
import hashlib
from pathlib import Path

from .gwapi import dump_docs, key, load_docs
from .mutate import mutants

ROOT = Path(__file__).resolve().parents[2]
IND = ROOT / "data" / "independent"
UP = IND / "upstream" / "gateway-api-v1.2.1"
LICENSE = "Apache-2.0 (Gateway API, kubernetes-sigs)"
EXCLUDED = {
    "gateway-infrastructure": "tests infrastructure labels and annotations, not routing configuration",
    "gateway-static-addresses": "tests address assignment by the data plane",
    "gateway-observed-generation-bump": "changes the object during the test",
    "httproute-observed-generation-bump": "changes the object during the test",
    "gateway-modify-listeners": "changes the object during the test",
}


def base_docs() -> list[dict]:
    return load_docs((UP / "conformance" / "base" / "manifests.yaml").read_text())


def test_names() -> list[str]:
    names = sorted(p.stem for p in (UP / "conformance" / "tests").glob("*.yaml")
                   if p.stem.startswith(("httproute-", "gateway-")))
    return [n for n in names if n not in EXCLUDED]


def test_docs(name: str) -> list[dict]:
    return load_docs((UP / "conformance" / "tests" / f"{name}.yaml").read_text())


def conformance_labels() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for r in csv.DictReader(open(IND / "conformance_labels.csv")):
        out.setdefault(r["test"], []).append(r)
    return out


def build() -> tuple[list[dict], list[dict], dict]:
    """Return (cases, labels, stats). Cases carry the documents under the key "docs"; labels are per object."""
    base = base_docs()
    neg = conformance_labels()
    cases, labels, seen = [], [], {}
    stats = {"duplicates_dropped": 0, "excluded_tests": dict(EXCLUDED)}

    def add(case: dict, docs: list[dict], case_labels: list[dict]) -> bool:
        text = dump_docs(docs)
        h = hashlib.sha256(text.encode()).hexdigest()
        if h in seen:
            stats["duplicates_dropped"] += 1
            return False
        seen[h] = case["case_id"]
        case.update({"sha256": h, "license": LICENSE, "docs": docs})
        cases.append(case)
        for lb in case_labels:
            labels.append({"case_id": case["case_id"], **lb})
        return True

    add({"case_id": "base", "source": "upstream-base", "upstream_test": "", "base_case": "", "op": "", "replicate": "",
         "layer": "", "reason": "", "ref": "conformance/base/manifests.yaml", "fault_author": "none"},
        base, [{"object": key(o), "expected": "valid", "reason": "", "layer": "", "label_source":
                "upstream-suite-setup", "ref": "conformance/utils/suite/suite.go:365"}
               for o in base if o.get("kind") == "Gateway"])
    positives = []
    for name in test_names():
        docs = base + test_docs(name)
        keys = {key(o) for o in docs}
        if name in neg:
            lab = []
            for r in neg[name]:
                if r["object"] not in keys:
                    raise SystemExit(f"label names an object that is not in {name}: {r['object']}")
                lab.append({"object": r["object"], "expected": r["expected"], "reason": r["reason"],
                            "layer": "status" if r["expected"] == "invalid" else "",
                            "label_source": "upstream-test-assertion", "ref": r["ref"]})
            src = "upstream-negative"
        else:
            lab = [{"object": key(o), "expected": "valid", "reason": "", "layer": "",
                    "label_source": "upstream-positive-test", "ref": f"conformance/tests/{name}.go"}
                   for o in test_docs(name) if o.get("kind") in ("Gateway", "HTTPRoute")]
            src = "upstream-positive"
            positives.append((name, docs, lab))
        add({"case_id": f"cf-{name}", "source": src, "upstream_test": name, "base_case": "", "op": "",
             "replicate": "", "layer": "", "reason": "", "ref": f"conformance/tests/{name}.yaml",
             "fault_author": "Gateway API project" if src == "upstream-negative" else "none"}, docs, lab)
    for name, docs, lab in positives:
        for op, rep, site, mdocs, target in mutants(f"cf-{name}", docs):
            cid = f"mu-{name}--{op.id}--{rep}"
            if op.benign:
                mlab = [dict(x, label_source="benign-operator", ref=op.id) for x in lab]
            else:
                mlab = [{"object": target, "expected": "invalid", "reason": op.reason, "layer": op.layer,
                         "label_source": "spec-derived-operator", "ref": op.ref}]
            add({"case_id": cid, "source": "benign-mutant" if op.benign else "spec-mutant", "upstream_test": name,
                 "base_case": f"cf-{name}", "op": op.id, "replicate": str(rep), "layer": op.layer,
                 "reason": op.reason, "ref": op.ref, "fault_author": "operator table (this study)"}, mdocs, mlab)
    return cases, labels, stats


CASE_FIELDS = ["case_id", "source", "upstream_test", "base_case", "op", "replicate", "layer", "reason", "ref",
               "fault_author", "license", "sha256"]
LABEL_FIELDS = ["case_id", "object", "expected", "reason", "layer", "label_source", "ref"]
