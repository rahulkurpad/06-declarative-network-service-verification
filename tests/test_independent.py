import ast
import csv

import pytest
import json
import re
import subprocess
import sys
from pathlib import Path

from gwbench.gwapi import hostname_intersection, load_docs
from gwbench.mutate import OPERATORS
from gwbench.translate import translate

ROOT = Path(__file__).resolve().parents[1]
IND = ROOT / "data" / "independent"
UP = IND / "upstream" / "gateway-api-v1.2.1"
# results/independent/scores.csv as committed with the frozen run (commit 2c83a92), now results/independent/v1/
V1_SCORES_SHA256 = "406d432a20d6423a6b69b47c6531bce943dda2b75e8d9980388484154593efda"


def test_gwbench_does_not_import_nstl():
    for f in (ROOT / "src" / "gwbench").glob("*.py"):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert not any(a.name.split(".")[0] == "nstl" for a in node.names), f
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] != "nstl", f


def test_upstream_files_unchanged():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "fetch_gateway_api.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_frozen_corpus_rebuilds_identically():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_independent_corpus.py"), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_freeze_precedes_evaluation():
    freeze = json.loads((IND / "FREEZE.json").read_text())["frozen_utc"]
    for run in ("v1", "v2"):
        env = json.loads((ROOT / "results" / "independent" / run / "environment.json").read_text())
        assert env["freeze_utc"] == freeze and env["evaluated_utc"] > freeze
    assert (IND / "DEVIATIONS.md").exists()


def test_operator_references_point_at_vendored_files_and_map_rows():
    reasons = {r["reason"] for r in csv.DictReader(open(IND / "reason_rule_map.csv"))}
    for op in OPERATORS:
        if op.benign:
            continue
        path, line = op.ref.rsplit(":", 1)
        lines = (UP / path).read_text().splitlines()
        assert 1 <= int(line) <= len(lines), op.id
        assert op.reason in reasons, op.id
    labels = {r["reason"] for r in csv.DictReader(open(IND / "conformance_labels.csv")) if r["reason"]}
    assert labels <= reasons


def test_hostname_intersection_follows_gateway_api():
    assert hostname_intersection("*.example.com", "foo.bar.example.com") == "foo.bar.example.com"
    assert hostname_intersection("*.example.com", "example.com") is None
    assert hostname_intersection("foo.example.com", "*.example.com") == "foo.example.com"
    assert hostname_intersection("*.example.com", "*.foo.example.com") == "*.foo.example.com"
    assert hostname_intersection(None, "a.example.test") == "a.example.test"
    assert hostname_intersection("a.example.test", "b.example.test") is None


def test_translator_copies_dangling_references():
    docs = load_docs("""
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: g, namespace: ns}
spec:
  gatewayClassName: x
  listeners: [{name: http, port: 80, protocol: HTTP}]
---
apiVersion: v1
kind: Service
metadata: {name: s, namespace: ns}
spec: {ports: [{name: web, port: 8080}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: r, namespace: ns}
spec:
  parentRefs: [{name: g}]
  rules:
  - backendRefs: [{name: s, port: 8080}, {name: missing, port: 8080}]
""")
    t = translate(docs, 20811)
    lb = t.doc["load_balancers"][0]
    members = [m["service"] for p in lb["pools"] for m in p["members"]]
    assert members[0] == "svc-001" and members[1].startswith("unresolved-backend")
    assert {e["code"] for e in t.events} >= {"backend-missing"}
    assert t.prov[lb["listeners"][0]["routes"][0]["name"]] == "HTTPRoute/ns/r"


@pytest.mark.parametrize("run,suffix", [("v1", "Before"), ("v2", "")])
def test_scores_and_summary_agree(run, suffix):
    S = json.loads((ROOT / "results" / "independent" / run / "summary.json").read_text())
    rows = list(csv.DictReader(open(ROOT / "results" / "independent" / run / "scores.csv")))
    labels = list(csv.DictReader(open(IND / "labels.csv")))
    assert len(rows) == len(S["checkers"]) * (len(labels) - S["labels_dropped_absent_object"])
    up = [r for r in rows if r["checker"] == "nstl38" and r["source"] == "upstream-negative"
          and r["expected"] == "invalid"]
    assert S["upstream_faults"]["nstl38"]["flagged"] == sum(int(r["flagged"]) for r in up)
    macros = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{([^}]*)\}",
                             (ROOT / "paper" / "generated" / "numbers_independent.tex").read_text()))
    assert int(macros["IndUpNstl" + suffix]) == S["upstream_faults"]["nstl38"]["flagged"]
    assert float(macros["IndMutNstl" + suffix]) == round(100 * S["mutant_overall"]["nstl38"]["flag"], 1)
    assert int(macros["IndFANstl" + suffix]) == S["false_alarms"]["nstl38"]["flagged"]


def test_v1_scores_are_unchanged_by_rescoring():
    """The frozen run's raw results rescore to the scores committed with that run."""
    import hashlib
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "score_independent.py"), "--run", "v1"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    d = hashlib.sha256((ROOT / "results" / "independent" / "v1" / "scores.csv").read_bytes()).hexdigest()
    assert d == V1_SCORES_SHA256


def test_paper_has_independent_section_and_versions():
    tex = (ROOT / "paper" / "paper.tex").read_text()
    assert "sec:gwapi" in tex and "numbers_independent" in tex
    for run in ("v1", "v2"):
        env = json.loads((ROOT / "results" / "independent" / run / "environment.json").read_text())
        assert env["kube_server"] == "v1.31.0" and env["egctl"] == "v1.2.1"
