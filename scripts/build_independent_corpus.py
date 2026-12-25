#!/usr/bin/env python3
"""Build and freeze the independent Gateway API corpus, or check a rebuild against the frozen one.

  build_independent_corpus.py            write data/independent/{cases,labels}.csv and corpus_stats.json
  build_independent_corpus.py --freeze   also write FREEZE.json (refuses if one exists)
  build_independent_corpus.py --check   rebuild in memory and compare with cases.csv, labels.csv and FREEZE.json

FREEZE.json records the SHA-256 of every file that decides what is evaluated and how it is scored: the vendored
upstream files, the case and label tables, the reason-to-rule map, the rule mask, and the source of the translator
and the mutation operators. scripts/run_independent.py refuses to run when any of them differs.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gwbench.corpus import CASE_FIELDS, IND, LABEL_FIELDS, build  # noqa: E402

FROZEN = ["data/independent/upstream/gateway-api-v1.2.1/UPSTREAM_SHA256SUMS", "data/independent/cases.csv",
          "data/independent/labels.csv", "data/independent/conformance_labels.csv",
          "data/independent/reason_rule_map.csv", "data/independent/rule_mask.csv", "src/gwbench/mutate.py",
          "src/gwbench/translate.py", "src/gwbench/gwapi.py", "src/gwbench/corpus.py", "src/gwbench/fixtures.py"]


def table(rows, fields) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def digests() -> dict:
    return {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in FROZEN}


def stats_of(cases, labels, st) -> dict:
    return {"cases": len(cases), "by_source": dict(Counter(c["source"] for c in cases)),
            "labels": len(labels), "labels_by_expected": dict(Counter(lb["expected"] for lb in labels)),
            "labels_by_source": dict(Counter(lb["label_source"] for lb in labels)),
            "operators_applied": len({c["op"] for c in cases if c["op"]}),
            "mutants_by_op": dict(sorted(Counter(c["op"] for c in cases if c["op"]).items())),
            "duplicates_dropped": st["duplicates_dropped"], "excluded_tests": st["excluded_tests"]}


def main() -> int:
    cases, labels, st = build()
    ct, lt = table(cases, CASE_FIELDS), table(labels, LABEL_FIELDS)
    if "--check" in sys.argv:
        ok = ct == (IND / "cases.csv").read_text() and lt == (IND / "labels.csv").read_text()
        freeze = json.loads((IND / "FREEZE.json").read_text())
        same = freeze["sha256"] == digests()
        print(f"corpus rebuild matches: {ok}; frozen files unchanged: {same}")
        return 0 if ok and same else 1
    (IND / "cases.csv").write_text(ct)
    (IND / "labels.csv").write_text(lt)
    s = stats_of(cases, labels, st)
    (IND / "corpus_stats.json").write_text(json.dumps(s, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: s[k] for k in ("cases", "by_source", "labels", "labels_by_expected")}, sort_keys=True))
    if "--freeze" in sys.argv:
        if (IND / "FREEZE.json").exists():
            sys.exit("FREEZE.json exists; a re-freeze must be recorded in data/independent/DEVIATIONS.md by hand")
        (IND / "FREEZE.json").write_text(json.dumps(
            {"frozen_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "sha256": digests()},
            indent=1, sort_keys=True) + "\n")
        print("frozen")
    return 0


if __name__ == "__main__":
    sys.exit(main())
