#!/usr/bin/env python3
"""Build and freeze the independent Gateway API corpus, or check a rebuild against the frozen one.

  build_independent_corpus.py            write data/independent/{cases,labels}.csv and corpus_stats.json
  build_independent_corpus.py --freeze   also write FREEZE.json (refuses if one exists)
  build_independent_corpus.py --check   rebuild in memory and compare with cases.csv, labels.csv, FREEZE.json and
                                         FREEZE_V2.json
  build_independent_corpus.py --freeze-v2   write FREEZE_V2.json (refuses if one exists)

FREEZE.json records the SHA-256 of every file that decides what is evaluated and how it is scored: the vendored
upstream files, the case and label tables, the reason-to-rule map, the rule mask, and the source of the translator
and the mutation operators. scripts/run_independent.py refuses to run when any of them differs.

The first evaluation (v1) ran under FREEZE.json. Revision 2 changed the translator, so `src/gwbench/translate.py` no
longer matches FREEZE.json; its frozen v1 text is the one in commit V1_COMMIT, and the test suite checks that digest.
Every other v1 file still matches FREEZE.json, so the corpus, the labels and the operators are those of v1.
FREEZE_V2.json records the revision-2 files (translator, layered checker, verifier, schema, v2 scoring tables and the
held-out set) and was written before the v2 evaluation and before any checker ran on the held-out set.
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


V1_COMMIT = "a5dbea8"
REVISED_IN_V2 = {"src/gwbench/translate.py"}
FROZEN_V2 = ["src/gwbench/translate.py", "src/gwsem/__init__.py", "src/gwsem/model.py", "src/gwsem/schema.py",
             "src/gwsem/cel.py", "src/gwsem/refs.py", "src/gwsem/semantic.py", "src/gwsem/check.py",
             "src/nstl/verifier.py", "schema/nstl.schema.json", "data/independent/reason_rule_map_v2.csv",
             "data/independent/gwsem_label_map.csv", "data/independent/rule_mask.csv",
             "data/independent/heldout/labels.csv", "data/independent/heldout/gateway-api-v1.2.1/HELDOUT_SHA256SUMS"]


def table(rows, fields) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def digests(files=FROZEN) -> dict:
    return {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in files}


def freeze_state() -> dict:
    """Whether the v1 record still holds for every file revision 2 did not revise, and the v2 record for the rest."""
    v1 = json.loads((IND / "FREEZE.json").read_text())["sha256"]
    now = digests()
    v1_ok = all(now[f] == v1[f] for f in FROZEN if f not in REVISED_IN_V2)
    p2 = IND / "FREEZE_V2.json"
    v2_ok = None
    if p2.exists():
        v2_ok = json.loads(p2.read_text())["sha256"] == digests(FROZEN_V2)
    return {"v1_unrevised_unchanged": v1_ok, "v2_unchanged": v2_ok}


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
        st = freeze_state()
        print(f"corpus rebuild matches: {ok}; v1 frozen files unchanged except {sorted(REVISED_IN_V2)}: "
              f"{st['v1_unrevised_unchanged']}; v2 frozen files unchanged: {st['v2_unchanged']}")
        return 0 if ok and st["v1_unrevised_unchanged"] and st["v2_unchanged"] is not False else 1
    if "--freeze-v2" in sys.argv:
        if (IND / "FREEZE_V2.json").exists():
            sys.exit("FREEZE_V2.json exists; a re-freeze must be recorded in data/independent/DEVIATIONS.md by hand")
        (IND / "FREEZE_V2.json").write_text(json.dumps(
            {"frozen_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "sha256":
             digests(FROZEN_V2), "v1_commit": V1_COMMIT}, indent=1, sort_keys=True) + "\n")
        print("frozen v2")
        return 0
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
