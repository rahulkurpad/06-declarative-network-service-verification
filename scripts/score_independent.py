#!/usr/bin/env python3
"""Score the independent-corpus raw results against the frozen labels and write the summary.

  score_independent.py            revision 2: results/independent/v2/, reason_rule_map_v2.csv, gwsem checkers
  score_independent.py --run v1   the frozen first evaluation: results/independent/v1/, reason_rule_map.csv

Reads data/independent/{cases,labels,reason_rule_map*}.csv and results/independent/<run>/raw/*.csv, writes
results/independent/<run>/scores.csv (one row per label and checker) and results/independent/<run>/summary.json.

The layered checker (`gwsem`, revision 2 only) is scored by reason: a finding matches a label when it reports the
label's upstream reason or CRD message, when the label accepts any reason of one condition and the finding reports a
reason of that condition, or, for the four OpenAPI labels, when the schema finding sits on the field that
data/independent/gwsem_label_map.csv names.

On a mutant, a checker counts only what is new relative to the clean parent case: rules (NSTL), condition flags
(egctl) or a rejection (admission) that the same object did not already get in the parent. On upstream cases the
raw result counts.

egctl v1.2.1 `x translate` does not load Secret or ReferenceGrant objects from its input file
(file load.go of package gatewayapi/resource, lines 99 to 301 of the v1.2.1 source), so its InvalidCertificateRef and
RefNotPermitted flags are dropped and labels that depend on those objects are not evaluable for egctl. When egctl
rejects the whole input in its local validation step, the object named in the error counts as flagged and the
other objects of that case are not evaluable. A label whose object is not in its case is skipped; this affects the
labels that BN-RENAME-ROUTE copied from its parent (see data/independent/DEVIATIONS.md).
"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
IND = ROOT / "data" / "independent"
RUN = "v1" if "--run" in sys.argv and sys.argv[sys.argv.index("--run") + 1] == "v1" else "v2"
OUTD = ROOT / "results" / "independent" / RUN
RAW = OUTD / "raw"
RMAP = IND / ("reason_rule_map.csv" if RUN == "v1" else "reason_rule_map_v2.csv")
EXT = {"LB007", "LB008", "RT008"}
EG_UNRELIABLE = {"InvalidCertificateRef", "RefNotPermitted"}
EG_NA_REASONS = {"ListenerReasonInvalidCertificateRef", "ListenerReasonRefNotPermitted", "RouteReasonRefNotPermitted",
                 "ListenerResolvedRefsFalse(any reason)"}
# Secondary, post hoc (DEVIATIONS.md item 4): an event counts against a detection only if it can change that rule.
EVENT_RULES = {"listener-any-host": {"RT008", "TL002"}}
CHECKERS = ["nstl38", "nstl35", "nstl_schema", "nstl_semantic", "translator", "admission", "admission_or_nstl38",
            "egctl"]
GW_CHECKERS = ["gw_schema", "gw_admission", "gw_refs", "gw_semantic", "gwsem", "gwsem_or_nstl38"]
if RUN == "v2":
    CHECKERS = CHECKERS + GW_CHECKERS
GW_LAYER = {"GS": "gw_schema", "GA": "gw_admission", "GR": "gw_refs", "GT": "gw_semantic"}
B = 2000


def rows(p: Path) -> list[dict]:
    return list(csv.DictReader(open(p)))


def load():
    cases = {c["case_id"]: c for c in rows(IND / "cases.csv")}
    labels = rows(IND / "labels.csv")
    rmap = {r["reason"]: set(filter(None, r["nstl_rules"].split("|"))) for r in rows(RMAP)}
    nstl = defaultdict(dict)
    for r in rows(RAW / "nstl_findings.csv"):
        nstl[r["case_id"]][r["object"]] = {"rules": set(filter(None, r["rules38"].split("|"))),
                                           "dep": set(filter(None, r["dependent_events"].split("|"))),
                                           "noticed": set(filter(None, r["noticed_events"].split("|")))}
    adm = defaultdict(dict)
    for r in rows(RAW / "admission.csv"):
        adm[r["case_id"]][r["object"]] = {"admitted": r["admitted"] == "1", "layer": r["layer"],
                                          "message": r["message"]}
    eg = defaultdict(dict)
    eg_err = {}
    for r in rows(RAW / "egctl_status.csv"):
        if r["error"]:
            eg_err[r["case_id"]] = r["error"]
        else:
            flags = {f for f in r["flags"].split("|") if f and f.rsplit(":", 1)[-1] not in EG_UNRELIABLE}
            eg[r["case_id"]][r["object"]] = flags
    gw = defaultdict(dict)
    if RUN == "v2":
        for r in rows(RAW / "gwsem_findings.csv"):
            gw[r["case_id"]][r["object"]] = set(json.loads(r["findings"]))
    return cases, labels, rmap, nstl, adm, eg, eg_err, gw


def gw_label_map() -> dict:
    return {r["reason"]: (r["rule"], re.compile(r["path_regex"])) for r in rows(IND / "gwsem_label_map.csv")}


def gw_matches(tokens: set, reason: str, lmap: dict) -> bool:
    import sys as _s
    _s.path.insert(0, str(ROOT / "src"))
    from gwsem.model import CONDITION
    for t in tokens:
        rule, what, path = t.split("~", 2)
        if what == reason:
            return True
        if reason == "RouteResolvedRefsFalse(any reason)" and CONDITION.get(what) == "RouteResolvedRefs":
            return True
        if reason == "ListenerResolvedRefsFalse(any reason)" and CONDITION.get(what) == "ListenerResolvedRefs":
            return True
        if reason in lmap and lmap[reason][0] == rule and lmap[reason][1].search(path):
            return True
    return False


def eg_error_object(msg: str) -> tuple[str, str] | None:
    m = re.search(r'(Gateway|HTTPRoute)\.gateway\.networking\.k8s\.io ""?([a-z0-9.-]+)""? is invalid', msg)
    return (m.group(1), m.group(2)) if m else None


def present_objects() -> dict[str, set]:
    import sys
    sys.path.insert(0, str(ROOT / "src"))
    from gwbench.corpus import build
    from gwbench.gwapi import key
    return {c["case_id"]: {key(o) for o in c["docs"]} for c in build()[0]}


def score(cases, labels, rmap, nstl, adm, eg, eg_err, present, gw=None) -> list[dict]:
    out = []
    lmap = gw_label_map() if RUN == "v2" else {}
    for lb in labels:
        if lb["object"] not in present[lb["case_id"]]:
            continue
        c = cases[lb["case_id"]]
        parent = c["base_case"] or None
        obj = lb["object"]
        cur = nstl[c["case_id"]].get(obj, {"rules": set(), "dep": set(), "noticed": set()})
        par = nstl[parent].get(obj, {"rules": set(), "dep": set(), "noticed": set()}) if parent else \
            {"rules": set(), "dep": set(), "noticed": set()}
        new = cur["rules"] - par["rules"]
        noticed = cur["noticed"] - par["noticed"]
        want = rmap.get(lb["reason"], set()) if lb["expected"] == "invalid" else set()
        a = adm[c["case_id"]].get(obj)
        ap = adm[parent].get(obj) if parent else None
        rejected = a is not None and not a["admitted"] and not (ap is not None and not ap["admitted"])
        res = {"nstl38": new, "nstl35": new - EXT, "nstl_schema": {r for r in new if r == "SCH001"},
               "nstl_semantic": {r for r in new if r != "SCH001"}}
        row_base = {"case_id": c["case_id"], "source": c["source"], "op": c["op"], "base_case": c["base_case"],
                    "object": obj, "expected": lb["expected"], "reason": lb["reason"], "layer": lb["layer"]}
        for k, v in res.items():
            rel = any(EVENT_RULES.get(e) is None or EVENT_RULES[e] & v for e in cur["dep"])
            out.append({**row_base, "checker": k, "evaluable": 1, "flagged": int(bool(v)),
                        "matched": int(bool(v & want)), "detail": "|".join(sorted(v)),
                        "translator_dependent": int(bool(v) and bool(cur["dep"])),
                        "dependent_relevant": int(bool(v) and rel)})
        out.append({**row_base, "checker": "translator", "evaluable": 1, "flagged": int(bool(noticed)),
                    "matched": int(bool(noticed)), "detail": "|".join(sorted(noticed)), "translator_dependent": 0})
        out.append({**row_base, "checker": "admission", "evaluable": int(a is not None), "flagged": int(rejected),
                    "matched": int(rejected), "detail": a["layer"] if rejected else "", "translator_dependent": 0})
        both = rejected or bool(new)
        out.append({**row_base, "checker": "admission_or_nstl38", "evaluable": int(a is not None),
                    "flagged": int(both), "matched": int(rejected or bool(new & want)),
                    "detail": ("admission|" if rejected else "") + "|".join(sorted(new)),
                    "translator_dependent": int(bool(new) and bool(cur["dep"]) and not rejected)})
        # egctl
        evaluable, flagged, matched, detail = 1, 0, 0, ""
        if lb["reason"] in EG_NA_REASONS:
            evaluable = 0
        elif c["case_id"] in eg_err:
            named = eg_error_object(eg_err[c["case_id"]])
            kind, name = obj.split("/")[0], obj.split("/")[-1]
            if named == (kind, name):
                flagged, matched, detail = 1, 1, "local-validation"
            else:
                evaluable = 0
        else:
            curf = eg[c["case_id"]].get(obj)
            if curf is None:
                evaluable = 0
            else:
                parf = eg[parent].get(obj, set()) if parent else set()
                newf = curf - parf
                flagged = int(bool(newf))
                short = lb["reason"].replace("RouteReason", "").replace("ListenerReason", "")
                matched = int(any(f.endswith(":" + short) for f in newf)) if lb["expected"] == "invalid" else 0
                if lb["reason"].endswith("(any reason)"):
                    matched = flagged
                detail = "|".join(sorted(newf))
        out.append({**row_base, "checker": "egctl", "evaluable": evaluable, "flagged": flagged, "matched": matched,
                    "detail": detail, "translator_dependent": 0})
        if RUN != "v2":
            continue
        gcur = gw[c["case_id"]].get(obj, set())
        gpar = gw[parent].get(obj, set()) if parent else set()
        gnew = gcur - gpar
        inv = lb["expected"] == "invalid"
        for prefix, ch in GW_LAYER.items():
            v = {t for t in gnew if t.startswith(prefix)}
            out.append({**row_base, "checker": ch, "evaluable": 1, "flagged": int(bool(v)),
                        "matched": int(inv and gw_matches(v, lb["reason"], lmap)),
                        "detail": "|".join(sorted({t.split("~")[0] for t in v})), "translator_dependent": 0})
        gm = inv and gw_matches(gnew, lb["reason"], lmap)
        out.append({**row_base, "checker": "gwsem", "evaluable": 1, "flagged": int(bool(gnew)), "matched": int(gm),
                    "detail": "|".join(sorted({t.split("~")[0] for t in gnew})), "translator_dependent": 0})
        out.append({**row_base, "checker": "gwsem_or_nstl38", "evaluable": 1, "flagged": int(bool(gnew) or bool(new)),
                    "matched": int(gm or bool(new & want)),
                    "detail": "|".join(sorted({t.split("~")[0] for t in gnew} | new)),
                    "translator_dependent": int(bool(new) and not gnew and bool(cur["dep"]))})
    return out


def rate(xs) -> float | None:
    return round(sum(xs) / len(xs), 4) if xs else None


def cluster_ci(sc, checker, field="flagged", seed=7):
    """Percentile interval for the pooled rate over spec mutants, resampling the 36 base cases."""
    by_base = defaultdict(list)
    for r in sc:
        if r["checker"] == checker and r["source"] == "spec-mutant" and r["evaluable"]:
            by_base[r["base_case"]].append(r[field])
    keys = sorted(by_base)
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(B):
        pick = rng.integers(0, len(keys), len(keys))
        xs = [x for i in pick for x in by_base[keys[i]]]
        vals.append(sum(xs) / len(xs))
    return [round(float(np.percentile(vals, 2.5)), 4), round(float(np.percentile(vals, 97.5)), 4)]


def summarize(sc, cases, nstl, rmap) -> dict:
    S: dict = {"checkers": CHECKERS}
    sel = lambda **kw: [r for r in sc if all(r[k] == v for k, v in kw.items())]  # noqa: E731

    S["upstream_faults"] = {}
    for ch in CHECKERS:
        rs = [r for r in sel(checker=ch, source="upstream-negative", expected="invalid") if r["evaluable"]]
        S["upstream_faults"][ch] = {"n": len(rs), "flagged": sum(r["flagged"] for r in rs),
                                    "matched": sum(r["matched"] for r in rs),
                                    "translator_dependent": sum(r["translator_dependent"] for r in rs),
                                    "dependent_relevant": sum(r.get("dependent_relevant", 0) for r in rs)}
    S["upstream_by_reason"] = defaultdict(dict)
    for r in sel(source="upstream-negative", expected="invalid"):
        d = S["upstream_by_reason"][r["reason"]].setdefault(r["checker"], {"n": 0, "flagged": 0, "matched": 0})
        if r["evaluable"]:
            d["n"] += 1
            d["flagged"] += r["flagged"]
            d["matched"] += r["matched"]
    S["upstream_cases"] = [{"object": r["object"], "reason": r["reason"],
                            **{ch: (x["flagged"] if x["evaluable"] else None)
                               for ch in CHECKERS
                               for x in sel(checker=ch, case_id=r["case_id"], object=r["object"])}}
                           for r in sel(checker="nstl38", source="upstream-negative", expected="invalid")]

    ops = sorted({r["op"] for r in sc if r["source"] == "spec-mutant"})
    S["per_operator"] = {}
    for op in ops:
        rs0 = sel(checker="nstl38", op=op)
        S["per_operator"][op] = {"n": len(rs0), "layer": rs0[0]["layer"], "reason": rs0[0]["reason"],
                                 "nstl_rules_mapped": sorted(rmap.get(rs0[0]["reason"], set()))}
        for ch in CHECKERS:
            rs = [r for r in sel(checker=ch, op=op) if r["evaluable"]]
            S["per_operator"][op][ch] = {"n": len(rs), "flag": rate([r["flagged"] for r in rs]),
                                         "match": rate([r["matched"] for r in rs]),
                                         "dep": sum(r["translator_dependent"] for r in rs)}
    S["mutant_overall"] = {}
    for ch in CHECKERS:
        rs = [r for r in sel(checker=ch, source="spec-mutant") if r["evaluable"]]
        lay = {}
        for layer in ("admission", "status"):
            ls = [r for r in rs if r["layer"] == layer]
            per = defaultdict(list)
            for r in ls:
                per[r["op"]].append(r["flagged"])
            lay[layer] = {"n": len(ls), "flag": rate([r["flagged"] for r in ls]),
                          "match": rate([r["matched"] for r in ls]),
                          "op_mean_flag": round(float(np.mean([np.mean(v) for v in per.values()])), 4) if per else None,
                          "ops_all": sum(1 for v in per.values() if all(v)),
                          "ops_none": sum(1 for v in per.values() if not any(v)), "ops": len(per)}
        S["mutant_overall"][ch] = {"n": len(rs), "flag": rate([r["flagged"] for r in rs]),
                                   "match": rate([r["matched"] for r in rs]),
                                   "dep": sum(r["translator_dependent"] for r in rs),
                                   "dep_relevant": sum(r.get("dependent_relevant", 0) for r in rs),
                                   "ci_bases": cluster_ci(sc, ch) if rs else None, "by_layer": lay}

    S["false_alarms"] = {}
    for ch in CHECKERS:
        rs = [r for r in sc if r["checker"] == ch and r["expected"] == "valid" and r["evaluable"]]
        S["false_alarms"][ch] = {"n": len(rs), "flagged": sum(r["flagged"] for r in rs),
                                 "by_source": dict(Counter(r["source"] for r in rs if r["flagged"])),
                                 "details": dict(Counter(r["detail"] for r in rs if r["flagged"]).most_common(12))}
    fa_objs = Counter()
    for r in sc:
        if r["checker"] == "nstl38" and r["expected"] == "valid" and r["flagged"]:
            fa_objs[(r["object"], r["detail"])] += 1
    S["nstl_false_alarm_objects"] = [{"object": o, "rules": d, "labels": n} for (o, d), n in fa_objs.most_common()]

    # rule coverage over the whole corpus (all objects, raw findings)
    fired = Counter()
    for cid, objs in nstl.items():
        for o, v in objs.items():
            for rule in v["rules"]:
                fired[rule] += 1
    true_hits = Counter()
    for r in sc:
        if r["checker"] == "nstl38" and r["expected"] == "invalid" and r["matched"]:
            for rule in r["detail"].split("|"):
                true_hits[rule] += 1
    from nstl.verifier import RULES
    mask = {r["rule"] for r in rows(IND / "rule_mask.csv")}
    S["rule_coverage"] = {"fired_anywhere": dict(sorted(fired.items())),
                          "fired_on_matched_faults": dict(sorted(true_hits.items())),
                          "never_fired": sorted(set(RULES) - set(fired) - mask), "masked": sorted(mask),
                          "n_rules": len(RULES)}
    blind = [rs for rs, v in rmap.items() if not v]
    S["blind_reasons"] = sorted(blind)
    S["counts"] = {"cases": len(cases), "by_source": dict(Counter(c["source"] for c in cases.values())),
                   "spec_ops": len(ops),
                   "labels": {k: v for k, v in Counter((r["source"], r["expected"]) for r in sc
                                                       if r["checker"] == "nstl38").items()}}
    S["counts"]["labels"] = {f"{a}|{b}": n for (a, b), n in S["counts"]["labels"].items()}
    return S


def gw_extras(sc, gw, adm) -> dict:
    """Rule coverage of the layered checker, its agreement with the API server, and processing time."""
    import sys as _s
    _s.path.insert(0, str(ROOT / "src"))
    from gwsem.model import RULES as GW_RULES
    fired, hits = Counter(), Counter()
    for objs in gw.values():
        for toks in objs.values():
            for rule in {t.split("~")[0] for t in toks}:
                fired[rule] += 1
    for r in sc:
        if r["checker"] == "gwsem" and r["expected"] == "invalid" and r["matched"]:
            for rule in r["detail"].split("|"):
                hits[rule] += 1
    conf = Counter()
    disagree = []
    for cid, objs in adm.items():
        for o, a in objs.items():
            toks = gw[cid].get(o, set())
            g = any(t[:2] in ("GS", "GA") for t in toks)
            k = (not a["admitted"], g)
            conf[k] += 1
            if k[0] != k[1] and len(disagree) < 25:
                disagree.append({"case_id": cid, "object": o, "apiserver_rejected": k[0], "gwsem_rejected": g,
                                 "apiserver_message": a["message"][:200],
                                 "gwsem": sorted(t for t in toks if t[:2] in ("GS", "GA"))[:3]})
    tm = rows(RAW / "timing.csv")
    cols = ["translate_s", "nstl_verify_s", "gw_schema_s", "gw_admission_s", "gw_refs_s", "gw_semantic_s",
            "egctl_wall_s"]
    timing = {}
    for c in cols:
        xs = np.array([float(r[c]) for r in tm])
        timing[c] = {"median_ms": round(1000 * float(np.median(xs)), 3), "p95_ms": round(1000 * float(np.percentile(
            xs, 95)), 3), "total_s": round(float(xs.sum()), 2)}
    gw_total = np.array([sum(float(r[c]) for c in cols[2:6]) for r in tm])
    timing["gwsem_all_layers"] = {"median_ms": round(1000 * float(np.median(gw_total)), 3),
                                  "p95_ms": round(1000 * float(np.percentile(gw_total, 95)), 3),
                                  "total_s": round(float(gw_total.sum()), 2)}
    timing["objects_per_case_median"] = float(np.median([int(r["objects"]) for r in tm]))
    return {"gw_rule_coverage": {"fired_anywhere": dict(sorted(fired.items())),
                                 "fired_on_matched_faults": dict(sorted(hits.items())),
                                 "never_fired": sorted(set(GW_RULES) - set(fired)), "n_rules": len(GW_RULES)},
            "gw_vs_apiserver": {"both_reject": conf[(True, True)], "both_admit": conf[(False, False)],
                                "apiserver_only": conf[(True, False)], "gwsem_only": conf[(False, True)],
                                "disagreements": disagree},
            "timing": timing}


def main() -> int:
    cases, labels, rmap, nstl, adm, eg, eg_err, gw = load()
    present = present_objects()
    sc = score(cases, labels, rmap, nstl, adm, eg, eg_err, present, gw)
    fields = ["case_id", "source", "op", "base_case", "object", "expected", "reason", "layer", "checker", "evaluable",
              "flagged", "matched", "translator_dependent", "dependent_relevant", "detail"]
    with open(OUTD / "scores.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n", restval=0)
        w.writeheader()
        w.writerows(sc)
    S = summarize(sc, cases, nstl, rmap)
    S["egctl_error_cases"] = len(eg_err)
    S["labels_dropped_absent_object"] = sum(1 for lb in labels if lb["object"] not in present[lb["case_id"]])
    S["environment"] = json.loads((OUTD / "environment.json").read_text())
    S["run"] = RUN
    if RUN == "v2":
        S.update(gw_extras(sc, gw, adm))
        fa = Counter()
        for r in sc:
            if r["checker"] in ("gwsem", "gwsem_or_nstl38") and r["expected"] == "valid" and r["flagged"]:
                fa[(r["checker"], r["object"], r["detail"])] += 1
        S["gw_false_alarm_objects"] = [{"checker": c, "object": o, "rules": d, "labels": n}
                                       for (c, o, d), n in fa.most_common()]
    (OUTD / "summary.json").write_text(json.dumps(S, indent=1, sort_keys=True, default=list) + "\n")
    for ch in CHECKERS:
        m = S["mutant_overall"][ch]
        print(f"{ch:22s} upstream {S['upstream_faults'][ch]['flagged']}/{S['upstream_faults'][ch]['n']} "
              f"mutants flag {m['flag']} match {m['match']} (adm {m['by_layer']['admission']['flag']}, "
              f"status {m['by_layer']['status']['flag']}) FA {S['false_alarms'][ch]['flagged']}/"
              f"{S['false_alarms'][ch]['n']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
