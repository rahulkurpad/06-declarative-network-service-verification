#!/usr/bin/env python3
"""Compute every reported statistic from results/raw/*.csv and write results/summary/.

The benchmark is a mutation benchmark, so the summaries are counts and rates per operator and per class. Mutants are
deduplicated by document hash before anything is counted (two seeds of one operator can produce the same document),
and the effective n is reported next to the raw n.

Uncertainty is reported by a cluster bootstrap over bases: the 50 generated bases are resampled with replacement and
every mutant of a drawn base travels with it, because mutants of one base share a document. The interval describes
variation across bases drawn from this generator under the author's operators. It does not describe variation across
operators or across real configurations, and it is not computed for the verifier, whose rate is fixed by construction.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from nstl.mutation import OPERATORS  # noqa: E402
from nstl.verifier import EXTENSION_RULES, FAMILIES, RULES, family  # noqa: E402

RAW = ROOT / "results" / "raw"
OUT = ROOT / "results" / "summary"
TOOLS = ["verifier", "simulated_probe", "local_lint", "ref_integrity", "schema_only"]
CLASSES = ["LB", "RT", "TL", "HC", "DP", "PL"]
KINDS = ("single", "pair", "benign", "gap", "clean")
OP_BY_ID = {o.id: o for o in OPERATORS}


def read(path: Path) -> list[dict]:
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def fit(pts: list[tuple[float, float]], tail_from: float) -> dict:
    """Least-squares slope of log10 time on log10 size, over all points and over the largest sizes only."""
    def slope(sel):
        x = np.log10([p[0] for p in sel])
        y = np.log10([p[1] for p in sel])
        res = stats.linregress(x, y)
        return float(res.slope), float(res.rvalue ** 2)
    s_all, r2 = slope(pts)
    tail = [p for p in pts if p[0] >= tail_from]
    s_tail, _ = slope(tail)
    return {"slope": s_all, "r2": r2, "points": len(pts), "slope_tail": s_tail, "tail_from": tail_from}


def per_op_gap(per_op: dict, a: str, b: str) -> float:
    return float(np.mean([v[a] for v in per_op.values()]) - np.mean([v[b] for v in per_op.values()]))


def dedupe(det: list[dict], mut: list[dict]) -> tuple[list[dict], dict]:
    """Keep the first mutant per (kind, document hash). Return the kept detection rows and the counts."""
    seen: set[tuple[str, str]] = set()
    keep: set[str] = set()
    raw, eff = Counter(), Counter()
    per_op_raw, per_op_eff = Counter(), Counter()
    for m in mut:
        raw[m["kind"]] += 1
        per_op_raw[m["op"]] += 1
        key = (m["kind"], m["doc_sha256_16"])
        if key in seen:
            continue
        seen.add(key)
        keep.add(m["mutant_id"])
        eff[m["kind"]] += 1
        per_op_eff[m["op"]] += 1
    rows = [r for r in det if r["mutant_id"] in keep]
    dup_ops = {op: {"raw": per_op_raw[op], "effective": per_op_eff[op]}
               for op in per_op_raw if per_op_raw[op] != per_op_eff[op]}
    return rows, {"raw": dict(raw), "effective": dict(eff), "operators_with_duplicates": dup_ops}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    det_all = read(RAW / "detections.csv")
    mut = read(RAW / "mutants.csv")
    det, dd = dedupe(det_all, mut)
    summary: dict = {"dedupe": dd, "counts": {}}
    by_kind = defaultdict(list)
    for r in det:
        by_kind[(r["kind"], r["tool"])].append(r)
    for kind in KINDS:
        summary["counts"][kind] = len(by_kind[(kind, "verifier")])
    summary["counts"]["single_raw"] = dd["raw"]["single"]
    summary["counts"]["bases"] = len({r["base_id"] for r in det})
    summary["counts"]["operators_fault"] = len({r["op"] for r in det if r["kind"] == "single"})
    summary["counts"]["operators_gap"] = len({r["op"] for r in det if r["kind"] == "gap"})
    summary["counts"]["operators_benign"] = len({r["op"] for r in det if r["kind"] == "benign"})
    summary["counts"]["rules"] = len(RULES)
    summary["counts"]["rules_core"] = len(RULES) - len(EXTENSION_RULES)
    app = Counter(r["op"] for r in by_kind[("single", "verifier")])
    summary["counts"]["operators_single_applied_min"] = min(app.values())
    summary["counts"]["operators_single_applied_max"] = max(app.values())

    # Per operator: counts for every checker on the deduplicated single-fault mutants.
    ops = sorted(app)
    per_op: dict = {}
    for op in ops:
        n = app[op]
        entry = {"cls": OP_BY_ID[op].cls, "n": n}
        for t in TOOLS:
            entry[t] = sum(int(r["detected"]) for r in by_kind[("single", t)] if r["op"] == op) / n
        entry["attr"] = sum(int(r["attributed"]) for r in by_kind[("single", "verifier")] if r["op"] == op) / n
        per_op[op] = entry
    summary["per_operator"] = per_op
    with open(OUT / "per_operator.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["op", "cls", "n_raw", "n_effective"] + [f"rate_{t}" for t in TOOLS] + ["verifier_attributed"])
        for op in ops:
            e = per_op[op]
            w.writerow([op, e["cls"], dd["operators_with_duplicates"].get(op, {}).get("raw", e["n"]), e["n"]]
                       + [f"{e[t]:.4f}" for t in TOOLS] + [f"{e['attr']:.4f}"])

    # Overall single-fault detection: pooled rate and the rate averaged over operators.
    overall = {}
    for t in TOOLS:
        rows = by_kind[("single", t)]
        k = sum(int(r["detected"]) for r in rows)
        rates = [per_op[o][t] for o in ops]
        overall[t] = {"k": k, "n": len(rows), "rate": k / len(rows), "macro_rate": float(np.mean(rates)),
                      "ops_all": sum(1 for x in rates if x == 1.0), "ops_some": sum(1 for x in rates if 0 < x < 1),
                      "ops_none": sum(1 for x in rates if x == 0.0), "n_ops": len(rates)}
    summary["overall_single"] = overall

    # By class: pooled rate, operator-averaged rate, and operator counts.
    by_class: dict = {}
    for t in TOOLS:
        by_class[t] = {}
        for cl in CLASSES:
            rows = [r for r in by_kind[("single", t)] if r["cls"] == cl]
            k = sum(int(r["detected"]) for r in rows)
            cops = [o for o in ops if per_op[o]["cls"] == cl]
            rates = [per_op[o][t] for o in cops]
            by_class[t][cl] = {"k": k, "n": len(rows), "rate": k / len(rows), "macro_rate": float(np.mean(rates)),
                               "ops_all": sum(1 for x in rates if x == 1.0), "ops_some": sum(1 for x in rates if 0 < x < 1),
                               "ops_none": sum(1 for x in rates if x == 0.0), "n_ops": len(cops)}
    summary["by_class"] = by_class

    # Cluster bootstrap over bases for the baselines (pooled rate, operator-mean rate, per-operator rate, paired gaps).
    bases = sorted({r["base_id"] for r in by_kind[("single", "verifier")]})
    bi = {b: i for i, b in enumerate(bases)}
    oi = {o: i for i, o in enumerate(ops)}
    K = {t: np.zeros((len(bases), len(ops))) for t in TOOLS}
    Nn = np.zeros((len(bases), len(ops)))
    for r in by_kind[("single", "verifier")]:
        Nn[bi[r["base_id"]], oi[r["op"]]] += 1
    for t in TOOLS:
        for r in by_kind[("single", t)]:
            K[t][bi[r["base_id"]], oi[r["op"]]] += int(r["detected"])
    rng = np.random.default_rng(20260101)
    B = 4000
    W = np.stack([np.bincount(rng.integers(0, len(bases), len(bases)), minlength=len(bases)) for _ in range(B)])
    n_op = W @ Nn
    n_tot = n_op.sum(axis=1)
    ok = n_op > 0

    def macro(k_op):
        r = np.where(ok, k_op / np.where(ok, n_op, 1), np.nan)
        return np.nanmean(r, axis=1)

    def ci(x):
        lo, hi = np.nanpercentile(x, [2.5, 97.5])
        return [float(lo), float(hi)]

    boot = {"B": B, "n_bases": len(bases), "tools": {}, "paired_macro_gap": {}, "per_operator": {}}
    macros_b, per_op_b = {}, {}
    for t in TOOLS[1:]:
        k_op = W @ K[t]
        macros_b[t] = macro(k_op)
        per_op_b[t] = np.where(ok, k_op / np.where(ok, n_op, 1), np.nan)
        boot["tools"][t] = {"pooled": ci(k_op.sum(axis=1) / n_tot), "macro": ci(macros_b[t])}
        boot["per_operator"][t] = {o: ci(per_op_b[t][:, oi[o]]) for o in ops}
    for a, b in (("simulated_probe", "local_lint"), ("simulated_probe", "ref_integrity"), ("ref_integrity", "local_lint"),
                 ("local_lint", "schema_only")):
        d = macros_b[a] - macros_b[b]
        boot["paired_macro_gap"][f"{a}-{b}"] = {"point": float(per_op_gap(per_op, a, b)), "ci": ci(d),
                                                "share_b_positive": float(np.mean(d > 0))}
    # Second bootstrap, over operators: the operator-mean rate depends on which operators the author wrote.
    rates = {t: np.array([per_op[o][t] for o in ops]) for t in TOOLS[1:]}
    idx = rng.integers(0, len(ops), size=(B, len(ops)))
    boot["macro_over_operators"] = {t: ci(rates[t][idx].mean(axis=1)) for t in TOOLS[1:]}
    boot["paired_over_operators"] = {
        f"{a}-{b}": {"ci": ci((rates[a][idx] - rates[b][idx]).mean(axis=1)),
                     "share_positive": float(np.mean((rates[a][idx] - rates[b][idx]).mean(axis=1) > 0))}
        for a, b in (("simulated_probe", "local_lint"), ("simulated_probe", "ref_integrity"),
                     ("ref_integrity", "local_lint"))}
    # Variation across bases and base size, pooled rate per checker.
    size_of = {r["base_id"]: int(r["size"]) for r in by_kind[("single", "verifier")]}
    spread = {}
    for t in TOOLS[1:]:
        per_base = K[t].sum(axis=1) / Nn.sum(axis=1)
        by_size = {}
        for sz in sorted(set(size_of.values())):
            idx = [bi[b] for b in bases if size_of[b] == sz]
            by_size[str(sz)] = float(K[t][idx].sum() / Nn[idx].sum())
        spread[t] = {"per_base_min": float(per_base.min()), "per_base_max": float(per_base.max()),
                     "per_base_sd": float(per_base.std(ddof=1)), "by_size": by_size}
    boot["spread"] = spread
    summary["bootstrap"] = boot
    with open(OUT / "per_operator_ci.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["op", "cls", "n_effective", "tool", "rate", "ci_low", "ci_high"])
        for o in ops:
            for t in TOOLS[1:]:
                lo, hi = boot["per_operator"][t][o]
                w.writerow([o, per_op[o]["cls"], per_op[o]["n"], t, f"{per_op[o][t]:.4f}", f"{lo:.4f}", f"{hi:.4f}"])

    # Detection by fault kind from data/operator_taxonomy.csv (operator-mean rate over the fault operators).
    tax = {r["operator"]: r for r in read(ROOT / "data" / "operator_taxonomy.csv")}
    kinds: dict = {}
    for o in ops:
        kinds.setdefault(tax[o]["fault_kind"], []).append(o)
    summary["by_fault_kind"] = {
        k: {"n_ops": len(v), **{t: float(np.mean([per_op[o][t] for o in v])) for t in TOOLS}} for k, v in sorted(kinds.items())}
    summary["taxonomy"] = {"operators": len(tax), "without_anchor": sorted(o for o, r in tax.items() if not r["anchors"]),
                           "gap_kinds": sorted({r["fault_kind"] for r in tax.values() if r["role"] == "gap"})}

    # Verifier attribution on single faults.
    ra = by_kind[("single", "verifier")]
    summary["attribution"] = {"k": sum(int(r["attributed"]) for r in ra), "n": len(ra)}

    # Pairs.
    pairs = {}
    for t in TOOLS:
        rows = by_kind[("pair", t)]
        pairs[t] = {"n": len(rows), "detected": sum(int(r["detected"]) for r in rows),
                    "both_attributed": sum(int(r["attributed"]) for r in rows)}
    summary["pairs"] = pairs
    misses_path = OUT / "pair_misses.csv"
    causes = Counter(r["cause"] for r in read(misses_path)) if misses_path.exists() else Counter()
    summary["pair_causes"] = dict(causes)

    # False alarms on clean and benign documents.
    fpr = {}
    for t in TOOLS + ["verifier_core"]:
        rows = by_kind[("clean", t)] + by_kind[("benign", t)]
        fpr[t] = {"k": sum(int(r["detected"]) for r in rows), "n": len(rows),
                  "clean_n": len(by_kind[("clean", t)]), "benign_n": len(by_kind[("benign", t)])}
    summary["false_positives"] = fpr

    # Gap operators, split by kind. verifier_core is the 35-rule core set.
    gap_tools = TOOLS + ["verifier_core"]
    gap_ops = {}
    for op in sorted({r["op"] for r in by_kind[("gap", "verifier")]}):
        n = sum(1 for r in by_kind[("gap", "verifier")] if r["op"] == op)
        e = {"gap_kind": OP_BY_ID[op].gap_kind, "expected": list(OP_BY_ID[op].expected), "n": n}
        for t in gap_tools:
            e[t] = sum(int(r["detected"]) for r in by_kind[("gap", t)] if r["op"] == op)
        e["verifier_attributed"] = sum(int(r["attributed"]) for r in by_kind[("gap", "verifier")] if r["op"] == op)
        gap_ops[op] = e
    summary["gap_ops"] = gap_ops
    gap_kind = {}
    for gk in ("missing-rule", "unspecified-intent"):
        sel = [o for o, e in gap_ops.items() if e["gap_kind"] == gk]
        gap_kind[gk] = {"operators": sel, "n": sum(gap_ops[o]["n"] for o in sel),
                        **{t: sum(gap_ops[o][t] for o in sel) for t in gap_tools}}
    summary["gap_kind"] = gap_kind

    # Discordant counts against the verifier on single faults.
    vmap = {r["mutant_id"]: int(r["detected"]) for r in by_kind[("single", "verifier")]}
    disc = {}
    for t in TOOLS[1:]:
        tm = {r["mutant_id"]: int(r["detected"]) for r in by_kind[("single", t)]}
        disc[t] = {"both": sum(1 for m in vmap if vmap[m] and tm[m]),
                   "verifier_only": sum(1 for m in vmap if vmap[m] and not tm[m]),
                   "baseline_only": sum(1 for m in vmap if not vmap[m] and tm[m]),
                   "neither": sum(1 for m in vmap if not vmap[m] and not tm[m]),
                   "ops_baseline_ahead": sum(1 for o in ops if per_op[o][t] > per_op[o]["verifier"]),
                   "ops_verifier_ahead": sum(1 for o in ops if per_op[o]["verifier"] > per_op[o][t])}
    summary["discordant"] = disc

    # Leave-one-family-out ablation of the verifier on single faults.
    abl = {}
    vrows = by_kind[("single", "verifier")]
    for fam in FAMILIES:
        det_k = 0
        per_cl = {cl: [0, 0] for cl in CLASSES}
        for r in vrows:
            rules = [x for x in r["rules"].split(";") if x]
            hit = any(family(x) != fam for x in rules)
            det_k += hit
            per_cl[r["cls"]][0] += hit
            per_cl[r["cls"]][1] += 1
        abl[fam] = {"detected": det_k, "n": len(vrows), "rate": det_k / len(vrows),
                    "by_class": {cl: v[0] / v[1] for cl, v in per_cl.items()}}
    summary["ablation"] = abl

    # Side findings: single mutants that trigger a rule outside their own family.
    stray = 0
    for r in vrows:
        rules = [x for x in r["rules"].split(";") if x]
        if any(family(x) != r["cls"] and not (r["op"] == "HC-ZERO-THRESHOLD") for x in rules):
            stray += 1
    summary["cross_family_findings"] = {"mutants": stray, "n": len(vrows)}

    # Rule coverage of the benchmark.
    fault_targets = {r for o in OPERATORS if not o.benign and o.cls != "GP" for r in o.expected}
    gap_targets = {r for o in OPERATORS if o.cls == "GP" for r in o.expected}
    fired = {x for r in det if r["tool"] == "verifier" and r["kind"] == "single"
             for x in r["rules"].split(";") if x}
    summary["rule_coverage"] = {
        "targeted_by_fault_operator": sorted(fault_targets),
        "targeted_only_by_gap_operator": sorted(gap_targets - fault_targets),
        "no_operator": sorted(set(RULES) - fault_targets - gap_targets),
        "fired_only_as_side_finding": sorted((fired & set(RULES)) - fault_targets - gap_targets)}

    # Per-document runtime on the benchmark corpus.
    rt = {}
    for t in TOOLS:
        xs = np.array([int(r["runtime_us"]) for r in by_kind[("single", t)]]) / 1000.0
        rt[t] = {"median_ms": float(np.median(xs)), "p95_ms": float(np.percentile(xs, 95))}
    summary["corpus_runtime"] = rt

    # Scaling fits: services at fixed route density, and routes per listener at fixed services.
    sc = read(RAW / "scaling.csv")
    fits, table = {}, []
    for t in sorted({r["tool"] for r in sc}):
        pts = [(int(r["n_services"]), float(r["runtime_ms"])) for r in sc if r["tool"] == t]
        fits[t] = fit(pts, 200)
        for n in sorted({p[0] for p in pts}):
            v = [p[1] for p in pts if p[0] == n]
            table.append({"tool": t, "n_services": n, "median_ms": float(np.median(v)), "min_ms": min(v), "max_ms": max(v)})
    summary["scaling_fits"] = fits
    summary["scaling_clean"] = all(r["clean"] in ("1", "") for r in sc)
    with open(OUT / "scaling_table.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["tool", "n_services", "median_ms", "min_ms", "max_ms"])
        w.writeheader()
        w.writerows(table)

    dn = read(RAW / "density.csv")
    dfits, dtable = {}, []
    for t in sorted({r["tool"] for r in dn}):
        pts = [(int(r["n_routes"]), float(r["runtime_ms"])) for r in dn if r["tool"] == t]
        dfits[t] = fit(pts, 320)
        for n in sorted({p[0] for p in pts}):
            v = [p[1] for p in pts if p[0] == n]
            dtable.append({"tool": t, "n_routes": n, "median_ms": float(np.median(v)), "min_ms": min(v), "max_ms": max(v)})
    summary["density_fits"] = dfits
    summary["density_clean"] = all(r["clean"] == "1" for r in dn)
    with open(OUT / "density_table.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["tool", "n_routes", "median_ms", "min_ms", "max_ms"])
        w.writeheader()
        w.writerows(dtable)

    # Rule-failure check, on every row including duplicates.
    summary["internal_errors"] = sum(1 for r in det_all if "ERR" in r["rules"] or "CRASH" in r["rules"])

    with open(OUT / "summary.json", "w") as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)
        fh.write("\n")
    with open(OUT / "by_class.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["tool", "class", "n_effective", "detected", "pooled_rate", "operator_mean_rate", "ops_all", "ops_some",
                    "ops_none"])
        for t in TOOLS:
            for cl in CLASSES:
                v = by_class[t][cl]
                w.writerow([t, cl, v["n"], v["k"], f"{v['rate']:.4f}", f"{v['macro_rate']:.4f}", v["ops_all"],
                            v["ops_some"], v["ops_none"]])
    print(json.dumps({k: summary[k] for k in ("dedupe", "counts", "overall_single", "discordant", "gap_kind",
                                              "rule_coverage")}, indent=1)[:5000])


if __name__ == "__main__":
    main()
