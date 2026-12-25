#!/usr/bin/env python3
"""Turn results/summary/summary.json into figures, LaTeX tables and number macros for the paper."""
from __future__ import annotations

import csv
import json
import os
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
S = json.loads((ROOT / "results" / "summary" / "summary.json").read_text())
FIG = ROOT / "paper" / "figures"
GEN = ROOT / "paper" / "generated"
FIG.mkdir(parents=True, exist_ok=True)
GEN.mkdir(parents=True, exist_ok=True)

TOOLS = ["verifier", "simulated_probe", "local_lint", "ref_integrity", "schema_only"]
LABEL = {"verifier": "Verifier", "simulated_probe": "Simulated probe", "local_lint": "Local lint",
         "ref_integrity": "Reference check", "schema_only": "Schema only"}
CLASSES = ["LB", "RT", "TL", "HC", "DP", "PL"]
CLASS_NAME = {"LB": "Load balancing", "RT": "Routing", "TL": "TLS", "HC": "Health checks", "DP": "Dependencies",
              "PL": "Policy"}
COLORS = {"verifier": "#1b4f72", "simulated_probe": "#b9770e", "local_lint": "#7d3c98", "ref_integrity": "#1e8449",
          "schema_only": "#7f8c8d"}
HATCH = {"verifier": "", "simulated_probe": "//", "local_lint": "xx", "ref_integrity": "..", "schema_only": "--"}
MARK = {"verifier": "o", "verifier_semantic": "s", "schema_only": "^", "simulated_probe": "D", "local_lint": "v"}
plt.rcParams.update({"font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8, "legend.fontsize": 7,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "pdf.fonttype": 42})


def save(fig, name: str) -> None:
    fig.savefig(FIG / name, metadata={"CreationDate": None, "Creator": None, "Producer": None})
    preview = os.environ.get("FIG_PREVIEW_DIR")
    if preview:
        fig.savefig(Path(preview) / name.replace(".pdf", ".png"), dpi=200)


def pct(x: float, d: int = 1) -> str:
    return f"{100 * x:.{d}f}"


def fig_by_class() -> None:
    fig, ax = plt.subplots(figsize=(3.5, 2.5))
    w = 0.16
    for i, t in enumerate(TOOLS):
        xs = np.arange(len(CLASSES)) + (i - 2) * w
        ys = np.array([S["by_class"][t][c]["macro_rate"] for c in CLASSES]) * 100
        ax.bar(xs, ys, w, color=COLORS[t], label=LABEL[t], hatch=HATCH[t], edgecolor="white", linewidth=0.3)
    ax.set_xticks(range(len(CLASSES)))
    ax.set_xticklabels(CLASSES)
    ax.set_ylabel("Operator-mean detection (%)")
    ax.set_xlabel("Fault class")
    ax.set_ylim(0, 105)
    ax.legend(ncol=3, loc="lower center", bbox_to_anchor=(0.5, 1.0), frameon=False, columnspacing=0.7, handlelength=0.9, fontsize=6)
    fig.tight_layout()
    save(fig, "fig_by_class.pdf")
    plt.close(fig)


def fig_operators() -> None:
    ops = sorted(S["per_operator"], key=lambda o: (CLASSES.index(S["per_operator"][o]["cls"]), o))
    m = np.array([[S["per_operator"][o][t] for o in ops] for t in TOOLS]) * 100
    fig, ax = plt.subplots(figsize=(7.1, 2.35))
    im = ax.imshow(m, aspect="auto", cmap="Blues", vmin=0, vmax=100)
    ax.set_yticks(range(len(TOOLS)))
    ax.set_yticklabels([LABEL[t] for t in TOOLS])
    ax.set_xticks(range(len(ops)))
    ax.set_xticklabels(ops, rotation=90, fontsize=5.5)
    for j, o in enumerate(ops):
        for i in range(len(TOOLS)):
            v = m[i, j]
            ax.text(j, i, f"{v:.0f}", ha="center", va="center", fontsize=4.5, color="white" if v > 55 else "black")
    cb = fig.colorbar(im, ax=ax, fraction=0.012, pad=0.01)
    cb.set_label("Detected (%)", fontsize=6)
    cb.ax.tick_params(labelsize=5)
    fig.tight_layout()
    save(fig, "fig_operators.pdf")
    plt.close(fig)


def fig_overall_ci() -> None:
    b = S["bootstrap"]
    tools = TOOLS[1:]
    fig, ax = plt.subplots(figsize=(3.5, 2.2))
    for i, t in enumerate(tools):
        y = len(tools) - 1 - i
        pr = S["overall_single"][t]["rate"] * 100
        lo, hi = (v * 100 for v in b["tools"][t]["pooled"])
        ax.errorbar(pr, y + 0.15, xerr=[[pr - lo], [hi - pr]], fmt="o", color=COLORS[t], ms=3.5, capsize=2, lw=1)
        mr = S["overall_single"][t]["macro_rate"] * 100
        lo, hi = (v * 100 for v in b["macro_over_operators"][t])
        ax.errorbar(mr, y - 0.15, xerr=[[mr - lo], [hi - mr]], fmt="s", mfc="white", color=COLORS[t], ms=3.5, capsize=2, lw=1)
    ax.set_yticks(range(len(tools)))
    ax.set_yticklabels([LABEL[t] for t in reversed(tools)])
    ax.set_xlim(0, 100)
    ax.set_xlabel("Detected (%)")
    ax.plot([], [], "ko", ms=3.5, label="Pooled, 95% CI over bases")
    ax.plot([], [], "ks", mfc="white", ms=3.5, label="Operator mean, 95% CI over operators")
    ax.legend(frameon=False, fontsize=5.5, loc="lower right")
    ax.grid(axis="x", alpha=0.25, lw=0.4)
    fig.tight_layout()
    save(fig, "fig_overall_ci.pdf")
    plt.close(fig)


def fig_by_kind() -> None:
    kinds = sorted(S["by_fault_kind"])
    fig, ax = plt.subplots(figsize=(3.5, 2.5))
    w = 0.2
    for i, t in enumerate(TOOLS[1:]):
        xs = np.arange(len(kinds)) + (i - 1.5) * w
        ax.bar(xs, [S["by_fault_kind"][k][t] * 100 for k in kinds], w, color=COLORS[t], label=LABEL[t], hatch=HATCH[t],
               edgecolor="white", linewidth=0.3)
    ax.set_xticks(range(len(kinds)))
    ax.set_xticklabels([f"{k.replace('-', chr(10))}\n({S['by_fault_kind'][k]['n_ops']})" for k in kinds], fontsize=5)
    ax.set_ylabel("Operator-mean detection (%)")
    ax.set_ylim(0, 105)
    ax.legend(ncol=2, loc="lower center", bbox_to_anchor=(0.5, 1.0), frameon=False, fontsize=6, columnspacing=0.8)
    fig.tight_layout()
    save(fig, "fig_by_kind.pdf")
    plt.close(fig)


def fig_scaling() -> None:
    rows = list(csv.DictReader(open(ROOT / "results" / "summary" / "scaling_table.csv")))
    fig, ax = plt.subplots(figsize=(3.5, 2.5))
    names = [("verifier", "Verifier (all rules)", COLORS["verifier"], "-"),
             ("verifier_semantic", "Verifier without schema", "#2e86c1", "--"),
             ("schema_only", "Schema only", COLORS["schema_only"], "-"),
             ("simulated_probe", "Simulated probe", COLORS["simulated_probe"], "-"),
             ("local_lint", "Local lint", COLORS["local_lint"], "-")]
    for key, lab, col, ls in names:
        r = [x for x in rows if x["tool"] == key]
        n = np.array([float(x["n_services"]) for x in r])
        ax.plot(n, [float(x["median_ms"]) for x in r], ls, color=col, marker=MARK[key], ms=3, lw=1, label=lab)
        ax.fill_between(n, [float(x["min_ms"]) for x in r], [float(x["max_ms"]) for x in r], color=col, alpha=0.15, lw=0)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Services in the document")
    ax.set_ylabel("Time per document (ms)")
    ax.legend(frameon=False, loc="upper left", fontsize=6)
    ax.grid(alpha=0.25, lw=0.4)
    fig.tight_layout()
    save(fig, "fig_scaling.pdf")
    plt.close(fig)


def fig_density() -> None:
    rows = list(csv.DictReader(open(ROOT / "results" / "summary" / "density_table.csv")))
    fig, ax = plt.subplots(figsize=(3.5, 2.5))
    names = [("verifier_semantic", "Verifier without schema", "#2e86c1", "--"),
             ("schema_only", "Schema only", COLORS["schema_only"], "-"),
             ("simulated_probe", "Simulated probe", COLORS["simulated_probe"], "-"),
             ("local_lint", "Local lint", COLORS["local_lint"], "-")]
    for key, lab, col, ls in names:
        r = [x for x in rows if x["tool"] == key]
        n = np.array([float(x["n_routes"]) for x in r])
        ax.plot(n, [float(x["median_ms"]) for x in r], ls, color=col, marker=MARK[key], ms=3, lw=1, label=lab)
        ax.fill_between(n, [float(x["min_ms"]) for x in r], [float(x["max_ms"]) for x in r], color=col, alpha=0.15, lw=0)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Routes on one listener (12 services)")
    ax.set_ylabel("Time per document (ms)")
    ax.legend(frameon=False, loc="upper left", fontsize=6)
    ax.grid(alpha=0.25, lw=0.4)
    fig.tight_layout()
    save(fig, "fig_density.pdf")
    plt.close(fig)


def fig_ablation() -> None:
    fams = ["SCH", "LB", "RT", "TL", "HC", "DP", "PL"]
    m = np.array([[S["ablation"][f]["by_class"][c] for c in CLASSES] for f in fams]) * 100
    fig, ax = plt.subplots(figsize=(3.5, 2.3))
    im = ax.imshow(m, cmap="Blues", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(CLASSES)))
    ax.set_xticklabels(CLASSES)
    ax.set_yticks(range(len(fams)))
    ax.set_yticklabels([f"without {f}" for f in fams])
    ax.set_xlabel("Injected fault class")
    for i in range(len(fams)):
        for j in range(len(CLASSES)):
            ax.text(j, i, f"{m[i, j]:.0f}", ha="center", va="center", fontsize=6, color="white" if m[i, j] > 55 else "black")
    cb = fig.colorbar(im, ax=ax, fraction=0.05, pad=0.02)
    cb.set_label("Detected (%)", fontsize=6)
    cb.ax.tick_params(labelsize=5)
    fig.tight_layout()
    save(fig, "fig_ablation.pdf")
    plt.close(fig)


def cell(v: float) -> str:
    return f"{v:.2f}" if v < 10 else f"{v:.1f}" if v < 100 else f"{v:.0f}"


def tables() -> None:
    o = S["overall_single"]
    rt = S["corpus_runtime"]
    fp = S["false_positives"]
    lines = ["\\begin{tabular}{lrrrrr}", "\\toprule",
             "Checker & Detected & Rate (\\%) & Operators all/some/none & False alarms & Median ms \\\\", "\\midrule"]
    for t in TOOLS:
        lines.append(f"{LABEL[t]} & {o[t]['k']}/{o[t]['n']} & {pct(o[t]['rate'])} & "
                     f"{o[t]['ops_all']}/{o[t]['ops_some']}/{o[t]['ops_none']} & "
                     f"{fp[t]['k']}/{fp[t]['n']} & {rt[t]['median_ms']:.2f} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_overall.tex").write_text("\n".join(lines) + "\n")

    lines = ["\\begin{tabular}{l" + "r" * len(CLASSES) + "}", "\\toprule",
             "Checker & " + " & ".join(CLASSES) + " \\\\", "\\midrule"]
    ops_line = " & ".join(str(S["by_class"]["verifier"][c]["n_ops"]) for c in CLASSES)
    lines.append(f"Operators in class & {ops_line} \\\\")
    for t in TOOLS:
        lines.append(LABEL[t] + " & " + " & ".join(
            f"{pct(S['by_class'][t][c]['macro_rate'], 0)} ({S['by_class'][t][c]['ops_all']})" for c in CLASSES) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_class.tex").write_text("\n".join(lines) + "\n")

    d = S["discordant"]
    lines = ["\\begin{tabular}{lrrrr}", "\\toprule",
             "Baseline & Both & Verifier only & Baseline only & Operators with lower rate \\\\", "\\midrule"]
    for t in TOOLS[1:]:
        m = d[t]
        lines.append(f"{LABEL[t]} & {m['both']} & {m['verifier_only']} & {m['baseline_only']} & "
                     f"{m['ops_verifier_ahead']} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_discordant.tex").write_text("\n".join(lines) + "\n")

    g = S["gap_ops"]
    lines = ["\\begin{tabular}{llrrrrrrr}", "\\toprule",
             "Operator & Kind & $n$ & 35 rules & 38 rules & Probe & Lint & Ref. & Schema \\\\", "\\midrule"]
    for gk, short in (("missing-rule", "missing rule"), ("unspecified-intent", "unspecified intent")):
        for op, e in g.items():
            if e["gap_kind"] != gk:
                continue
            lines.append(f"\\code{{{op}}} & {short} & {e['n']} & {e['verifier_core']} & {e['verifier']} & "
                         f"{e['simulated_probe']} & {e['local_lint']} & {e['ref_integrity']} & {e['schema_only']} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_gap.tex").write_text("\n".join(lines) + "\n")

    rows = list(csv.DictReader(open(ROOT / "results" / "summary" / "scaling_table.csv")))
    cols = ["verifier", "verifier_semantic", "schema_only", "simulated_probe", "local_lint"]
    heads = ["Verifier", "No schema", "Schema", "Probe", "Lint"]
    ns = sorted({int(r["n_services"]) for r in rows if r["tool"] == "verifier"})
    lines = ["\\begin{tabular}{r" + "r" * len(cols) + "}", "\\toprule", "Services & " + " & ".join(heads) + " \\\\", "\\midrule"]
    for n in ns:
        vals = [cell(next(float(r["median_ms"]) for r in rows if r["tool"] == c and int(r["n_services"]) == n)) for c in cols]
        lines.append(f"{n} & " + " & ".join(vals) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_scaling.tex").write_text("\n".join(lines) + "\n")

    rows = list(csv.DictReader(open(ROOT / "results" / "summary" / "density_table.csv")))
    cols = ["verifier_semantic", "schema_only", "simulated_probe", "local_lint"]
    heads = ["No schema", "Schema", "Probe", "Lint"]
    ns = sorted({int(r["n_routes"]) for r in rows if r["tool"] == "verifier_semantic"})
    lines = ["\\begin{tabular}{r" + "r" * len(cols) + "}", "\\toprule", "Routes & " + " & ".join(heads) + " \\\\", "\\midrule"]
    for n in ns:
        vals = [cell(next(float(r["median_ms"]) for r in rows if r["tool"] == c and int(r["n_routes"]) == n)) for c in cols]
        lines.append(f"{n} & " + " & ".join(vals) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_density.tex").write_text("\n".join(lines) + "\n")

    b = S["bootstrap"]
    lines = ["\\begin{tabular}{lrcrc}", "\\toprule",
             "Checker & Pooled (\\%) & 95\\% CI, bases & Op. mean (\\%) & 95\\% CI, operators \\\\", "\\midrule"]
    for t in TOOLS[1:]:
        p, m = b["tools"][t]["pooled"], b["macro_over_operators"][t]
        lines.append(f"{LABEL[t]} & {pct(o[t]['rate'])} & [{pct(p[0])}, {pct(p[1])}] & {pct(o[t]['macro_rate'])} & "
                     f"[{pct(m[0])}, {pct(m[1])}] \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_ci.tex").write_text("\n".join(lines) + "\n")

    lines = ["\\begin{tabular}{lrrrrr}", "\\toprule", "Fault kind & Ops & Probe & Lint & Ref. & Schema \\\\", "\\midrule"]
    for k, v in sorted(S["by_fault_kind"].items()):
        lines.append(f"{k.replace('-', ' ')} & {v['n_ops']} & " + " & ".join(pct(v[t], 0) for t in TOOLS[1:]) + " \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_taxonomy.tex").write_text("\n".join(lines) + "\n")

    iv = json.loads((ROOT / "results" / "summary" / "independent_validation.json").read_text())
    s4 = iv["S4_corpus"]
    rows_iv = [("Match algebra vs. enumerated requests", iv["S1_match_algebra"]["pairs"], iv["S1_match_algebra"]["disagreements"]),
               ("Policy decision vs. linear scan", iv["S2_policy_decision"]["cases"], iv["S2_policy_decision"]["disagreements"]),
               ("Host-name match vs. OpenSSL", iv["S3_openssl_hostname"]["cases"], iv["S3_openssl_hostname"]["disagreements"]),
               ("DP001 vs. NetworkX", s4["DP001_vs_networkx"]["docs"], s4["DP001_vs_networkx"]["disagree"]),
               ("RT001 vs. brute-force dead routes", s4["RT001_vs_bruteforce"]["listeners"],
                s4["RT001_vs_bruteforce"]["oracle_extra"] + s4["RT001_vs_bruteforce"]["verifier_extra"]),
               ("DP004 vs. linear-scan policy", s4["policy_vs_linear_scan"]["docs"], s4["policy_vs_linear_scan"]["dp004_disagree"]),
               ("PL004 vs. linear-scan policy", s4["policy_vs_linear_scan"]["docs"], s4["policy_vs_linear_scan"]["pl004_disagree"])]
    lines = ["\\begin{tabular}{lrr}", "\\toprule", "Comparison & Cases & Disagreements \\\\", "\\midrule"]
    for name, n, k in rows_iv:
        lines.append(f"{name} & {n} & {k} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_indep.tex").write_text("\n".join(lines) + "\n")

    ab = S["ablation"]
    lines = ["\\begin{tabular}{lrr}", "\\toprule", "Family removed & Detected (\\%) & Drop (pp) \\\\", "\\midrule"]
    for f in ["SCH", "LB", "RT", "TL", "HC", "DP", "PL"]:
        lines.append(f"{f} & {pct(ab[f]['rate'])} & {pct(1 - ab[f]['rate'])} \\\\")
    lines += ["\\bottomrule", "\\end{tabular}"]
    (GEN / "tab_ablation.tex").write_text("\n".join(lines) + "\n")


def ids(rules: list[str]) -> str:
    return ", ".join(rules) if rules else "none"


def numbers() -> None:
    c = S["counts"]
    o = S["overall_single"]
    fit = S["scaling_fits"]
    dfit = S["density_fits"]
    rows = list(csv.DictReader(open(ROOT / "results" / "summary" / "scaling_table.csv")))
    big = max(int(r["n_services"]) for r in rows if r["tool"] == "verifier")
    at = {r["tool"]: float(r["median_ms"]) for r in rows if int(r["n_services"]) == big and not r["tool"].startswith("template")}
    drows = list(csv.DictReader(open(ROOT / "results" / "summary" / "density_table.csv")))
    dbig = max(int(r["n_routes"]) for r in drows)
    dat = {r["tool"]: float(r["median_ms"]) for r in drows if int(r["n_routes"]) == dbig}
    pairs = S["pairs"]
    gk = S["gap_kind"]
    dd = S["dedupe"]
    rc = S["rule_coverage"]
    d = S["discordant"]
    fp = S["false_positives"]
    macros = {
        "NBases": c["bases"], "NSingle": c["single"], "NSingleRaw": dd["raw"]["single"],
        "NSingleDup": dd["raw"]["single"] - c["single"],
        "NPair": c["pair"], "NPairRaw": dd["raw"]["pair"], "NBenign": c["benign"], "NBenignRaw": dd["raw"]["benign"],
        "NGap": c["gap"], "NGapRaw": dd["raw"]["gap"], "NClean": c["clean"],
        "NFaultOps": c["operators_fault"], "NGapOps": c["operators_gap"], "NBenignOps": c["operators_benign"],
        "NRules": c["rules"], "NRulesCore": c["rules_core"], "NRulesAdded": c["rules"] - c["rules_core"],
        "MinApplied": c["operators_single_applied_min"], "MaxApplied": c["operators_single_applied_max"],
        "VerRate": pct(o["verifier"]["rate"]),
        "ProbeRate": pct(o["simulated_probe"]["rate"]), "LintRate": pct(o["local_lint"]["rate"]),
        "RefRate": pct(o["ref_integrity"]["rate"]), "SchRate": pct(o["schema_only"]["rate"]),
        "ProbeMacro": pct(o["simulated_probe"]["macro_rate"]), "LintMacro": pct(o["local_lint"]["macro_rate"]),
        "RefMacro": pct(o["ref_integrity"]["macro_rate"]), "SchMacro": pct(o["schema_only"]["macro_rate"]),
        "ProbeOpsAll": o["simulated_probe"]["ops_all"], "ProbeOpsSome": o["simulated_probe"]["ops_some"],
        "ProbeOpsNone": o["simulated_probe"]["ops_none"],
        "LintOpsAll": o["local_lint"]["ops_all"], "RefOpsAll": o["ref_integrity"]["ops_all"],
        "SchOpsAll": o["schema_only"]["ops_all"], "SchOpsNone": o["schema_only"]["ops_none"],
        "LintOpsNone": o["local_lint"]["ops_none"], "RefOpsNone": o["ref_integrity"]["ops_none"],
        "AttrK": S["attribution"]["k"], "AttrN": S["attribution"]["n"],
        "PairVerDet": pairs["verifier"]["detected"], "PairVerBoth": pairs["verifier"]["both_attributed"],
        "PairMiss": pairs["verifier"]["n"] - pairs["verifier"]["both_attributed"],
        "PairProbe": pct(pairs["simulated_probe"]["detected"] / pairs["simulated_probe"]["n"]),
        "PairLint": pct(pairs["local_lint"]["detected"] / pairs["local_lint"]["n"]),
        "PairRef": pct(pairs["ref_integrity"]["detected"] / pairs["ref_integrity"]["n"]),
        "PairSch": pct(pairs["schema_only"]["detected"] / pairs["schema_only"]["n"]),
        "FPN": fp["verifier"]["n"], "FPK": fp["verifier"]["k"],
        "FPKAll": sum(fp[t]["k"] for t in fp),
        "GapMRN": gk["missing-rule"]["n"], "GapUIN": gk["unspecified-intent"]["n"],
        "GapMRCore": gk["missing-rule"]["verifier_core"], "GapMRExt": gk["missing-rule"]["verifier"],
        "GapUIExt": gk["unspecified-intent"]["verifier"], "GapUICore": gk["unspecified-intent"]["verifier_core"],
        "GapMROps": len(gk["missing-rule"]["operators"]), "GapUIOps": len(gk["unspecified-intent"]["operators"]),
        "GapBaseHits": sum(gk[k][t] for k in gk for t in TOOLS[1:]),
        "GapProbeHits": sum(gk[k]["simulated_probe"] for k in gk),
        "CrossFam": S["cross_family_findings"]["mutants"],
        "AblSchDrop": pct(1 - S["ablation"]["SCH"]["rate"]), "AblTlDrop": pct(1 - S["ablation"]["TL"]["rate"]),
        "AblRtDrop": pct(1 - S["ablation"]["RT"]["rate"]), "AblPlDrop": pct(1 - S["ablation"]["PL"]["rate"]),
        "AblPlRate": pct(S["ablation"]["PL"]["by_class"]["PL"]), "AblHcRate": pct(S["ablation"]["HC"]["by_class"]["HC"]),
        "SlopeVer": f"{fit['verifier']['slope']:.2f}", "SlopeVerTail": f"{fit['verifier']['slope_tail']:.2f}",
        "SlopeSem": f"{fit['verifier_semantic']['slope']:.2f}", "SlopeSemTail": f"{fit['verifier_semantic']['slope_tail']:.2f}",
        "SlopeProbe": f"{fit['simulated_probe']['slope']:.2f}", "SlopeProbeTail": f"{fit['simulated_probe']['slope_tail']:.2f}",
        "SlopeSchema": f"{fit['schema_only']['slope']:.2f}",
        "DensSlopeSem": f"{dfit['verifier_semantic']['slope']:.2f}",
        "DensSlopeSemTail": f"{dfit['verifier_semantic']['slope_tail']:.2f}",
        "DensSlopeProbe": f"{dfit['simulated_probe']['slope']:.2f}",
        "DensSlopeProbeTail": f"{dfit['simulated_probe']['slope_tail']:.2f}",
        "DensSlopeSchema": f"{dfit['schema_only']['slope']:.2f}", "DensSlopeLint": f"{dfit['local_lint']['slope']:.2f}",
        "DensBigN": dbig, "DensSemMs": cell(dat["verifier_semantic"]), "DensProbeMs": cell(dat["simulated_probe"]),
        "DensSchemaMs": cell(dat["schema_only"]),
        "BigN": big, "BigVerMs": f"{at['verifier']:.0f}", "BigSemMs": f"{at['verifier_semantic']:.1f}",
        "BigSchemaMs": f"{at['schema_only']:.0f}", "BigProbeMs": f"{at['simulated_probe']:.1f}",
        "BigLintMs": f"{at['local_lint']:.2f}",
        "CorpusVerMs": f"{S['corpus_runtime']['verifier']['median_ms']:.1f}",
        "McProbeOnly": d["simulated_probe"]["verifier_only"], "McProbeBase": d["simulated_probe"]["baseline_only"],
        "McProbeBoth": d["simulated_probe"]["both"], "McProbeNeither": d["simulated_probe"]["neither"],
        "McProbeOpsBehind": d["simulated_probe"]["ops_verifier_ahead"],
        "McLintOnly": d["local_lint"]["verifier_only"], "McLintBase": d["local_lint"]["baseline_only"],
        "McRefOnly": d["ref_integrity"]["verifier_only"], "McRefBase": d["ref_integrity"]["baseline_only"],
        "McSchOnly": d["schema_only"]["verifier_only"], "McSchBase": d["schema_only"]["baseline_only"],
        "RulesNoOperator": ids(rc["no_operator"]), "NRulesNoOperator": len(rc["no_operator"]),
        "RulesGapOnly": ids(rc["targeted_only_by_gap_operator"]),
        "NRulesFaultTargeted": len(rc["targeted_by_fault_operator"]),
        "PairMoot": S["pair_causes"].get("first_fault_moot", 0), "PairEmpty": S["pair_causes"].get("masked_by_empty_pool", 0),
        "PairAbsent": S["pair_causes"].get("second_fault_absent", 0), "PairOther": S["pair_causes"].get("other", 0),
    }
    iv = json.loads((ROOT / "results" / "summary" / "independent_validation.json").read_text())
    bt, g = S["bootstrap"], S["bootstrap"]["paired_over_operators"]
    macros.update({
        "IvPairs": iv["S1_match_algebra"]["pairs"], "IvPolicy": iv["S2_policy_decision"]["cases"],
        "IvSSL": iv["S3_openssl_hostname"]["cases"], "IvDocs": iv["S4_corpus"]["documents"],
        "IvListeners": iv["S4_corpus"]["RT001_vs_bruteforce"]["listeners"],
        "IvOpenSSL": iv["S3_openssl_hostname"]["openssl_version"].replace("OpenSSL ", "").split(" ")[0],
        "BootB": bt["B"], "ProbeLintGapLo": pct(g["simulated_probe-local_lint"]["ci"][0]),
        "ProbeLintGapHi": pct(g["simulated_probe-local_lint"]["ci"][1]),
        "ProbeRefGapLo": pct(g["simulated_probe-ref_integrity"]["ci"][0]),
        "ProbeRefGapHi": pct(g["simulated_probe-ref_integrity"]["ci"][1]),
        "RefLintGapLo": pct(g["ref_integrity-local_lint"]["ci"][0]).replace("-", "$-$"),
        "RefLintGapHi": pct(g["ref_integrity-local_lint"]["ci"][1]),
        "ProbeBaseLo": pct(bt["tools"]["simulated_probe"]["pooled"][0]), "ProbeBaseHi": pct(bt["tools"]["simulated_probe"]["pooled"][1]),
        "ProbeBaseSd": pct(bt["spread"]["simulated_probe"]["per_base_sd"]),
        "ProbeBaseMin": pct(bt["spread"]["simulated_probe"]["per_base_min"]),
        "ProbeBaseMax": pct(bt["spread"]["simulated_probe"]["per_base_max"]),
        "ProbeMacroLo": pct(bt["macro_over_operators"]["simulated_probe"][0]),
        "ProbeMacroHi": pct(bt["macro_over_operators"]["simulated_probe"][1]),
        "ProbeSecWeak": pct(S["by_fault_kind"]["security-weakening"]["simulated_probe"], 0),
        "ProbePrec": pct(S["by_fault_kind"]["precedence-conflict"]["simulated_probe"], 0),
        "NTaxOps": S["taxonomy"]["operators"], "NTaxNoAnchor": len(S["taxonomy"]["without_anchor"]),
    })
    lines = ["% Generated by scripts/make_report.py from results/summary/summary.json. Do not edit."]
    for k, v in macros.items():
        lines.append(f"\\newcommand{{\\{k}}}{{{v}}}")
    (GEN / "numbers.tex").write_text("\n".join(lines) + "\n")


def main() -> None:
    fig_overall_ci()
    fig_by_kind()
    fig_operators()
    fig_scaling()
    fig_density()
    fig_ablation()
    tables()
    numbers()
    print("report written")


if __name__ == "__main__":
    main()
