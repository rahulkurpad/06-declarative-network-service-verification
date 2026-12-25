#!/usr/bin/env python3
"""Write the LaTeX tables and number macros of the independent Gateway API evaluation from its summary.json."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
S = json.loads((ROOT / "results" / "independent" / "summary.json").read_text())
CS = json.loads((ROOT / "data" / "independent" / "corpus_stats.json").read_text())
GEN = ROOT / "paper" / "generated"
LABEL = {"nstl38": "NSTL, 38 rules", "nstl35": "NSTL, 35 core rules", "nstl_schema": "NSTL schema (SCH001)",
         "nstl_semantic": "NSTL cross-resource rules", "translator": "Translator reference resolution",
         "admission": "API server admission", "admission_or_nstl38": "Admission, then NSTL",
         "egctl": "Envoy Gateway egctl"}
ORDER = ["nstl_schema", "nstl_semantic", "nstl35", "nstl38", "translator", "admission", "admission_or_nstl38", "egctl"]


def pct(x, d=1):
    return "--" if x is None else f"{100 * x:.{d}f}"


def tex(s: str) -> str:
    return s.replace("_", r"\_").replace("%", r"\%").replace("&", r"\&")


def summary_table() -> str:
    lines = [r"\begin{tabular}{@{}lrrrrrr@{}}", r"\toprule",
             r"Checker & Upstream & Mutants (\%) & Adm. & Status & Matched & False \\",
             r" & faults & [95\% CI] & (\%) & (\%) & (\%) & alarms \\", r"\midrule"]
    for ch in ORDER:
        u, m, fa = S["upstream_faults"][ch], S["mutant_overall"][ch], S["false_alarms"][ch]
        ci = m["ci_bases"]
        lines.append(f"{LABEL[ch]} & {u['flagged']}/{u['n']} & {pct(m['flag'])} [{pct(ci[0])}--{pct(ci[1])}] & "
                     f"{pct(m['by_layer']['admission']['flag'])} & {pct(m['by_layer']['status']['flag'])} & "
                     f"{pct(m['match'])} & {fa['flagged']}/{fa['n']} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def operator_table() -> str:
    cols = ["nstl_schema", "nstl_semantic", "nstl38", "translator", "admission", "egctl"]
    lines = [r"\begin{tabular}{@{}llrlrrrrrr@{}}", r"\toprule",
             r"Operator & Layer & $n$ & NSTL rules for the reason & Schema & Cross-res. & NSTL 38 & Transl. & "
             r"Admission & egctl \\", r"\midrule"]
    for op, v in sorted(S["per_operator"].items(), key=lambda kv: (kv[1]["layer"], kv[0])):
        rules = ", ".join(v["nstl_rules_mapped"]) or "none"
        cells = [pct(v[c]["flag"], 0) if v[c]["n"] else "n/e" for c in cols]
        lines.append(f"\\code{{{tex(op[3:])}}} & {v['layer']} & {v['n']} & {rules} & " + " & ".join(cells) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def upstream_table() -> str:
    cols = ["nstl38", "translator", "admission", "egctl"]
    by = {}
    for c in S["upstream_cases"]:
        k = c["reason"]
        d = by.setdefault(k, {"n": 0, **{x: [0, 0] for x in cols}})
        d["n"] += 1
        for x in cols:
            if c[x] is not None:
                d[x][0] += c[x]
                d[x][1] += 1
    lines = [r"\begin{tabular}{@{}lrrrrr@{}}", r"\toprule",
             r"Upstream reason & Objects & NSTL 38 & Transl. & Admission & egctl \\", r"\midrule"]
    for k, d in sorted(by.items()):
        name = k.replace("RouteReason", "Route: ").replace("ListenerReason", "Listener: ")
        name = name.replace("RouteResolvedRefsFalse(any reason)", "Route: ResolvedRefs, any") \
            .replace("ListenerResolvedRefsFalse(any reason)", "Listener: ResolvedRefs, any")
        cells = [f"{d[x][0]}/{d[x][1]}" if d[x][1] else "n/e" for x in cols]
        lines.append(f"{tex(name)} & {d['n']} & " + " & ".join(cells) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def macros() -> str:
    m = S["mutant_overall"]
    u = S["upstream_faults"]
    fa = S["false_alarms"]
    rc = S["rule_coverage"]
    env = S["environment"]
    cnt = CS["by_source"]
    fad = fa["nstl38"]["details"]
    nm = {
        "IndCases": CS["cases"], "IndUpNeg": cnt["upstream-negative"], "IndUpPos": cnt["upstream-positive"],
        "IndUpFaults": u["nstl38"]["n"], "IndMutants": cnt["spec-mutant"], "IndBenign": cnt["benign-mutant"],
        "IndOps": len(S["per_operator"]), "IndOpsAdm": sum(1 for v in S["per_operator"].values()
                                                           if v["layer"] == "admission"),
        "IndOpsStatus": sum(1 for v in S["per_operator"].values() if v["layer"] == "status"),
        "IndDupDropped": CS["duplicates_dropped"], "IndValid": fa["nstl38"]["n"],
        "IndLabelsDropped": S["labels_dropped_absent_object"], "IndUpFiles": 123,
        "IndUpNstl": u["nstl38"]["flagged"], "IndUpNstlCore": u["nstl35"]["flagged"],
        "IndUpNstlDep": u["nstl38"]["translator_dependent"],
        "IndUpNstlDepRel": u["nstl38"]["dependent_relevant"], "IndUpTr": u["translator"]["flagged"],
        "IndUpAdm": u["admission"]["flagged"], "IndUpEg": u["egctl"]["flagged"], "IndUpEgN": u["egctl"]["n"],
        "IndMutNstl": pct(m["nstl38"]["flag"]), "IndMutNstlLo": pct(m["nstl38"]["ci_bases"][0]),
        "IndMutNstlHi": pct(m["nstl38"]["ci_bases"][1]), "IndMutNstlCore": pct(m["nstl35"]["flag"]),
        "IndMutNstlMatch": pct(m["nstl38"]["match"]), "IndMutSch": pct(m["nstl_schema"]["flag"]),
        "IndMutSem": pct(m["nstl_semantic"]["flag"]), "IndMutAdm": pct(m["admission"]["flag"]),
        "IndMutComb": pct(m["admission_or_nstl38"]["flag"]), "IndMutEg": pct(m["egctl"]["flag"]),
        "IndMutEgN": m["egctl"]["n"], "IndMutTr": pct(m["translator"]["flag"]),
        "IndStatNstl": pct(m["nstl38"]["by_layer"]["status"]["flag"]),
        "IndStatSem": pct(m["nstl_semantic"]["by_layer"]["status"]["flag"]),
        "IndStatAdm": pct(m["admission"]["by_layer"]["status"]["flag"]),
        "IndStatComb": pct(m["admission_or_nstl38"]["by_layer"]["status"]["flag"]),
        "IndStatEg": pct(m["egctl"]["by_layer"]["status"]["flag"]),
        "IndAdmNstl": pct(m["nstl38"]["by_layer"]["admission"]["flag"]),
        "IndAdmSch": pct(m["nstl_schema"]["by_layer"]["admission"]["flag"]),
        "IndAdmAdm": pct(m["admission"]["by_layer"]["admission"]["flag"]),
        "IndStatOpsNoneNstl": m["nstl38"]["by_layer"]["status"]["ops_none"],
        "IndStatOps": m["nstl38"]["by_layer"]["status"]["ops"],
        "IndAdmOpsNoneNstl": m["nstl38"]["by_layer"]["admission"]["ops_none"],
        "IndMutDep": m["nstl38"]["dep"], "IndMutDepRel": m["nstl38"]["dep_relevant"], "IndMutNstlN": m["nstl38"]["n"],
        "IndMutNstlFlagN": round(m["nstl38"]["flag"] * m["nstl38"]["n"]),
        "IndFANstl": fa["nstl38"]["flagged"], "IndFANstlCore": fa["nstl35"]["flagged"],
        "IndFAEg": fa["egctl"]["flagged"], "IndFAEgN": fa["egctl"]["n"], "IndFAAdm": fa["admission"]["flagged"],
        "IndFALBSeven": fad.get("LB007", 0), "IndFARTSeven": fad.get("RT007", 0),
        "IndFARTEight": fad.get("RT008", 0),
        "IndRulesFired": len(rc["fired_anywhere"]), "IndRulesNever": len(rc["never_fired"]),
        "IndRulesMasked": len(rc["masked"]), "IndEgErr": S["egctl_error_cases"],
        "IndKube": env["kube_server"], "IndEtcd": env["etcd"].split()[-1], "IndEgctl": env["egctl"],
        "IndAdmObjects": env["admission_objects"], "IndCel": env["cel_messages"],
    }
    return "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in nm.items())


def main() -> None:
    GEN.mkdir(parents=True, exist_ok=True)
    (GEN / "tab_ind_summary.tex").write_text(summary_table())
    (GEN / "tab_ind_operators.tex").write_text(operator_table())
    (GEN / "tab_ind_upstream.tex").write_text(upstream_table())
    (GEN / "numbers_independent.tex").write_text(macros())
    print("independent report written")


if __name__ == "__main__":
    main()
