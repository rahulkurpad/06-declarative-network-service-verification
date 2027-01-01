#!/usr/bin/env python3
"""Write the LaTeX tables and number macros of the independent Gateway API evaluation.

Reads results/independent/v1/summary.json (the frozen run, "before"), results/independent/v2/summary.json (revision
2, "after"), results/independent/v2/heldout/summary.json and results/independent/v2/scaling.csv. Macros without a
suffix are revision 2; the suffix `Before` marks the frozen run.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from gwsem.cel import coverage  # noqa: E402
from gwsem.model import RULES as GW_RULES  # noqa: E402

RES = ROOT / "results" / "independent"
S = json.loads((RES / "v2" / "summary.json").read_text())
S1 = json.loads((RES / "v1" / "summary.json").read_text())
HO = json.loads((RES / "v2" / "heldout" / "summary.json").read_text())
SCALE = list(csv.DictReader(open(RES / "v2" / "scaling.csv")))
CS = json.loads((ROOT / "data" / "independent" / "corpus_stats.json").read_text())
GEN = ROOT / "paper" / "generated"
LABEL = {"nstl38": "NSTL, 38 rules", "nstl35": "NSTL, 35 core rules", "nstl_schema": "NSTL schema (SCH001)",
         "nstl_semantic": "NSTL cross-resource rules", "translator": "Translator reference resolution",
         "admission": "API server admission", "admission_or_nstl38": "Admission, then NSTL",
         "egctl": "Envoy Gateway egctl", "gw_schema": "Layered: schema", "gw_admission": "Layered: admission (CEL)",
         "gw_refs": "Layered: references", "gw_semantic": "Layered: cross-resource", "gwsem": "Layered, all four",
         "gwsem_or_nstl38": "Layered, then NSTL"}
ORDER = ["nstl_schema", "nstl_semantic", "nstl35", "nstl38", "translator", "admission", "admission_or_nstl38", "egctl",
         "gw_schema", "gw_admission", "gw_refs", "gw_semantic", "gwsem", "gwsem_or_nstl38"]
BOTH = ["nstl38", "nstl35", "nstl_semantic", "translator", "admission_or_nstl38"]


def pct(x, d=1):
    return "--" if x is None else f"{100 * x:.{d}f}"


def tex(s: str) -> str:
    return s.replace("_", r"\_").replace("%", r"\%").replace("&", r"\&")


def summary_table() -> str:
    lines = [r"\begin{tabular}{@{}lrrrrrr@{}}", r"\toprule",
             r"Checker & Upstream & Mutants (\%) & Adm. & Status & Matched & False \\",
             r" & faults & [95\% CI] & (\%) & (\%) & (\%) & alarms \\", r"\midrule"]
    for ch in ORDER:
        if ch == "gw_schema":
            lines.append(r"\midrule")
        u, m, fa = S["upstream_faults"][ch], S["mutant_overall"][ch], S["false_alarms"][ch]
        ci = m["ci_bases"]
        lines.append(f"{LABEL[ch]} & {u['flagged']}/{u['n']} & {pct(m['flag'])} [{pct(ci[0])}--{pct(ci[1])}] & "
                     f"{pct(m['by_layer']['admission']['flag'])} & {pct(m['by_layer']['status']['flag'])} & "
                     f"{pct(m['match'])} & {fa['flagged']}/{fa['n']} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def before_after_table() -> str:
    lines = [r"\begin{tabular}{@{}lrrrrrrrr@{}}", r"\toprule",
             r" & \multicolumn{2}{c}{Upstream faults} & \multicolumn{2}{c}{Mutants flagged (\%)} & "
             r"\multicolumn{2}{c}{Matched (\%)} & \multicolumn{2}{c}{False alarms} \\",
             r"\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}\cmidrule(lr){8-9}",
             r"Checker & R1 & R2 & R1 & R2 & R1 & R2 & R1 & R2 \\", r"\midrule"]
    for ch in BOTH + ["gwsem", "gwsem_or_nstl38"]:
        a = S1 if ch in S1["checkers"] else None
        cells = []
        for get in (lambda X: f"{X['upstream_faults'][ch]['flagged']}/{X['upstream_faults'][ch]['n']}",
                    lambda X: pct(X["mutant_overall"][ch]["flag"]), lambda X: pct(X["mutant_overall"][ch]["match"]),
                    lambda X: f"{X['false_alarms'][ch]['flagged']}/{X['false_alarms'][ch]['n']}"):
            cells += [get(a) if a else "--", get(S)]
        lines.append(f"{LABEL[ch]} & " + " & ".join(cells) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def operator_table() -> str:
    lines = [r"\begin{tabular}{@{}llrlrrrrrr@{}}", r"\toprule",
             r"Operator & Layer & $n$ & NSTL rules (R2 map) & NSTL R1 & NSTL R2 & Layered & Layered rule & "
             r"Admission & egctl \\", r"\midrule"]
    for op, v in sorted(S["per_operator"].items(), key=lambda kv: (kv[1]["layer"], kv[0])):
        rules = ", ".join(v["nstl_rules_mapped"]) or "none"
        v1 = S1["per_operator"][op]["nstl38"]
        caught = sorted({r["detail"] for r in SC if r["op"] == op and r["checker"] == "gwsem" and r["matched"] == "1"})
        rid = ", ".join(sorted({x for d in caught for x in d.split("|") if x})) or "--"
        cells = [pct(v1["flag"], 0), pct(v["nstl38"]["flag"], 0), pct(v["gwsem"]["flag"], 0), rid,
                 pct(v["admission"]["flag"], 0), pct(v["egctl"]["flag"], 0) if v["egctl"]["n"] else "n/e"]
        lines.append(f"\\code{{{tex(op[3:])}}} & {v['layer']} & {v['n']} & {rules} & " + " & ".join(cells) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def upstream_table() -> str:
    cols = ["nstl38", "gwsem", "translator", "admission", "egctl"]
    by = {}
    before = {(c["object"], c["reason"]): c for c in S1["upstream_cases"]}
    for c in S["upstream_cases"]:
        d = by.setdefault(c["reason"], {"n": 0, "nstl_before": [0, 0], **{x: [0, 0] for x in cols}})
        d["n"] += 1
        b = before[(c["object"], c["reason"])]["nstl38"]
        d["nstl_before"][0] += b
        d["nstl_before"][1] += 1
        for x in cols:
            if c[x] is not None:
                d[x][0] += c[x]
                d[x][1] += 1
    lines = [r"\begin{tabular}{@{}lrrrrrrr@{}}", r"\toprule",
             r"Upstream reason & Objects & NSTL R1 & NSTL R2 & Layered & Transl. & Admission & egctl \\",
             r"\midrule"]
    for k, d in sorted(by.items()):
        name = k.replace("RouteReason", "Route: ").replace("ListenerReason", "Listener: ")
        name = name.replace("RouteResolvedRefsFalse(any reason)", "Route: ResolvedRefs, any") \
            .replace("ListenerResolvedRefsFalse(any reason)", "Listener: ResolvedRefs, any")
        cells = [f"{d['nstl_before'][0]}/{d['nstl_before'][1]}"] + \
                [f"{d[x][0]}/{d[x][1]}" if d[x][1] else "n/e" for x in cols]
        lines.append(f"{tex(name)} & {d['n']} & " + " & ".join(cells) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def gw_rules_table() -> str:
    cov = S["gw_rule_coverage"]
    lines = [r"\begin{tabular}{@{}llp{0.42\textwidth}lrr@{}}", r"\toprule",
             r"Rule & Layer & Checks & Reports & Fired & On faults \\", r"\midrule"]
    for rid, (layer, reason, what, ref) in GW_RULES.items():
        rep = reason.replace("RouteReason", "").replace("ListenerReason", "")
        if rid == "GT004":
            rep = "field doc."
        lines.append(f"{rid} & {layer} & {tex(what)} & {tex(rep)} & {cov['fired_anywhere'].get(rid, 0)} & "
                     f"{cov['fired_on_matched_faults'].get(rid, 0)} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def heldout_table() -> str:
    ok, bad = HO["admitted_objects"], HO["rejected_files"]
    rows = [("API server admission", "admission"), ("Layered: schema", "gw_schema"),
            ("Layered: admission (CEL)", "gw_admission"), ("Layered: schema or admission", "gw_schema_or_admission"),
            ("NSTL schema (SCH001)", "nstl_schema"), ("Envoy Gateway egctl", "egctl")]
    lines = [r"\begin{tabular}{@{}lrr@{}}", r"\toprule",
             r"Checker & Valid objects rejected & Invalid files rejected \\", r"\midrule"]
    for name, k in rows:
        a = f"{ok[k]['flagged']}/{ok[k]['n']}" if k in ok else "--"
        b = f"{bad[k]['flagged']}/{bad[k]['n']}" if k in bad else "--"
        lines.append(f"{name} & {a} & {b} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines) + "\n"


def slope(layout: str, col: str) -> str:
    rs = [r for r in SCALE if r["layout"] == layout and int(r["routes"]) >= 100]
    return f"{np.polyfit(np.log([int(r['routes']) for r in rs]), np.log([float(r[col]) for r in rs]), 1)[0]:.2f}"


def at(layout: str, n: int, col: str) -> str:
    r = next(r for r in SCALE if r["layout"] == layout and int(r["routes"]) == n)
    return f"{1000 * float(r[col]):.0f}"


def macros() -> str:
    out = {}
    for suffix, X in (("", S), ("Before", S1)):
        m, u, fa, rc = X["mutant_overall"], X["upstream_faults"], X["false_alarms"], X["rule_coverage"]
        fad = fa["nstl38"]["details"]
        nm = {
            "IndUpNstl": u["nstl38"]["flagged"], "IndUpNstlCore": u["nstl35"]["flagged"],
            "IndUpNstlDep": u["nstl38"]["translator_dependent"], "IndUpNstlDepRel": u["nstl38"]["dependent_relevant"],
            "IndUpTr": u["translator"]["flagged"], "IndUpAdm": u["admission"]["flagged"],
            "IndUpEg": u["egctl"]["flagged"], "IndUpEgN": u["egctl"]["n"],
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
            "IndMutDep": m["nstl38"]["dep"], "IndMutDepRel": m["nstl38"]["dep_relevant"],
            "IndMutNstlN": m["nstl38"]["n"], "IndMutNstlFlagN": round(m["nstl38"]["flag"] * m["nstl38"]["n"]),
            "IndFANstl": fa["nstl38"]["flagged"], "IndFANstlCore": fa["nstl35"]["flagged"],
            "IndFAEg": fa["egctl"]["flagged"], "IndFAEgN": fa["egctl"]["n"], "IndFAAdm": fa["admission"]["flagged"],
            "IndFALBSeven": fad.get("LB007", 0), "IndFARTSeven": fad.get("RT007", 0),
            "IndFARTEight": fad.get("RT008", 0),
            "IndRulesFired": len(rc["fired_anywhere"]), "IndRulesNever": len(rc["never_fired"]),
            "IndRulesMasked": len(rc["masked"]), "IndEgErr": X["egctl_error_cases"],
        }
        out.update({k + suffix: v for k, v in nm.items()})
    env = S["environment"]
    cnt = CS["by_source"]
    m, u, fa = S["mutant_overall"], S["upstream_faults"], S["false_alarms"]
    cov = coverage()
    gc = S["gw_rule_coverage"]
    agree = S["gw_vs_apiserver"]
    tm = S["timing"]
    ho_ok, ho_bad = HO["admitted_objects"], HO["rejected_files"]
    ex = HO["examples_unscored"]
    out.update({
        "IndCases": CS["cases"], "IndUpNeg": cnt["upstream-negative"], "IndUpPos": cnt["upstream-positive"],
        "IndUpFaults": u["nstl38"]["n"], "IndMutants": cnt["spec-mutant"], "IndBenign": cnt["benign-mutant"],
        "IndOps": len(S["per_operator"]),
        "IndOpsAdm": sum(1 for v in S["per_operator"].values() if v["layer"] == "admission"),
        "IndOpsStatus": sum(1 for v in S["per_operator"].values() if v["layer"] == "status"),
        "IndDupDropped": CS["duplicates_dropped"], "IndValid": fa["nstl38"]["n"],
        "IndLabelsDropped": S["labels_dropped_absent_object"], "IndUpFiles": 123,
        "IndKube": env["kube_server"], "IndEtcd": env["etcd"].split()[-1], "IndEgctl": env["egctl"],
        "IndAdmObjects": env["admission_objects"], "IndCel": env["cel_messages"],
        "IndUpGw": u["gwsem"]["flagged"], "IndUpGwMatch": u["gwsem"]["matched"],
        "IndUpGwRefs": u["gw_refs"]["flagged"], "IndUpGwSem": u["gw_semantic"]["flagged"],
        "IndMutGw": pct(m["gwsem"]["flag"]), "IndMutGwMatch": pct(m["gwsem"]["match"]),
        "IndMutGwLo": pct(m["gwsem"]["ci_bases"][0]), "IndMutGwHi": pct(m["gwsem"]["ci_bases"][1]),
        "IndMutGwStack": pct(m["gwsem_or_nstl38"]["flag"]), "IndStatGw": pct(m["gwsem"]["by_layer"]["status"]["flag"]),
        "IndAdmGw": pct(m["gwsem"]["by_layer"]["admission"]["flag"]),
        "IndAdmGwSchema": pct(m["gw_schema"]["by_layer"]["admission"]["flag"]),
        "IndAdmGwCel": pct(m["gw_admission"]["by_layer"]["admission"]["flag"]),
        "IndStatGwRefs": pct(m["gw_refs"]["by_layer"]["status"]["flag"]),
        "IndStatGwSem": pct(m["gw_semantic"]["by_layer"]["status"]["flag"]),
        "IndFAGw": fa["gwsem"]["flagged"], "IndFAGwStack": fa["gwsem_or_nstl38"]["flagged"],
        "IndGwRules": len(GW_RULES), "IndGwRulesFired": len(gc["fired_anywhere"]),
        "IndGwRulesNever": len(gc["never_fired"]), "IndGwNeverList": ", ".join(gc["never_fired"]),
        "IndCelImpl": sum(v["implemented"] for v in cov.values()), "IndCelAll": len(cov),
        "IndAgreeObjects": sum(agree[k] for k in ("both_reject", "both_admit", "apiserver_only", "gwsem_only")),
        "IndAgreeReject": agree["both_reject"], "IndAgreeDisagree": agree["apiserver_only"] + agree["gwsem_only"],
        "IndMsGw": f"{tm['gwsem_all_layers']['median_ms']:.1f}", "IndMsGwPninetyfive":
            f"{tm['gwsem_all_layers']['p95_ms']:.1f}", "IndMsNstl": f"{tm['nstl_verify_s']['median_ms']:.1f}",
        "IndMsTr": f"{tm['translate_s']['median_ms']:.1f}", "IndMsSchema": f"{tm['gw_schema_s']['median_ms']:.1f}",
        "IndMsEg": f"{tm['egctl_wall_s']['median_ms'] / 1000:.1f}",
        "IndObjPerCase": f"{tm['objects_per_case_median']:.0f}", "IndLoad": f"{env['load_average_1m']:.0f}",
        "IndCpus": env["cpu_count"],
        "HoObjects": HO["counts"]["objects"], "HoAdmittedN": ho_ok["admission"]["n"],
        "HoRejectedN": ho_bad["admission"]["n"], "HoAdmFalseReject": ho_ok["admission"]["flagged"],
        "HoAdmReject": ho_bad["admission"]["flagged"], "HoGwFalseReject": ho_ok["gw_schema_or_admission"]["flagged"],
        "HoGwReject": ho_bad["gw_schema_or_admission"]["flagged"], "HoGwSchemaReject": ho_bad["gw_schema"]["flagged"],
        "HoGwCelReject": ho_bad["gw_admission"]["flagged"], "HoNstlReject": ho_bad["nstl_schema"]["flagged"],
        "HoNstlRejectN": ho_bad["nstl_schema"]["n"], "HoNstlFalseReject": ho_ok["nstl_schema"]["flagged"],
        "HoNstlAdmittedN": ho_ok["nstl_schema"]["n"], "HoEgReject": ho_bad["egctl"]["flagged"],
        "HoDisagree": HO["gw_vs_apiserver"]["disagree"], "HoGroups": ex["groups"],
        "HoRefsFindings": sum(ex["gw_refs_by_rule"].values()),
        "HoSemFindings": sum(ex["gw_semantic_by_rule"].values()),
        "ScaleSlopeGwSpread": slope("spread", "gwsem_s"), "ScaleSlopeNstlSpread": slope("spread", "nstl_verify_s"),
        "ScaleSlopeGwDense": slope("dense", "gwsem_s"), "ScaleSlopeNstlDense": slope("dense", "nstl_verify_s"),
        "ScaleGwMax": at("spread", 3000, "gwsem_s"), "ScaleNstlMax": at("spread", 3000, "nstl_verify_s"),
        "ScaleNstlDenseMax": at("dense", 1000, "nstl_verify_s"), "ScaleGwDenseMax": at("dense", 1000, "gwsem_s"),
        "ScaleObjMax": next(r["objects"] for r in SCALE if r["layout"] == "spread" and r["routes"] == "3000"),
    })
    return "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in out.items())


SC = list(csv.DictReader(open(RES / "v2" / "scores.csv")))


def main() -> None:
    GEN.mkdir(parents=True, exist_ok=True)
    (GEN / "tab_ind_summary.tex").write_text(summary_table())
    (GEN / "tab_ind_beforeafter.tex").write_text(before_after_table())
    (GEN / "tab_ind_operators.tex").write_text(operator_table())
    (GEN / "tab_ind_upstream.tex").write_text(upstream_table())
    (GEN / "tab_gw_rules.tex").write_text(gw_rules_table())
    (GEN / "tab_heldout.tex").write_text(heldout_table())
    (GEN / "numbers_independent.tex").write_text(macros())
    print("independent report written")


if __name__ == "__main__":
    main()
