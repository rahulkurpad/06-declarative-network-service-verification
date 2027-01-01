import csv
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from nstl.verifier import RULES

ROOT = Path(__file__).resolve().parents[1]


def test_rule_count_and_paper_mentions_every_rule():
    assert len(RULES) == 38
    tex = (ROOT / "paper" / "paper.tex").read_text()
    for rid in RULES:
        assert rid in tex, rid


def test_repository_scan_is_clean():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "scan_repo.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_citations_verified_and_keys_match():
    rows = list(csv.DictReader(open(ROOT / "refs" / "citation_verification.csv")))
    assert rows and all(r["status"] == "verified" for r in rows)
    bib = set(re.findall(r"@\w+\{([^,]+),", (ROOT / "paper" / "references.bib").read_text()))
    cited = set()
    for m in re.finditer(r"\\cite\{([^}]*)\}", (ROOT / "paper" / "paper.tex").read_text()):
        cited.update(k.strip() for k in m.group(1).split(","))
    assert bib == cited == {r["key"] for r in rows}


def test_raw_results_are_consistent_with_summary():
    det = list(csv.DictReader(open(ROOT / "results" / "raw" / "detections.csv")))
    mut = list(csv.DictReader(open(ROOT / "results" / "raw" / "mutants.csv")))
    summary = json.loads((ROOT / "results" / "summary" / "summary.json").read_text())
    assert len(det) == 6 * len(mut)
    distinct = Counter(k for k, _ in {(m["kind"], m["doc_sha256_16"]) for m in mut})
    raw = Counter(m["kind"] for m in mut)
    for k in ("single", "pair", "benign", "gap", "clean"):
        assert summary["counts"][k] == distinct[k]
        assert summary["dedupe"]["raw"][k] == raw[k]
    ids = {m["mutant_id"] for m in mut}
    assert {r["mutant_id"] for r in det} == ids
    v = [r for r in det if r["tool"] == "verifier" and r["kind"] == "single"]
    assert summary["overall_single"]["verifier"]["n"] <= len(v)
    assert summary["internal_errors"] == 0


def test_paper_reports_bootstrap_and_no_p_values():
    tex = (ROOT / "paper" / "paper.tex").read_text().lower()
    assert "bootstrap" in tex
    for word in ("mcnemar", "wilcoxon", "p-value$", "significant at"):
        assert word not in tex, word


def test_no_prior_draft_prose():
    banned = ("no longer call", "first version", "first benchmark run", "earlier draft", "previous version")
    for f in ("paper/paper.tex", "README.md", "LIMITATIONS.md", "DATA_CARD.md", "docs/language.md"):
        text = (ROOT / f).read_text().lower()
        for b in banned:
            assert b not in text, (f, b)


def test_every_operator_has_a_taxonomy_row():
    from nstl.mutation import OPERATORS
    rows = {r["operator"]: r for r in csv.DictReader(open(ROOT / "data" / "operator_taxonomy.csv"))}
    assert {o.id for o in OPERATORS if not o.benign} == set(rows)
    assert all(r["fault_kind"] for r in rows.values())


def test_independent_validation_has_no_disagreements():
    d = json.loads((ROOT / "results" / "summary" / "independent_validation.json").read_text())
    assert d["S1_match_algebra"]["disagreements"] == 0
    assert d["S2_policy_decision"]["disagreements"] == 0
    assert d["S3_openssl_hostname"]["disagreements"] == 0
    s4 = d["S4_corpus"]
    assert s4["DP001_vs_networkx"]["disagree"] == 0
    assert s4["RT001_vs_bruteforce"]["oracle_extra"] == 0 and s4["RT001_vs_bruteforce"]["verifier_extra"] == 0
    assert s4["policy_vs_linear_scan"]["dp004_disagree"] == 0 and s4["policy_vs_linear_scan"]["pl004_disagree"] == 0


def test_paper_states_the_verifier_rate_is_by_construction():
    tex = (ROOT / "paper" / "paper.tex").read_text()
    assert "by construction" in tex


def test_number_macros_match_summary():
    summary = json.loads((ROOT / "results" / "summary" / "summary.json").read_text())
    macros = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{([^}]*)\}", (ROOT / "paper" / "generated" / "numbers.tex").read_text()))
    assert int(macros["NSingle"]) == summary["counts"]["single"]
    assert float(macros["ProbeRate"]) == round(100 * summary["overall_single"]["simulated_probe"]["rate"], 1)
    assert int(macros["PairVerBoth"]) == summary["pairs"]["verifier"]["both_attributed"]


def test_readiness_checklist_agrees_with_offline_checks():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "check_readiness.py"), "--offline"],
                       capture_output=True, text=True, timeout=3600)
    assert r.returncode == 0, r.stdout[-2000:]
    assert "NOT submission-ready" in r.stdout


def test_pdf_exists_and_hash_matches():
    import hashlib
    pdf = ROOT / "paper" / "paper.pdf"
    assert pdf.exists() and pdf.stat().st_size > 50_000
    recorded = (ROOT / "paper" / "paper.pdf.sha256").read_text().split()[0]
    assert recorded == hashlib.sha256(pdf.read_bytes()).hexdigest()


def test_submission_package_is_complete_and_current():
    import hashlib
    sub = ROOT / "submission"
    for name in ("manuscript.pdf", "manuscript-source.zip", "abstract.txt", "COVER_LETTER.md", "TITLE_PAGE.md",
                 "DECLARATIONS.md", "VENUE.md", "CHECKLIST.md", "HUMAN_ONLY_GAPS.md", "SHA256SUMS", "README.md"):
        assert (sub / name).exists(), name
    assert (sub / "manuscript.pdf").read_bytes() == (ROOT / "paper" / "paper.pdf").read_bytes()
    for line in (sub / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256((sub / name).read_bytes()).hexdigest() == digest, name
    assert "\\" not in (sub / "abstract.txt").read_text()
    assert "Kiro" in (ROOT / "paper" / "paper.tex").read_text()
