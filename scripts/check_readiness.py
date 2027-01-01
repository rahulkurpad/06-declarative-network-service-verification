#!/usr/bin/env python3
"""Check submission/READINESS_CHECKLIST.md against the repository.

For every row the script recomputes what it can and compares the result with the status the table claims:
- a row marked PASS must have a check here, and the check must succeed;
- rows that need live human or external evidence (public repository, release, archive, author review, independent
  reviewers, author statements, venue rules) are never accepted as PASS;
- the public repository, release and tag state is read live from the GitHub API unless --offline is given.

  check_readiness.py            light checks plus the GitHub API
  check_readiness.py --full     also runs the test suite and rebuilds the PDF to check determinism
  check_readiness.py --offline  no network: rows 6, 11 and 12 are reported as not rechecked

Exit 0 when the table and the checks agree (the table may still say NOT SUBMISSION-READY), 1 otherwise.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
TABLE = ROOT / "submission" / "READINESS_CHECKLIST.md"
STATUSES = {"PASS", "FAIL", "BLOCKED-HUMAN", "BLOCKED-EXTERNAL", "NOT-APPLICABLE"}
NEVER_PASS = {11, 12, 13, 14, 15, 16, 19, 20}
REPO = "rahulkurpad/research-artifacts"
FULL = "--full" in sys.argv
OFFLINE = "--offline" in sys.argv


def run(args: list[str], timeout: int = 3600) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def gh(path: str):
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}{path}", headers={"User-Agent": "readiness"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None


def tex() -> str:
    return (ROOT / "paper" / "paper.tex").read_text()


# Each check returns (ok, note). ok None means "not rechecked in this mode".

def c1():
    rec = (ROOT / "paper" / "paper.pdf.sha256").read_text().split()[0]
    ok = rec == sha(ROOT / "paper" / "paper.pdf") == sha(ROOT / "submission" / "manuscript.pdf")
    if not FULL:
        return ok, f"recorded hash {rec[:12]} matches paper.pdf and manuscript.pdf: {ok}"
    r = run(["sh", "scripts/build_paper.sh"])
    new = (ROOT / "paper" / "paper.pdf.sha256").read_text().split()[0]
    return ok and r.returncode == 0 and new == rec, f"rebuild hash {new[:12]} equals recorded {rec[:12]}: {new == rec}"


def c2():
    return None, "depends on the venue's review policy (row 20)"


def c3():
    gen = ROOT / "paper" / "generated"
    before = {p.name: sha(p) for p in gen.glob("*.tex")}
    r1 = run([PY, "scripts/make_independent_report.py"])
    after = {p.name: sha(p) for p in gen.glob("*.tex")}
    same = before == after
    return r1.returncode == 0 and same, f"make_independent_report.py regenerated paper/generated identically: {same}"


def c4():
    if not FULL:
        return None, "run with --full to execute the test suite"
    r = run([PY, "-m", "pytest", "-q", "tests"], timeout=7200)
    last = (r.stdout.strip().splitlines() or [""])[-1]
    return r.returncode == 0 and "failed" not in last, last


def c5():
    t = tex()
    need = ["holds by construction", "not a recall estimate", "I claim no Gateway API compliance",
            "a consistency check", "they are not a blind estimate", "nothing here is a compliance claim"]
    missing = [n for n in need if n not in t]
    banned = [b for b in ("fully compliant", "complete implementation of Gateway API", "are released.")
              if b in t]
    return not missing and not banned, f"missing phrases {missing}, unsupported phrases {banned}"


def c6():
    if OFFLINE:
        r = run([PY, "scripts/verify_citations.py", "--offline"])
    else:
        r = run([PY, "scripts/verify_citations.py"])
    last = (r.stdout.strip().splitlines() or [""])[-1]
    return r.returncode == 0 and " 0 failed" in last, last


def c7():
    return None, "needs the author to read each cited source"


def c8():
    r = run([PY, "scripts/scan_repo.py"])
    last = (r.stdout.strip().splitlines() or [""])[-1]
    return r.returncode == 0 and last == "scan: 0 hit(s)", last


def c9():
    sub = ROOT / "submission"
    names = ["manuscript.pdf", "manuscript-source.zip", "abstract.txt", "COVER_LETTER.md", "TITLE_PAGE.md",
             "DECLARATIONS.md", "VENUE.md", "CHECKLIST.md", "HUMAN_ONLY_GAPS.md", "SHA256SUMS", "README.md",
             "READINESS_CHECKLIST.md"]
    missing = [n for n in names if not (sub / n).exists()]
    bad = [ln.split("  ")[1] for ln in (sub / "SHA256SUMS").read_text().splitlines()
           if sha(sub / ln.split("  ")[1]) != ln.split("  ")[0]]
    return not missing and not bad, f"missing {missing}, hash mismatches {bad}"


def c10():
    d = (ROOT / "submission" / "DECLARATIONS.md").read_text()
    lic = all((ROOT / f).exists() for f in ("LICENSE", "LICENSE-DATA", "LICENSE-TEXT",
                                            "data/independent/upstream/gateway-api-v1.2.1/LICENSE",
                                            "data/independent/heldout/gateway-api-v1.2.1/LICENSE"))
    honest = "holds only its initial commit" in d and "will be released" in (ROOT / "submission" /
                                                                             "COVER_LETTER.md").read_text()
    return lic and honest, f"license files present: {lic}; statements say the public copy is pending: {honest}"


def c11():
    if OFFLINE:
        return None, "offline"
    st, _ = gh("/contents/studies/06-declarative-network-service-verification")
    return False, f"GET contents/studies/06-...: HTTP {st}"


def c12():
    if OFFLINE:
        return None, "offline"
    _, rel = gh("/releases")
    _, tags = gh("/tags")
    return False, f"releases {len(rel or [])}, tags {len(tags or [])}"


def c17():
    checks = [[PY, "scripts/build_independent_corpus.py", "--check"], [PY, "scripts/fetch_gateway_api.py", "--check"],
              [PY, "scripts/build_heldout.py", "--check"]]
    rcs = [run(c).returncode for c in checks]
    envs = [json.loads((ROOT / "results" / "independent" / r / "environment.json").read_text()) for r in ("v1", "v2")]
    vers = all(e["kube_server"] == "v1.31.0" and e["egctl"] == "v1.2.1" for e in envs)
    f2 = json.loads((ROOT / "data" / "independent" / "FREEZE_V2.json").read_text())["frozen_utc"]
    order = f2 < envs[1]["evaluated_utc"] and envs[0]["evaluated_utc"] < f2
    return rcs == [0, 0, 0] and vers and order, f"freeze/upstream/held-out checks {rcs}, versions {vers}, " \
                                                f"freeze order {order}"


def c18():
    t = tex()
    d = (ROOT / "submission" / "DECLARATIONS.md").read_text()
    ok = "Disclosure of AI use" in t and "Kiro" in t and "not an author" in t and "Kiro" in d
    return ok, f"disclosure in paper and DECLARATIONS.md: {ok}"


def c19():
    cl = (ROOT / "submission" / "COVER_LETTER.md").read_text()
    s1 = json.loads((ROOT / "results" / "independent" / "v1" / "summary.json").read_text())
    s2 = json.loads((ROOT / "results" / "independent" / "v2" / "summary.json").read_text())
    nums = [f"finds {s1['upstream_faults']['nstl38']['flagged']} of the 21",
            f"raises {s1['false_alarms']['nstl38']['flagged']} false alarms",
            f"finds {s2['upstream_faults']['nstl38']['flagged']} of the 21"]
    miss = [n for n in nums if n not in " ".join(cl.split())]
    return False, f"cover-letter numbers match the results: {not miss} (missing {miss}); author confirmation pending"


def c20():
    from pypdf import PdfReader
    pages = len(PdfReader(str(ROOT / "paper" / "paper.pdf")).pages)
    words = len((ROOT / "submission" / "abstract.txt").read_text().split())
    cls = tex().startswith("\\documentclass[journal]{IEEEtran}")
    return False, f"IEEEtran journal: {cls}, {pages} pages, abstract {words} words; venue rules unread"


CHECKS = {1: c1, 2: c2, 3: c3, 4: c4, 5: c5, 6: c6, 7: c7, 8: c8, 9: c9, 10: c10, 11: c11, 12: c12, 17: c17,
          18: c18, 19: c19, 20: c20}


def table() -> dict[int, str]:
    rows = {}
    for ln in TABLE.read_text().splitlines():
        m = re.match(r"^\| (\d+) \| [^|]+ \| ([A-Z-]+)[^|]* \|", ln)
        if m:
            rows[int(m.group(1))] = m.group(2)
    return rows


def main() -> int:
    rows = table()
    problems = []
    if sorted(rows) != list(range(1, 21)):
        problems.append(f"table rows are {sorted(rows)}, expected 1..20")
    for n, st in sorted(rows.items()):
        if st not in STATUSES:
            problems.append(f"row {n}: unknown status {st}")
            continue
        fn = CHECKS.get(n)
        ok, note = fn() if fn else (None, "no automated check")
        if st == "PASS" and n in NEVER_PASS:
            problems.append(f"row {n}: PASS needs live human or external evidence")
        if st == "PASS" and fn is None:
            problems.append(f"row {n}: PASS without a check")
        if st == "PASS" and ok is False:
            problems.append(f"row {n}: marked PASS but the check failed: {note}")
        if st == "PASS" and ok is None and not (OFFLINE and n == 6) and not (not FULL and n == 4):
            problems.append(f"row {n}: marked PASS but could not be rechecked: {note}")
        if st == "FAIL" and ok is True:
            problems.append(f"row {n}: marked FAIL but the check passes: {note}")
        print(f"row {n:2d} {st:16s} check={ok!s:5s} {note}")
    counts = {s: sum(1 for v in rows.values() if v == s) for s in sorted(STATUSES)}
    ready = counts["FAIL"] == counts["BLOCKED-HUMAN"] == counts["BLOCKED-EXTERNAL"] == 0
    head = TABLE.read_text()
    claimed_ready = "**Verdict: SUBMISSION-READY.**" in head
    if claimed_ready != ready:
        problems.append(f"verdict line says ready={claimed_ready}, rows say ready={ready}")
    print("counts", counts, "submission-ready" if ready else "NOT submission-ready")
    for p in problems:
        print("PROBLEM:", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
