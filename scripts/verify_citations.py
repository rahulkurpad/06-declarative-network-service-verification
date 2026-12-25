#!/usr/bin/env python3
"""Check every bibliography entry against a public registry and write refs/citation_verification.csv.

Entries with a DOI are looked up in Crossref (title, year, first-author surname, and pages when both sides have them).
Entries with only a URL are fetched and must contain the title words and the first author's surname.
Also checks that every key cited in paper/paper.tex exists and that every entry is cited.
Exit status is 1 if any entry fails or any key mismatch is found.

With --offline nothing is fetched. Each entry must match a row of refs/citation_verification.csv that an earlier online
run marked verified (same key, title and year), the key checks still run, and the file is not rewritten.
"""
from __future__ import annotations

import csv
import datetime
import html
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIB = ROOT / "paper" / "references.bib"
TEX = ROOT / "paper" / "paper.tex"
OUT = ROOT / "refs" / "citation_verification.csv"
UA = {"User-Agent": "research-artifacts-citation-check/1.0"}


def parse_bib(text: str) -> dict[str, dict]:
    entries = {}
    for m in re.finditer(r"@(\w+)\s*\{\s*([^,\s]+)\s*,", text):
        start = m.end()
        depth, i = 1, start
        while depth and i < len(text):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        body = text[start:i - 1]
        fields = {}
        for fm in re.finditer(r"(\w+)\s*=\s*", body):
            j = fm.end()
            if body[j] == "{":
                d, k = 1, j + 1
                while d:
                    d += {"{": 1, "}": -1}.get(body[k], 0)
                    k += 1
                fields[fm.group(1).lower()] = body[j + 1:k - 1]
            elif body[j] == '"':
                k = body.index('"', j + 1)
                fields[fm.group(1).lower()] = body[j + 1:k]
            else:
                k = re.match(r"[^,\s]+", body[j:]).end() + j
                fields[fm.group(1).lower()] = body[j:k]
        entries[m.group(2)] = {"type": m.group(1).lower(), **fields}
    return entries


def norm(s: str) -> list[str]:
    s = re.sub(r"\\[\"'`^~=.]?\{?\\?([A-Za-z])\}?", r"\1", s)
    s = s.replace("\\o", "o").replace("{", "").replace("}", "")
    return re.findall(r"[a-z0-9]+", s.lower())


def surname(author_field: str) -> str:
    first = re.split(r"\s+and\s+", author_field)[0].strip()
    name = first.split(",")[0] if "," in first else first.split()[-1]
    toks = norm(name)
    return toks[-1] if toks else ""


def get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def check_doi(e: dict) -> dict:
    data = json.loads(get("https://api.crossref.org/works/" + urllib.parse.quote(e["doi"])))["message"]
    src_title = " ".join((data.get("title") or [""])[:1] + (data.get("subtitle") or [])[:1])
    t_a, t_b = set(norm(e["title"])), set(norm(src_title))
    title_ok = bool(t_b) and len(t_a & t_b) / max(1, len(t_a | t_b)) >= 0.8
    reg_year = data.get("issued", {}).get("date-parts", [[None]])[0][0]
    year_ok = reg_year is None or str(reg_year) == e["year"]
    fams = [norm(a.get("family", ""))[-1:] for a in data.get("author", []) + data.get("editor", [])]
    author_ok = [surname(e["author"])] in fams or not fams
    pages_ok = True
    if "pages" in e and data.get("page"):
        pages_ok = norm(e["pages"].replace("--", "-")) == norm(data["page"].replace("--", "-"))
    ok = title_ok and year_ok and author_ok and pages_ok
    return {"method": "crossref", "ok": ok, "source_title": src_title,
            "detail": f"title={title_ok} year={year_ok} author={author_ok} pages={pages_ok}"}


def check_url(e: dict) -> dict:
    page = get(e["url"]).decode("utf-8", "replace")
    text = " ".join(norm(html.unescape(re.sub(r"<[^>]+>", " ", page))))
    words = norm(e["title"])
    hit = sum(1 for w in words if re.search(rf"\b{re.escape(w)}\b", text)) / max(1, len(words))
    sn = surname(e["author"])
    author_ok = bool(re.search(rf"\b{re.escape(sn)}\b", text))
    ok = hit >= 0.9 and author_ok
    return {"method": "fetch", "ok": ok, "source_title": e["url"], "detail": f"title_words={hit:.2f} author={author_ok}"}


def offline_rows(entries: dict[str, dict]) -> list[dict]:
    previous = {}
    if OUT.exists():
        with open(OUT, newline="") as fh:
            previous = {r["key"]: r for r in csv.DictReader(fh)}
    rows = []
    for key, e in entries.items():
        title = e["title"].replace("{", "").replace("}", "")
        old = previous.get(key)
        ok = bool(old) and old["status"] == "verified" and old["title"] == title and old["year"] == e["year"]
        rows.append({"key": key, "title": title, "year": e["year"], "method": "offline",
                     "status": "verified" if ok else "FAILED", "source_title": old["source_title"] if old else "",
                     "detail": "matches earlier online check" if ok else "no matching verified row; run online",
                     "checked": old["checked"] if old else ""})
        print(key, rows[-1]["status"], rows[-1]["detail"])
    return rows


def main() -> int:
    offline = "--offline" in sys.argv[1:]
    entries = parse_bib(BIB.read_text())
    rows = []
    if offline:
        rows = offline_rows(entries)
    else:
        for key, e in entries.items():
            try:
                res = check_doi(e) if "doi" in e else check_url(e)
            except Exception as exc:  # network or lookup failure counts as unverified
                res = {"method": "error", "ok": False, "source_title": "", "detail": repr(exc)[:120]}
            rows.append({"key": key, "title": e["title"].replace("{", "").replace("}", ""), "year": e["year"],
                         "method": res["method"], "status": "verified" if res["ok"] else "FAILED",
                         "source_title": res["source_title"], "detail": res["detail"],
                         "checked": datetime.date.today().isoformat()})
            print(key, rows[-1]["status"], rows[-1]["detail"])
        OUT.parent.mkdir(parents=True, exist_ok=True)
        with open(OUT, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    bad = [r["key"] for r in rows if r["status"] != "verified"]
    problems = []
    if TEX.exists():
        cited = set()
        for m in re.finditer(r"\\cite\w*\{([^}]*)\}", TEX.read_text()):
            cited.update(k.strip() for k in m.group(1).split(","))
        problems += [f"cited but missing: {k}" for k in sorted(cited - set(entries))]
        problems += [f"in bib but never cited: {k}" for k in sorted(set(entries) - cited)]
    for p in problems:
        print(p)
    print(f"citations ({'offline' if offline else 'online'}): {len(rows)} checked, {len(bad)} failed, "
          f"{len(problems)} key problem(s)")
    return 1 if bad or problems else 0


if __name__ == "__main__":
    sys.exit(main())
