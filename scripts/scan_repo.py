#!/usr/bin/env python3
"""Final scope, secret and path scan over this study's files, including the text and metadata of every PDF.

Scope terms are assembled from fragments so this file does not contain them verbatim. Exit 1 on any hit.
A PDF that cannot be scanned (pypdf missing) or a missing paper/paper.pdf counts as a hit, not as a skipped check.
Vendored upstream files whose SHA-256 matches data/independent/upstream/*/UPSTREAM_SHA256SUMS or
data/independent/heldout/*/HELDOUT_SHA256SUMS are third-party text
copied verbatim, so the scope terms are not applied to them; the secret, path and e-mail checks still are. A vendored
file whose digest differs is scanned in full.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "nstl.egg-info", ".tools"}
TEXT_EXT = {".py", ".md", ".tex", ".bib", ".txt", ".toml", ".lock", ".csv", ".json", ".sh", ".cfg", ".yml", ".yaml",
            "", ".sha256", ".in"}
SCOPE = [r"\b" + "ama" + "zon", r"\b" + "a" + "ws" + r"\b", "berry" + "essa", r"\b" + "sd" + "ma" + r"\b",
         "employ" + "er", r"\bh-?1" + "b", "us" + "cis", "immigra", r"\bpetition", r"\bvi" + r"sa\b",
         "green" + r"\s+card", r"\bmid" + r"way\b", r"\bbra" + r"zil\b", "cust" + "omer", "corp" + r"\.",
         r"\bintern" + r"al\b", "nebu" + "la", "rahul" + "rpk"]
SECRETS = [r"AKIA[0-9A-Z]{16}", r"ASIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"ghp_[A-Za-z0-9]{30,}",
           r"xox[baprs]-[A-Za-z0-9-]{10,}", r"(?i)(secret|passwd|password|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\s]{8,}"]
PATHS = [r"/Users/", r"/home/[a-z]", r"C:\\Users"]
EMAIL = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
AUTHOR_CONTACT = {"rahul.kurpad@gmail.com"}  # the author's own contact address, published on purpose


def upstream_verbatim() -> set[str]:
    import hashlib
    ok = set()
    for sums in [*ROOT.glob("data/independent/upstream/*/UPSTREAM_SHA256SUMS"),
                 *ROOT.glob("data/independent/heldout/*/HELDOUT_SHA256SUMS")]:
        for line in sums.read_text().splitlines():
            digest, rel = line.split("  ", 1)
            f = sums.parent / rel
            if f.exists() and hashlib.sha256(f.read_bytes()).hexdigest() == digest:
                ok.add(str(f.relative_to(ROOT)))
    return ok


def scan_text(rel: str, text: str, scope: bool = True) -> list[str]:
    hits = []
    for label, pats in (("scope", SCOPE if scope else []), ("secret", SECRETS), ("path", PATHS), ("email", [EMAIL])):
        for pat in pats:
            for m in re.finditer(pat, text, flags=re.I if label == "scope" else 0):
                if label == "email" and m.group(0) in AUTHOR_CONTACT:
                    continue
                line = text.count("\n", 0, m.start()) + 1
                hits.append(f"{label}: {rel}:{line}: {m.group(0)[:60]}")
    return hits


def main() -> int:
    hits: list[str] = []
    verbatim = upstream_verbatim()
    for f in sorted(ROOT.rglob("*")):
        if not f.is_file() or any(p in SKIP_DIRS for p in f.parts) or f.name == "scan_repo.py":
            continue
        rel = str(f.relative_to(ROOT))
        if f.suffix == ".pdf":
            try:
                from pypdf import PdfReader
            except ImportError:
                hits.append(f"pdf: {rel}: pypdf is not installed, so the PDF was not scanned")
                continue
            reader = PdfReader(str(f))
            meta = " ".join(str(v) for v in (reader.metadata or {}).values())
            hits += scan_text(rel, "\n".join(pg.extract_text() or "" for pg in reader.pages) + "\n" + meta)
            continue
        if f.suffix not in TEXT_EXT:
            continue
        try:
            text = f.read_text()
        except UnicodeDecodeError:
            continue
        if f.name == "requirements.lock":
            text = "\n".join("" if "--hash=" in ln else ln for ln in text.splitlines())
        hits += scan_text(rel, text, scope=rel not in verbatim)
    if not (ROOT / "paper" / "paper.pdf").exists():
        hits.append("pdf: paper/paper.pdf is missing")
    for h in hits[:200]:
        print(h)
    print(f"scan: {len(hits)} hit(s)")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
