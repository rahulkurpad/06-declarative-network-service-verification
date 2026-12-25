#!/usr/bin/env python3
"""Write submission/abstract.txt, manuscript.pdf, manuscript-source.zip and SHA256SUMS from the built paper."""
from __future__ import annotations

import hashlib
import re
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAPER = ROOT / "paper"
SUB = ROOT / "submission"


def abstract_text() -> str:
    tex = (PAPER / "paper.tex").read_text()
    body = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", tex, re.S).group(1)
    text = "".join((PAPER / "generated" / f).read_text() for f in ("numbers.tex", "numbers_independent.tex"))
    macros = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{([^}]*)\}", text))
    body = re.sub(r"\\([A-Za-z]+)\{\}", lambda m: macros.get(m.group(1), m.group(0)), body)
    body = re.sub(r"\\([A-Za-z]+)(?![A-Za-z])", lambda m: macros.get(m.group(1), m.group(0)), body)
    body = body.replace("\\%", "%").replace("--", "\u2013").replace("$-$", "-").replace("~", " ")
    body = re.sub(r"\s+", " ", body).strip()
    if "\\" in body or "{" in body:
        sys.exit(f"abstract still contains LaTeX: {body[:200]}")
    return body + "\n"


def main() -> None:
    SUB.mkdir(exist_ok=True)
    (SUB / "abstract.txt").write_text(abstract_text())
    shutil.copyfile(PAPER / "paper.pdf", SUB / "manuscript.pdf")
    files = [PAPER / "paper.tex", PAPER / "references.bib", *sorted((PAPER / "figures").glob("*.pdf")),
             *sorted((PAPER / "generated").glob("*.tex"))]
    with zipfile.ZipFile(SUB / "manuscript-source.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            info = zipfile.ZipInfo(str(f.relative_to(PAPER)), date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, f.read_bytes())
    lines = [f"{hashlib.sha256((SUB / n).read_bytes()).hexdigest()}  {n}"
             for n in ("abstract.txt", "manuscript.pdf", "manuscript-source.zip")]
    (SUB / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
