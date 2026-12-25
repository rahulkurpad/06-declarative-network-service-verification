#!/usr/bin/env python3
"""Write a small clean document, the example template and one mutant per operator to data/examples/."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from nstl.generator import generate, template_example  # noqa: E402
from nstl.mutation import OPERATORS, apply, seed_for  # noqa: E402

OUT = ROOT / "data" / "examples"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    base = generate(1000, 20)
    (OUT / "base-clean.json").write_text(json.dumps(base, indent=1, sort_keys=True) + "\n")
    (OUT / "template-web.nstl.yaml").write_text(yaml.safe_dump(template_example(3), sort_keys=False))
    for op in OPERATORS:
        for rep in range(4):
            r = apply(base, op, seed_for("example", op.id, rep))
            if r:
                (OUT / f"mutant-{op.id.lower()}.json").write_text(
                    json.dumps({"operator": op.id, "class": op.cls, "expected_rules": list(op.expected), "site": r[1],
                                "document": r[0]}, indent=1, sort_keys=True) + "\n")
                break
    print(len(list(OUT.iterdir())), "files")


if __name__ == "__main__":
    main()
