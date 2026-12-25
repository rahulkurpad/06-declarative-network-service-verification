#!/usr/bin/env python3
"""Replay the two-fault mutants that the verifier did not attribute twice and record why.

Each miss is rebuilt from its base seed and the operator seeds in results/raw/pairs.csv. The script then checks, on the
combined document, which cause applies and writes results/summary/pair_misses.csv:

  first_fault_moot      the first fault's rule is raised per pool member, and the second operator renamed that member
                        to an undefined service, so the flow the first fault concerned no longer exists
  masked_by_empty_pool  the first fault's rule compares a health check with the pool's members, and the second
                        operator emptied the pool, so the bad check stays in the document but nothing examines it
  second_fault_absent   the second operator's change produces no fault in the combined document
  other                 none of the checks explains the miss
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nstl.generator import generate  # noqa: E402
from nstl.mutation import BY_ID, apply  # noqa: E402
from nstl.semantics import health_compatible  # noqa: E402
from nstl.verifier import errors, verify  # noqa: E402

BASE_SEED0 = 1000
SIZES = [12, 20, 30, 45, 60]


def rules_of(doc: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in errors(verify(doc)):
        out.setdefault(f.rule, []).append(f.path)
    return out


def pool_of(doc: dict, path: str) -> dict | None:
    lb_name, pool_name = path.split("/")[0], path.split("/")[-1]
    for lb in doc["load_balancers"]:
        for p in lb["pools"]:
            if lb["name"] == lb_name and p["name"] == pool_name:
                return p
    return None


def classify(row: dict, base: dict) -> tuple[str, str]:
    a, b = BY_ID[row["op_a"]], BY_ID[row["op_b"]]
    r1 = apply(base, a, int(row["seed_a"]))
    r2 = apply(r1[0], b, int(row["seed_b"]))
    after_a, pair = rules_of(r1[0]), rules_of(r2[0])
    if row["a_found_in_pair"] == "0":
        for rule in a.expected:
            for path in after_a.get(rule, []):
                if rule == "PL004":
                    lb_name, rest = path.split("->")
                    svc, port = rest.rsplit(":", 1)
                    still = any(m["service"] == svc and str(m["port"]) == port for lb in r2[0]["load_balancers"]
                                if lb["name"] == lb_name for pl in lb["pools"] for m in pl["members"])
                    if not still:
                        return "first_fault_moot", (f"{rule} is raised per pool member, and the second operator renamed the "
                                                  f"member {svc}:{port} to an undefined service, so no member is left to check")
                if rule.startswith("HC"):
                    p = pool_of(r2[0], path)
                    if p is not None and not p["members"]:
                        return "masked_by_empty_pool", f"{rule} compares the health check with the pool's members, and the pool has none"
    if row["b_found_in_pair"] == "0":
        p = pool_of(r2[0], row["site_b"])
        if b.id == "HC-PROTO-MISMATCH" and p is not None and p.get("health_check"):
            hc = p["health_check"]
            ok = all(health_compatible(hc["protocol"], li["protocol"]) for m in p["members"]
                     for s in r2[0]["services"] if s["name"] == m["service"]
                     for li in s["listeners"] if li["port"] == hc["port"])
            if ok:
                return "second_fault_absent", ("the second operator flips the check protocol against the upstream protocol it "
                                        "finds, which the first operator had already flipped, so the check matches the members")
    return "other", ""


def main() -> int:
    rows = list(csv.DictReader(open(ROOT / "results" / "raw" / "pairs.csv", newline="")))
    out = []
    for r in rows:
        if r["both_attributed"] == "1":
            continue
        i = int(r["mutant_id"].split(":")[0].split("-")[1])
        base = generate(BASE_SEED0 + i, SIZES[i % len(SIZES)])
        cause, why = classify(r, base)
        out.append({"mutant_id": r["mutant_id"], "op_a": r["op_a"], "op_b": r["op_b"], "site_a": r["site_a"],
                    "site_b": r["site_b"], "cause": cause, "explanation": why})
    path = ROOT / "results" / "summary" / "pair_misses.csv"
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["mutant_id", "op_a", "op_b", "site_a", "site_b", "cause", "explanation"])
        w.writeheader()
        w.writerows(out)
    for o in out:
        print(o["mutant_id"], o["op_a"], "+", o["op_b"], "->", o["cause"], "|", o["explanation"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
