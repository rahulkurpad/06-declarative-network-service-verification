#!/usr/bin/env python3
"""Run the mutation benchmark and the scaling study; write raw results under results/raw/."""
from __future__ import annotations

import csv
import hashlib
import json
import platform
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from nstl.baselines import BASELINES  # noqa: E402
from nstl.generator import generate, generate_dense, template_example  # noqa: E402
from nstl.mutation import OPERATORS, apply, seed_for  # noqa: E402
from nstl.template import expand  # noqa: E402
from nstl.verifier import errors, verify  # noqa: E402

N_BASES = 50
BASE_SEED0 = 1000
SIZES = [12, 20, 30, 45, 60]
REPS = 2
PAIRS_PER_BASE = 12
SCALE_SIZES = [10, 25, 50, 100, 200, 400, 800, 1600]
SCALE_SEEDS = [7001, 7002, 7003]
TIMING_REPEATS = 5
DENSITY_SIZES = [20, 40, 80, 160, 320, 640, 1280]
TOOLS = {"verifier": lambda d: errors(verify(d)), "verifier_core": lambda d: errors(verify(d, extended=False)),
         **BASELINES}
SCALE_TOOLS = {**TOOLS, "verifier_semantic": lambda d: errors(verify(d, families=("LB", "RT", "TL", "HC", "DP", "PL")))}
DENSITY_TOOLS = ["verifier", "verifier_semantic", "schema_only", "simulated_probe", "local_lint"]
OUT = ROOT / "results" / "raw"


def digest(doc: dict) -> str:
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]


def evaluate(doc: dict) -> dict[str, tuple[list[str], int]]:
    out = {}
    for name, fn in TOOLS.items():
        t0 = time.perf_counter_ns()
        findings = fn(doc)
        dt = (time.perf_counter_ns() - t0) // 1000
        out[name] = (sorted({f.rule for f in findings}), dt, len(findings))
    return out


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    bases = []
    for i in range(N_BASES):
        seed, size = BASE_SEED0 + i, SIZES[i % len(SIZES)]
        bases.append((f"base-{i:03d}", seed, size, generate(seed, size)))

    rows: list[dict] = []
    manifest: list[dict] = []
    pair_rows: list[dict] = []

    def emit(mid, bid, size, kind, op, cls, expected, doc, site):
        manifest.append({"mutant_id": mid, "base_id": bid, "size": size, "kind": kind, "op": op, "cls": cls,
                         "site": site, "doc_sha256_16": digest(doc)})
        res = evaluate(doc)
        for tool, (rules, dt, n) in res.items():
            found = set(rules)
            if kind == "pair":
                attributed = int(all(found & set(e.split("|")) for e in expected))
            else:
                attributed = int(bool(found & set(expected))) if expected else 0
            rows.append({"mutant_id": mid, "base_id": bid, "size": size, "kind": kind, "op": op, "cls": cls,
                         "tool": tool, "detected": int(n > 0), "n_findings": n, "rules": ";".join(rules),
                         "attributed": attributed, "runtime_us": dt})

    for bid, seed, size, base in bases:
        emit(f"{bid}:clean", bid, size, "clean", "CLEAN", "CLEAN", (), base, "")
        for op in OPERATORS:
            for rep in range(REPS):
                r = apply(base, op, seed_for(bid, op.id, rep))
                if r is None:
                    continue
                mdoc, site = r
                kind = "benign" if op.benign else ("gap" if op.cls == "GP" else "single")
                emit(f"{bid}:{op.id}:{rep}", bid, size, kind, op.id, op.cls, op.expected, mdoc, site)
        faults = [o for o in OPERATORS if not o.benign and o.cls != "GP"]
        rng = random.Random(seed_for(bid, "PAIRS", 0))
        made = 0
        tries = 0
        while made < PAIRS_PER_BASE and tries < 200:
            tries += 1
            a, b = rng.sample(faults, 2)
            if a.cls == b.cls:
                continue
            seed_a = rng.getrandbits(48)
            r1 = apply(base, a, seed_a)
            if r1 is None:
                continue
            seed_b = rng.getrandbits(48)
            r2 = apply(r1[0], b, seed_b)
            if r2 is None:
                continue
            expected = ("|".join(a.expected), "|".join(b.expected))
            emit(f"{bid}:PAIR:{made}", bid, size, "pair", f"{a.id}+{b.id}", f"{a.cls}+{b.cls}", expected, r2[0],
                 f"{r1[1]} ; {r2[1]}")
            after_a = {f.rule for f in TOOLS["verifier"](r1[0])}
            in_pair = {f.rule for f in TOOLS["verifier"](r2[0])}
            pair_rows.append({
                "mutant_id": f"{bid}:PAIR:{made}", "op_a": a.id, "op_b": b.id, "seed_a": seed_a, "seed_b": seed_b,
                "site_a": r1[1], "site_b": r2[1], "rules_after_a": ";".join(sorted(after_a)),
                "rules_pair": ";".join(sorted(in_pair)),
                "a_found_alone": int(bool(after_a & set(a.expected))),
                "a_found_in_pair": int(bool(in_pair & set(a.expected))),
                "b_found_in_pair": int(bool(in_pair & set(b.expected))),
                "both_attributed": int(bool(in_pair & set(a.expected)) and bool(in_pair & set(b.expected)))})
            made += 1

    with open(OUT / "detections.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    with open(OUT / "mutants.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(manifest[0]))
        w.writeheader()
        w.writerows(manifest)
    with open(OUT / "pairs.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(pair_rows[0]))
        w.writeheader()
        w.writerows(pair_rows)
    with open(ROOT / "data" / "bases_manifest.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["base_id", "seed", "n_services", "n_load_balancers", "n_routes", "n_policies", "doc_sha256_16"])
        for bid, seed, size, d in bases:
            w.writerow([bid, seed, len(d["services"]), len(d["load_balancers"]),
                        sum(len(li["routes"]) for lb in d["load_balancers"] for li in lb["listeners"]),
                        len(d["policies"]), digest(d)])
    print(f"detections: {len(rows)} rows, mutants: {len(manifest)}")

    scale_rows = []
    for n in SCALE_SIZES:
        for seed in SCALE_SEEDS:
            doc = generate(seed, n)
            nroutes = sum(len(li["routes"]) for lb in doc["load_balancers"] for li in lb["listeners"])
            for name, fn in SCALE_TOOLS.items():
                times = []
                for _ in range(TIMING_REPEATS):
                    t0 = time.perf_counter()
                    findings = fn(doc)
                    times.append((time.perf_counter() - t0) * 1000)
                clean = int(not findings)
                scale_rows.append({"n_services": len(doc["services"]), "n_routes": nroutes,
                                   "n_policies": len(doc["policies"]), "seed": seed, "tool": name,
                                   "runtime_ms": round(statistics.median(times), 3), "clean": clean})
            tt = template_example(replicas=n)
            t_exp, t_ver = [], []
            for _ in range(TIMING_REPEATS):
                t0 = time.perf_counter()
                core = expand(tt)
                t1 = time.perf_counter()
                findings = errors(verify(core))
                t2 = time.perf_counter()
                t_exp.append((t1 - t0) * 1000)
                t_ver.append((t2 - t1) * 1000)
            scale_rows.append({"n_services": n + 1, "n_routes": 2, "n_policies": 2 * n, "seed": seed,
                               "tool": "template_expand", "runtime_ms": round(statistics.median(t_exp), 3), "clean": ""})
            scale_rows.append({"n_services": n + 1, "n_routes": 2, "n_policies": 2 * n, "seed": seed,
                               "tool": "template_verify", "runtime_ms": round(statistics.median(t_ver), 3),
                               "clean": int(not findings)})
        print("scaled", n)
    with open(OUT / "scaling.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(scale_rows[0]))
        w.writeheader()
        w.writerows(scale_rows)

    density_rows = []
    for n in DENSITY_SIZES:
        for seed in SCALE_SEEDS:
            doc = generate_dense(seed, n)
            nroutes = sum(len(li["routes"]) for lb in doc["load_balancers"] for li in lb["listeners"])
            for name in DENSITY_TOOLS:
                fn = SCALE_TOOLS[name]
                times = []
                for _ in range(TIMING_REPEATS):
                    t0 = time.perf_counter()
                    findings = fn(doc)
                    times.append((time.perf_counter() - t0) * 1000)
                density_rows.append({"n_services": len(doc["services"]), "n_routes": nroutes, "seed": seed,
                                     "tool": name, "runtime_ms": round(statistics.median(times), 3),
                                     "clean": int(not findings)})
        print("density", n)
    with open(OUT / "density.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(density_rows[0]))
        w.writeheader()
        w.writerows(density_rows)

    from importlib.metadata import version
    import numpy
    import scipy
    env = {"python": platform.python_version(), "implementation": platform.python_implementation(),
           "system": platform.system(), "machine": platform.machine(),
           "jsonschema": version("jsonschema"),
           "numpy": numpy.__version__, "scipy": scipy.__version__, "pyyaml": version("pyyaml"),
           "n_bases": N_BASES, "sizes": SIZES, "reps": REPS, "pairs_per_base": PAIRS_PER_BASE,
           "scale_sizes": SCALE_SIZES, "density_sizes": DENSITY_SIZES, "scale_seeds": SCALE_SEEDS, "timing_repeats": TIMING_REPEATS,
           "n_operators": len(OPERATORS)}
    (OUT / "environment.json").write_text(json.dumps(env, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
