#!/usr/bin/env python3
"""Processing time of the layered checker and of translation plus NSTL verification as Gateway API inputs grow.

Inputs are generated, not sampled: Gateways, N HTTPRoutes with two path rules each, one Service per ten routes, all
under the reserved name example.test. Two layouts: `spread` puts ten routes on each of N/10 HTTP listeners (one host
name each); `dense` puts every route on one listener, which is the worst case for NSTL's pairwise route rules. Each
point is the minimum process CPU time over three repetitions; the dense layout stops at DENSE_MAX routes. Writes results/independent/v2/scaling.csv.
"""
from __future__ import annotations

import csv
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gwbench.fixtures import REFERENCE_DAY  # noqa: E402
from gwbench.translate import translate  # noqa: E402
from gwsem import check  # noqa: E402
from nstl.verifier import verify  # noqa: E402

NS = "scale"
SIZES = (10, 30, 100, 300, 1000, 3000)
DENSE_MAX = 1000  # NSTL compares routes of one listener pairwise; 3000 dense routes take minutes per repetition
REPS = 3
OUT = ROOT / "results" / "independent" / "v2" / "scaling.csv"


def docs(n: int, layout: str) -> list[dict]:
    """The CRD caps a Gateway at 64 listeners, so the spread layout uses one Gateway per 50 listeners."""
    n_listeners = max(1, n // 10) if layout == "spread" else 1
    out = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}]
    for g in range((n_listeners + 49) // 50):
        out.append({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                    "metadata": {"name": f"gw{g}", "namespace": NS},
                    "spec": {"gatewayClassName": "conformance", "listeners": [
                        {"name": f"l{i}", "port": 80, "protocol": "HTTP", "hostname": f"h{i}.example.test"}
                        for i in range(50 * g, min(n_listeners, 50 * (g + 1)))]}})
    for s in range(max(1, n // 10)):
        out.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": f"svc{s}", "namespace": NS},
                    "spec": {"ports": [{"name": "http", "port": 8080}]}})
    for r in range(n):
        li = r // 10 if layout == "spread" else 0
        out.append({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                    "metadata": {"name": f"r{r}", "namespace": NS},
                    "spec": {"parentRefs": [{"name": f"gw{li // 50}", "sectionName": f"l{li}"}],
                             "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": f"/r{r}/{k}"}}],
                                        "backendRefs": [{"name": f"svc{r // 10}", "port": 8080}]}
                                       for k in ("a", "b")]}})
    return out


def cpu(fn) -> float:
    best = float("inf")
    for _ in range(REPS):
        c0 = time.process_time()
        fn()
        best = min(best, time.process_time() - c0)
    return best


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for layout in ("spread", "dense"):
        for n in SIZES:
            if layout == "dense" and n > DENSE_MAX:
                continue
            d = docs(n, layout)
            t_gw = cpu(lambda: check(d))
            t_tr = cpu(lambda: translate(d, REFERENCE_DAY))
            doc = translate(d, REFERENCE_DAY).doc
            t_v = cpu(lambda: verify(doc))
            n_found = len(check(d))
            assert n_found == 0, (layout, n, check(d)[:3])
            rows.append({"layout": layout, "routes": n, "objects": len(d), "gwsem_s": f"{t_gw:.5f}",
                         "translate_s": f"{t_tr:.5f}", "nstl_verify_s": f"{t_v:.5f}", "gwsem_findings": n_found})
            print(rows[-1], flush=True)
    with open(OUT, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    for layout in ("spread", "dense"):
        rs = [r for r in rows if r["layout"] == layout and r["routes"] >= 100]
        x = np.log([r["routes"] for r in rs])
        for c in ("gwsem_s", "nstl_verify_s"):
            slope = np.polyfit(x, np.log([float(r[c]) for r in rs]), 1)[0]
            print(f"{layout} {c} log-log slope over n >= 100: {slope:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
