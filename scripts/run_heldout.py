#!/usr/bin/env python3
"""Run the checkers on the held-out Gateway API v1.2.1 examples and score them against their upstream labels.

The held-out set (data/independent/heldout/) is the standard-channel `examples/` tree and `hack/invalid-examples/`.
Its only labels come from `hack/test-crds-validation.sh`: an example object must be admitted by the API server and
an invalid-example file must be rejected. So only the admission-level checkers are scored: the API server dry run,
the schema and admission layers of `gwsem`, NSTL's SCH001 on the translated document, and egctl's local validation.
The reference and semantic layers of `gwsem` and the other NSTL rules are run on the examples and their findings
are counted, but nothing upstream says whether those findings are right, so they are not scored.

Refuses to run unless FREEZE_V2.json exists and the held-out files and labels match it. Writes
results/independent/v2/heldout/{objects.csv,groups.csv,summary.json}. Needs .tools/ (kube-apiserver, etcd, kubectl,
egctl) like run_independent.py.
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import yaml  # noqa: E402

from gwbench.fixtures import REFERENCE_DAY  # noqa: E402
from gwbench.translate import translate  # noqa: E402
from gwsem import check as gw_check  # noqa: E402
from gwsem import cel as gw_cel, schema as gw_schema  # noqa: E402
from gwsem.model import key  # noqa: E402
from nstl.verifier import verify  # noqa: E402
from run_independent import TOOLS, UP, egctl_case, masked_rules, nstl_case  # noqa: E402

HO = ROOT / "data" / "independent" / "heldout"
SRC = HO / "gateway-api-v1.2.1"
OUT = ROOT / "results" / "independent" / "v2" / "heldout"
GW_KINDS = {"Gateway", "HTTPRoute", "GRPCRoute", "ReferenceGrant", "GatewayClass"}


def check_freeze() -> None:
    for cmd in (["build_independent_corpus.py", "--check"], ["fetch_gateway_api.py", "--check"],
                ["build_heldout.py", "--check"]):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / cmd[0]), *cmd[1:]], capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"{cmd[0]} --check failed: {r.stdout}{r.stderr}")
    if not (ROOT / "data" / "independent" / "FREEZE_V2.json").exists():
        sys.exit("FREEZE_V2.json is missing; freeze revision 2 before running on the held-out set")


def load(rel: str) -> list[dict]:
    return [d for d in yaml.safe_load_all((SRC / rel).read_text()) if isinstance(d, dict)]


def groups() -> dict[str, list[str]]:
    """Files that are applied together: each example subdirectory, and each top-level example file on its own.

    A group also gets the namespace manifests of its directory, as `kubectl apply --recursive` would have created
    them first.
    """
    out: dict[str, list[str]] = {}
    ex = SRC / "examples" / "standard"
    top_ns = [str(p.relative_to(SRC)) for p in ex.glob("0-namespaces.yaml")]
    for f in sorted(ex.glob("*.yaml")):
        rel = str(f.relative_to(SRC))
        out[rel] = sorted(set(top_ns + [rel]))
    for d in sorted(p for p in ex.iterdir() if p.is_dir()):
        out[str(d.relative_to(SRC))] = sorted(str(p.relative_to(SRC)) for p in d.glob("*.yaml"))
    for f in sorted((SRC / "hack" / "invalid-examples" / "standard").rglob("*.yaml")):
        rel = str(f.relative_to(SRC))
        out[rel] = [rel]
    return out


def admission(objs: list[dict]) -> dict[int, tuple[bool, str]]:
    from kube_admission import Admission

    res = {}
    with Admission(TOOLS) as a:
        a.kubectl(["apply", "-f", str(UP / "config" / "crd" / "standard")])
        a.kubectl(["wait", "--for", "condition=established", "crd", "--all", "--timeout=120s"])
        nss = {(o.get("metadata") or {}).get("namespace") for o in objs} | \
              {(o.get("metadata") or {}).get("name") for o in objs if o.get("kind") == "Namespace"}
        for ns in sorted(n for n in nss if n and n != "default"):
            a.kubectl(["create", "namespace", ns], check=False)

        def one(item):
            i, o = item
            ok, msg = a.dry_run(o)
            return i, (ok, " ".join(msg.split())[:300])

        with ThreadPoolExecutor(max_workers=8) as ex:
            for i, r in ex.map(one, list(enumerate(objs))):
                res[i] = r
    return res


def main() -> int:
    check_freeze()
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    labels = list(csv.DictReader(open(HO / "labels.csv")))
    files = sorted({lb["file"] for lb in labels})
    objs, where = [], []
    for rel in files:
        for o in load(rel):
            if o.get("kind") in GW_KINDS:
                objs.append(o)
                where.append(rel)
    adm = admission(objs)
    grp = groups()
    group_of = {}
    for g, members in grp.items():
        for rel in members:
            if g == rel or not g.endswith(".yaml"):
                group_of.setdefault(rel, g)
    mask = masked_rules()
    nstl_by_group = {g: nstl_case([d for rel in members for d in load(rel)], [], mask) for g, members in grp.items()}
    rows = []
    for i, o in enumerate(objs):
        c0 = time.process_time()
        sch = gw_schema.check(o)
        cel = gw_cel.check(o)
        c1 = time.process_time()
        nr = nstl_by_group[group_of[where[i]]]["rules"].get(key(o), [])
        sch_nstl = [r for r in nr if r == "SCH001"]
        rows.append({"file": where[i], "object": key(o), "kind": o.get("kind"), "admitted": int(adm[i][0]),
                     "admission_message": adm[i][1], "gw_schema": "|".join(sorted({f.rule for f in sch})),
                     "gw_admission": "|".join(sorted({f.message for f in cel})),
                     "nstl_schema": int(bool(sch_nstl)) if o.get("kind") in ("Gateway", "HTTPRoute") else "",
                     "gw_cpu_s": f"{c1 - c0:.6f}"})
    with open(OUT / "objects.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

    grows = []

    def one_group(item):
        g, members = item
        docs = [d for rel in members for d in load(rel)]
        return g, members, docs, egctl_case(docs, [])

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(one_group, sorted(grp.items())))
    for g, members, docs, eg in results:
        fs = gw_check(docs)
        tr = translate(docs, REFERENCE_DAY)
        nf = [f for f in verify(tr.doc) if not f.rule.startswith("ERR") and f.rule not in mask]
        grows.append({"group": g, "files": "|".join(members), "objects": len(docs),
                      "gw_refs": "|".join(sorted(f"{f.rule}:{f.object}" for f in fs if f.layer == "refs")),
                      "gw_semantic": "|".join(sorted(f"{f.rule}:{f.object}" for f in fs if f.layer == "semantic")),
                      "nstl_rules": "|".join(sorted({f.rule for f in nf})),
                      "translator_events": "|".join(sorted({e["code"] for e in tr.events})),
                      "egctl_error": eg["error"][:200],
                      "egctl_flags": "|".join(sorted(f"{o}:{x}" for o, fl in eg["objects"].items() for x in fl))})
    with open(OUT / "groups.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(grows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(grows)

    # scoring against the upstream labels
    by_file = defaultdict(list)
    for r in rows:
        by_file[r["file"]].append(r)
    eg_by_file = {g: x for g, x in ((r["group"], r) for r in grows)}
    score = {"admitted_objects": {}, "rejected_files": {}}
    ok_labels = [lb for lb in labels if lb["unit"] == "object"]
    bad_labels = [lb for lb in labels if lb["unit"] == "file"]

    def obj_row(lb):
        return next(r for r in by_file[lb["file"]] if r["object"] == lb["object"])

    checks = {
        "admission": lambda r: not r["admitted"],
        "gw_schema": lambda r: bool(r["gw_schema"]),
        "gw_admission": lambda r: bool(r["gw_admission"]),
        "gw_schema_or_admission": lambda r: bool(r["gw_schema"] or r["gw_admission"]),
        "nstl_schema": lambda r: r["nstl_schema"] == 1,
    }
    for name, f in checks.items():
        oks = [obj_row(lb) for lb in ok_labels]
        if name == "nstl_schema":
            oks = [r for r in oks if r["nstl_schema"] != ""]
        score["admitted_objects"][name] = {"n": len(oks), "flagged": sum(1 for r in oks if f(r))}
        bads = [lb for lb in bad_labels]
        flagged = 0
        n = 0
        for lb in bads:
            rs = by_file[lb["file"]]
            if name == "nstl_schema":
                rs = [r for r in rs if r["nstl_schema"] != ""]
                if not rs:
                    continue
            n += 1
            flagged += any(f(r) for r in rs)
        score["rejected_files"][name] = {"n": n, "flagged": flagged}
    eg_bad = [eg_by_file[lb["file"]] for lb in bad_labels]
    score["rejected_files"]["egctl"] = {"n": len(eg_bad), "flagged": sum(1 for r in eg_bad if r["egctl_error"]
                                                                         or r["egctl_flags"])}
    ex_groups = [r for r in grows if r["group"].startswith("examples/")]
    score["examples_unscored"] = {
        "groups": len(ex_groups),
        "gw_refs_by_rule": dict(Counter(t.split(":")[0] for r in ex_groups for t in r["gw_refs"].split("|") if t)),
        "gw_semantic_by_rule": dict(Counter(t.split(":")[0] for r in ex_groups for t in r["gw_semantic"].split("|")
                                            if t)),
        "nstl_by_rule": dict(Counter(x for r in ex_groups for x in r["nstl_rules"].split("|") if x)),
        "egctl_error_groups": sum(1 for r in ex_groups if r["egctl_error"]),
    }
    disagree = [r for r in rows if bool(r["gw_schema"] or r["gw_admission"]) != (not r["admitted"])]
    score["gw_vs_apiserver"] = {"objects": len(rows), "disagree": len(disagree),
                                "examples": [{k: r[k] for k in ("file", "object", "admitted", "gw_schema",
                                                                 "gw_admission", "admission_message")}
                                             for r in disagree[:20]]}
    score["counts"] = {"files": len(files), "objects": len(objs), "admitted_labels": len(ok_labels),
                       "rejected_labels": len(bad_labels)}
    score["runtime_s"] = round(time.time() - t0, 1)
    score["evaluated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (OUT / "summary.json").write_text(json.dumps(score, indent=1, sort_keys=True) + "\n")
    print(json.dumps({k: score[k] for k in ("admitted_objects", "rejected_files", "gw_vs_apiserver")}, indent=1)[:3000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
