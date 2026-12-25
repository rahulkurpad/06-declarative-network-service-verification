#!/usr/bin/env python3
"""Evaluate the frozen independent Gateway API corpus with NSTL and two external checkers.

Checkers, all run on the same cases:
  nstl38 / nstl35   the NSTL verifier (all rules / core rules) on the translated document, masked rules removed
  nstl_schema       only SCH001 findings (JSON Schema validation of the translated document)
  nstl_semantic     only non-SCH findings (cross-resource rules)
  admission         Kubernetes v1.31.0 API server, server-side dry run with the v1.2.1 CRDs (OpenAPI + CEL)
  egctl             Envoy Gateway v1.2.1 `egctl x translate`, Gateway and HTTPRoute status conditions
  translator        the translator could not place the object (reference resolution failed)

Writes results/independent/raw/*.csv and results/independent/environment.json. Refuses to run when the frozen corpus
or the scoring tables differ from data/independent/FREEZE.json.
"""
from __future__ import annotations

import csv
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import yaml  # noqa: E402

from gwbench.corpus import IND, UP, build  # noqa: E402
from gwbench.fixtures import REFERENCE_DAY, runtime_secrets  # noqa: E402
from gwbench.gwapi import GATEWAY_CLASS, key, ns_of  # noqa: E402
from gwbench.translate import ANY_HOST, DEPENDENT_EVENTS, TRANSLATOR_NOTICED, translate  # noqa: E402
from nstl.verifier import EXTENSION_RULES, verify  # noqa: E402

TOOLS = ROOT / ".tools"
OUT = ROOT / "results" / "independent" / "raw"
SCORED_KINDS = ("Gateway", "HTTPRoute")
ADMIT_KINDS = ("Gateway", "HTTPRoute", "Service", "Secret", "ReferenceGrant", "GatewayClass")
EGCTL_CLASS = {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
               "metadata": {"name": GATEWAY_CLASS},
               "spec": {"controllerName": "gateway.envoyproxy.io/gatewayclass-controller"}}


def check_freeze() -> dict:
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_independent_corpus.py"), "--check"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("frozen corpus check failed: " + r.stdout + r.stderr)
    return json.loads((IND / "FREEZE.json").read_text())


def masked_rules() -> set[str]:
    return {r["rule"] for r in csv.DictReader(open(IND / "rule_mask.csv"))}


# ---- NSTL ----------------------------------------------------------------------------------------------------

def _sch_object(doc: dict, path: str, prov: dict) -> str | None:
    node, best = doc, None
    for part in [p for p in path.split("/") if p != ""]:
        try:
            node = node[int(part)] if isinstance(node, list) else node[part]
        except (KeyError, IndexError, ValueError, TypeError):
            break
        if isinstance(node, dict) and node.get("name") in prov:
            best = prov[node["name"]]
    return best


def _finding_object(f, doc: dict, prov: dict) -> str | None:
    if f.rule == "SCH001":
        return _sch_object(doc, f.path, prov)
    toks = re.split(r"/|->|:|,", f.path)
    for prefix in ("rt-", "pool-", "cert-", "gw-", "svc-"):
        for tk in toks:
            if tk.startswith(prefix) and tk in prov:
                return prov[tk]
    return None


def nstl_case(docs: list[dict], secrets: list[dict], mask: set[str]) -> dict:
    t = translate(docs + secrets, REFERENCE_DAY)
    per_obj: dict[str, set] = defaultdict(set)
    err = 0
    dropped = defaultdict(int)
    for f in verify(t.doc):
        if f.rule.startswith("ERR"):
            err += 1
            continue
        if f.rule in mask:
            dropped["masked"] += 1
            continue
        if any(s in re.split(r"/|->", f.path) for s in t.synthetic):
            dropped["synthetic-route"] += 1
            continue
        if f.rule == "TL002" and ANY_HOST in f.message:
            dropped["any-host-sentinel"] += 1
            continue
        obj = _finding_object(f, t.doc, t.prov)
        per_obj[obj or "?"].add(f.rule)
    dep = defaultdict(set)
    noticed = defaultdict(set)
    for e in t.events:
        if e["code"] in DEPENDENT_EVENTS:
            dep[e["object"]].add(e["code"])
        if e["code"] in TRANSLATOR_NOTICED:
            noticed[e["object"]].add(e["code"])
    return {"rules": {k: sorted(v) for k, v in per_obj.items()}, "err": err, "dropped": dict(dropped),
            "dependent": {k: sorted(v) for k, v in dep.items()}, "noticed": {k: sorted(v) for k, v in noticed.items()},
            "events": len(t.events)}


# ---- admission -----------------------------------------------------------------------------------------------

def cel_messages() -> list[str]:
    msgs = []
    for f in sorted((UP / "config" / "crd" / "standard").glob("*.yaml")):
        for m in re.finditer(r"- message: (.+?)\n\s+rule:", f.read_text(), re.S):
            msgs.append(" ".join(m.group(1).split()).strip("'\""))
    return sorted(set(msgs))


def admission_all(cases: list[dict], secrets: list[dict]) -> dict:
    from kube_admission import Admission

    cel = cel_messages()
    objs: dict[str, dict] = {}
    for c in cases:
        for o in c["docs"] + secrets:
            if o.get("kind") in ADMIT_KINDS:
                objs.setdefault(hashlib.sha256(json.dumps(o, sort_keys=True).encode()).hexdigest(), o)
    namespaces = sorted({ns_of(o) for o in objs.values()} | {"default"})
    res = {}
    with Admission(TOOLS) as a:
        a.kubectl(["apply", "-f", str(UP / "config" / "crd" / "standard")])
        a.kubectl(["wait", "--for", "condition=established", "crd", "--all", "--timeout=120s"])
        for ns in namespaces:
            if ns != "default":
                a.kubectl(["create", "namespace", ns], check=False)
        version = a.kubectl(["version", "-o", "json"]).stdout

        def one(item):
            h, o = item
            ok, msg = a.dry_run(o)
            layer = ""
            if not ok:
                layer = "cel" if any(m[:40] in " ".join(msg.split()) for m in cel) else "openapi"
            return h, {"admitted": ok, "message": " ".join(msg.split())[:400], "layer": layer}

        with ThreadPoolExecutor(max_workers=8) as ex:
            for h, r in ex.map(one, sorted(objs.items())):
                res[h] = r
    return {"by_hash": res, "objects": len(objs), "namespaces": namespaces, "cel_messages": len(cel),
            "version": json.loads(version)}


# ---- egctl ---------------------------------------------------------------------------------------------------

def _flag_conditions(conds: list[dict], listener: bool) -> list[str]:
    out = []
    for c in conds or []:
        t, s = c.get("type"), c.get("status")
        if t in ("Accepted", "ResolvedRefs") and s == "False":
            out.append(f"{t}={s}:{c.get('reason')}")
        if listener and t == "Conflicted" and s == "True":
            out.append(f"{t}={s}:{c.get('reason')}")
    return out


def egctl_case(docs: list[dict], secrets: list[dict]) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        yaml.safe_dump_all([EGCTL_CLASS] + docs + secrets, fh, sort_keys=False)
        path = fh.name
    r = subprocess.run([str(TOOLS / "egctl"), "x", "translate", "--from", "gateway-api", "--to", "gateway-api",
                        "-f", path, "-o", "json"], capture_output=True, text=True, timeout=300)
    Path(path).unlink()
    if r.returncode != 0:
        return {"error": r.stderr.strip()[:400], "objects": {}}
    out = json.loads(r.stdout)
    objs = {}
    for g in out.get("gateways") or []:
        st = g.get("status") or {}
        flags = _flag_conditions(st.get("conditions"), False)
        for li in st.get("listeners") or []:
            flags += [f"{li.get('name')}:{x}" for x in _flag_conditions(li.get("conditions"), True)]
        objs[key(dict(g, kind="Gateway"))] = flags
    for rt in out.get("httpRoutes") or []:
        parents = (rt.get("status") or {}).get("parents") or []
        flags = [x for p in parents for x in _flag_conditions(p.get("conditions"), False)]
        if not parents:
            flags.append("no-parent-status")
        objs[key(dict(rt, kind="HTTPRoute"))] = flags
    return {"error": "", "objects": objs}


# ---- main ----------------------------------------------------------------------------------------------------

def tool_version(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return (r.stdout or r.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unavailable"


def main() -> int:
    t0 = time.time()
    freeze = check_freeze()
    cases, labels, _ = build()
    secrets = runtime_secrets()
    mask = masked_rules()
    OUT.mkdir(parents=True, exist_ok=True)

    nstl = {c["case_id"]: nstl_case(c["docs"], secrets, mask) for c in cases}
    with ThreadPoolExecutor(max_workers=8) as ex:
        eg = dict(zip([c["case_id"] for c in cases], ex.map(lambda c: egctl_case(c["docs"], secrets), cases)))
    adm = admission_all(cases, secrets)

    def adm_of(case, obj_key):
        for o in case["docs"]:
            if key(o) == obj_key:
                return adm["by_hash"].get(hashlib.sha256(json.dumps(o, sort_keys=True).encode()).hexdigest())
        return None

    by_id = {c["case_id"]: c for c in cases}
    with open(OUT / "nstl_findings.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["case_id", "object", "rules38", "dependent_events", "noticed_events"])
        for cid, r in nstl.items():
            objs = set(r["rules"]) | set(r["dependent"]) | set(r["noticed"])
            for o in sorted(objs):
                w.writerow([cid, o, "|".join(r["rules"].get(o, [])), "|".join(r["dependent"].get(o, [])),
                            "|".join(r["noticed"].get(o, []))])
    with open(OUT / "egctl_status.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["case_id", "object", "flags", "error"])
        for cid, r in eg.items():
            if r["error"]:
                w.writerow([cid, "", "", r["error"]])
            for o, fl in sorted(r["objects"].items()):
                if o.split("/")[0] in SCORED_KINDS:
                    w.writerow([cid, o, "|".join(fl), ""])
    with open(OUT / "admission.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["case_id", "object", "admitted", "layer", "message"])
        for c in cases:
            for o in c["docs"]:
                if o.get("kind") in SCORED_KINDS:
                    a = adm_of(c, key(o))
                    if a is not None:
                        w.writerow([c["case_id"], key(o), int(a["admitted"]), a["layer"], a["message"]])
    with open(OUT / "case_summary.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["case_id", "nstl_err", "nstl_events", "masked", "synthetic_route", "any_host_sentinel",
                    "egctl_error"])
        for cid, r in nstl.items():
            d = r["dropped"]
            w.writerow([cid, r["err"], r["events"], d.get("masked", 0), d.get("synthetic-route", 0),
                        d.get("any-host-sentinel", 0), int(bool(eg[cid]["error"]))])
    env = {"python": platform.python_version(), "platform": platform.platform(),
           "kube_apiserver": tool_version([str(TOOLS / "kube-apiserver"), "--version"]),
           "etcd": tool_version([str(TOOLS / "etcd"), "--version"]),
           "kubectl": adm["version"].get("clientVersion", {}).get("gitVersion"),
           "kube_server": adm["version"].get("serverVersion", {}).get("gitVersion"),
           "egctl": tool_version([str(TOOLS / "egctl"), "version", "--remote=false"]),
           "gateway_api": "v1.2.1", "admission_objects": adm["objects"], "cel_messages": adm["cel_messages"],
           "freeze_utc": freeze["frozen_utc"], "evaluated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "runtime_s": round(time.time() - t0, 1), "extension_rules": sorted(EXTENSION_RULES)}
    from importlib.metadata import version
    env.update({p: version(p) for p in ("pyyaml", "jsonschema", "cryptography")})
    (ROOT / "results" / "independent" / "environment.json").write_text(json.dumps(env, indent=1, sort_keys=True)
                                                                      + "\n")
    print(json.dumps(env, indent=1))
    _ = by_id, labels
    return 0


if __name__ == "__main__":
    sys.exit(main())
