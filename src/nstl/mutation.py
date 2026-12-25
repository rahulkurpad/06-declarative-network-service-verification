"""Mutation operators over NSTL documents.

Each fault operator injects exactly one fault of a known class into a clean document. The `expected` tuple lists
the verifier rule identifiers that count as a correct attribution. Benign operators change a document without
changing its meaning; every checker should stay silent on them.

Gap operators inject faults that the 35-rule core set has no rule for. They come in two kinds:
`missing-rule` (a structural fault that a rule over the document alone can detect, so an extension rule
covers it and `expected` names it) and `unspecified-intent` (the document is valid under any reading unless the author's intent
is known, so no rule over the document can decide it).
"""
from __future__ import annotations

import copy
import hashlib
import random
from dataclasses import dataclass
from typing import Callable

from .semantics import SECURE_PROTOCOLS, first_route, is_catch_all

Mutator = Callable[[dict, random.Random], str | None]
GHOST_PORT = 9999


@dataclass(frozen=True)
class Operator:
    id: str
    cls: str
    expected: tuple[str, ...]
    fn: Mutator
    benign: bool = False
    gap_kind: str = ""


def _pools(doc):
    return [(lb, p) for lb in doc["load_balancers"] for p in lb["pools"]]


def _listeners(doc):
    return [(lb, li) for lb in doc["load_balancers"] for li in lb["listeners"]]


def _routes(doc):
    return [(lb, li, r) for lb, li in _listeners(doc) for r in li["routes"]]


def _forward_routes(doc):
    return [(lb, li, r) for lb, li, r in _routes(doc) if r["action"]["type"] == "forward"]


def _secure_listeners(doc):
    out = [(s["name"], li) for s in doc["services"] for li in s["listeners"]
           if li["protocol"] in SECURE_PROTOCOLS and "tls" in li]
    out += [(lb["name"], li) for lb, li in _listeners(doc) if li["protocol"] == "https" and "tls" in li]
    return out


def _allow_rules(doc):
    return [r for r in doc["policies"] if r["effect"] == "allow" and r["src"] != "*" and r["dst"] != "*"
            and r["port"] != "*"]


def _used_priorities(doc):
    return {r["priority"] for r in doc["policies"]}


def _add_allow(doc, src, dst, port):
    """Add an allow rule for the flow unless one exists, so a new dependency is not also a policy fault."""
    if any(r["effect"] == "allow" and (r["src"], r["dst"], r["port"]) == (src, dst, port) for r in doc["policies"]):
        return
    pri = max(r["priority"] for r in doc["policies"]) + 1
    doc["policies"].append({"name": f"allow-added-{len(doc['policies'])}", "priority": pri, "effect": "allow",
                            "src": src, "dst": dst, "port": port})


def _pick(rng, items):
    return rng.choice(items) if items else None


def lb_empty_pool(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _pools(doc) if p["members"]])
    if not c:
        return None
    c[1]["members"] = []
    return f"{c[0]['name']}/{c[1]['name']}"


def lb_dangling_member(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _pools(doc) if p["members"]])
    if not c:
        return None
    m = rng.choice(c[1]["members"])
    m["service"] = "ghost-" + m["service"]
    return f"{c[0]['name']}/{c[1]['name']}"


def lb_zero_weights(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _pools(doc) if p["algorithm"] == "weighted" and p["members"]])
    if not c:
        return None
    for m in c[1]["members"]:
        m["weight"] = 0
    return f"{c[0]['name']}/{c[1]['name']}"


def lb_bad_member_port(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _pools(doc) if p["members"]])
    if not c:
        return None
    rng.choice(c[1]["members"])["port"] = GHOST_PORT
    return f"{c[0]['name']}/{c[1]['name']}"


def lb_dup_member(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _pools(doc) if p["members"]])
    if not c:
        return None
    c[1]["members"].append(copy.deepcopy(rng.choice(c[1]["members"])))
    return f"{c[0]['name']}/{c[1]['name']}"


def rt_shadow(doc, rng):
    cands = []
    for lb, li, r in _forward_routes(doc):
        if r["match"].get("path_prefix", "/") == "/":
            continue
        pri = r["priority"] - 1
        if pri < 1 or any(x["priority"] == pri for x in li["routes"]):
            continue
        mine = {ref["pool"] for ref in r["action"]["pools"]}
        others = [p["name"] for p in lb["pools"] if p["name"] not in mine]
        if others:
            cands.append((lb, li, r, pri, others))
    c = _pick(rng, cands)
    if not c:
        return None
    lb, li, r, pri, others = c
    match = {"path_prefix": "/"}
    if r["match"].get("host") is not None:
        match["host"] = r["match"]["host"]
    li["routes"].append({"name": "r-shadow", "priority": pri, "match": match,
                         "action": {"type": "forward", "pools": [{"pool": rng.choice(others), "weight": 1}]}})
    return f"{lb['name']}/{li['name']}/{r['name']}"


def rt_same_priority(doc, rng):
    cands = []
    for lb, li in _listeners(doc):
        d = next((r for r in li["routes"] if is_catch_all(r["match"])), None)
        if d is None:
            continue
        for r in li["routes"]:
            if r is not d and r["action"] != d["action"]:
                cands.append((lb, li, r, d))
    c = _pick(rng, cands)
    if not c:
        return None
    c[2]["priority"] = c[3]["priority"]
    return f"{c[0]['name']}/{c[1]['name']}/{c[2]['name']}"


def rt_undefined_pool(doc, rng):
    c = _pick(rng, _forward_routes(doc))
    if not c:
        return None
    rng.choice(c[2]["action"]["pools"])["pool"] = "ghost-pool"
    return f"{c[0]['name']}/{c[1]['name']}/{c[2]['name']}"


def rt_no_default(doc, rng):
    cands = [(lb, li) for lb, li in _listeners(doc) if len(li["routes"]) > 1
             and any(is_catch_all(r["match"]) for r in li["routes"])]
    c = _pick(rng, cands)
    if not c:
        return None
    c[1]["routes"] = [r for r in c[1]["routes"] if not is_catch_all(r["match"])]
    return f"{c[0]['name']}/{c[1]['name']}"


def rt_redirect_loop(doc, rng):
    cands = []
    for lb, li, r in _routes(doc):
        if r["action"]["type"] != "redirect":
            continue
        t = r["action"]["redirect_to"]
        tl = next((x for x in lb["listeners"] if x["protocol"] == t["scheme"]), None)
        if tl is None:
            continue
        nr = first_route(tl["routes"], t["host"], t["path"], "GET")
        if nr is not None and nr["action"]["type"] == "forward":
            cands.append((lb, li, r, tl, nr))
    c = _pick(rng, cands)
    if not c:
        return None
    lb, li, r, tl, nr = c
    t = r["action"]["redirect_to"]
    nr["action"] = {"type": "redirect", "redirect_to": {"scheme": li["protocol"], "host": t["host"], "path": t["path"]}}
    return f"{lb['name']}/{tl['name']}/{nr['name']}"


def rt_zero_split(doc, rng):
    c = _pick(rng, _forward_routes(doc))
    if not c:
        return None
    for ref in c[2]["action"]["pools"]:
        ref["weight"] = 0
    return f"{c[0]['name']}/{c[1]['name']}/{c[2]['name']}"


def tl_weak_version(doc, rng):
    c = _pick(rng, _secure_listeners(doc))
    if not c:
        return None
    c[1]["tls"]["min_version"] = rng.choice(["1.0", "1.1"])
    return f"{c[0]}/{c[1]['name']}"


def tl_san_mismatch(doc, rng):
    certs = {x["name"]: x for x in doc["certificates"]}
    cands = [(lb, li) for lb, li in _listeners(doc) if li["protocol"] == "https" and li.get("tls", {}).get("certificate") in certs]
    c = _pick(rng, cands)
    if not c:
        return None
    certs[c[1]["tls"]["certificate"]]["subjects"] = ["unrelated.example.test"]
    return f"{c[0]['name']}/{c[1]['name']}"


def tl_expired(doc, rng):
    c = _pick(rng, [x for x in doc["certificates"] if x["not_after"] >= doc["reference_day"]])
    if not c:
        return None
    c["not_after"] = doc["reference_day"] - 1
    return c["name"]


def tl_missing_tls(doc, rng):
    c = _pick(rng, _secure_listeners(doc))
    if not c:
        return None
    del c[1]["tls"]
    return f"{c[0]}/{c[1]['name']}"


def tl_upstream_mismatch(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _pools(doc) if p["members"] and p["upstream_protocol"] in ("http", "https")])
    if not c:
        return None
    c[1]["upstream_protocol"] = "https" if c[1]["upstream_protocol"] == "http" else "http"
    return f"{c[0]['name']}/{c[1]['name']}"


def tl_weak_key(doc, rng):
    c = _pick(rng, doc["certificates"])
    if not c:
        return None
    c["key"] = {"type": "rsa", "bits": 1024}
    return c["name"]


def tl_upstream_san(doc, rng):
    svc = {s["name"]: s for s in doc["services"]}
    hit = False
    for _, p in _pools(doc):
        if p["upstream_protocol"] != "https":
            continue
        for m in p["members"]:
            s = svc.get(m["service"])
            li = next((x for x in s["listeners"] if x["port"] == m["port"]), None) if s else None
            if li and li["protocol"] == "https" and "tls" in li and li["tls"]["certificate"] == "svc-wild":
                hit = True
    if not hit:
        return None
    next(x for x in doc["certificates"] if x["name"] == "svc-wild")["subjects"] = ["*.other.test"]
    return "svc-wild"


def _hc_pools(doc):
    return [(lb, p) for lb, p in _pools(doc) if p.get("health_check") and p["members"]]


def hc_timeout(doc, rng):
    c = _pick(rng, _hc_pools(doc))
    if not c:
        return None
    hc = c[1]["health_check"]
    hc["timeout_s"] = hc["interval_s"] + rng.randint(0, 3)
    return f"{c[0]['name']}/{c[1]['name']}"


def hc_bad_port(doc, rng):
    c = _pick(rng, _hc_pools(doc))
    if not c:
        return None
    c[1]["health_check"]["port"] = GHOST_PORT
    return f"{c[0]['name']}/{c[1]['name']}"


def hc_proto_mismatch(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _hc_pools(doc) if p["upstream_protocol"] in ("http", "https")])
    if not c:
        return None
    hc = c[1]["health_check"]
    hc["protocol"] = "https" if c[1]["upstream_protocol"] == "http" else "http"
    hc.setdefault("path", "/healthz")
    return f"{c[0]['name']}/{c[1]['name']}"


def hc_remove(doc, rng):
    c = _pick(rng, _hc_pools(doc))
    if not c:
        return None
    del c[1]["health_check"]
    return f"{c[0]['name']}/{c[1]['name']}"


def hc_zero_threshold(doc, rng):
    c = _pick(rng, _hc_pools(doc))
    if not c:
        return None
    c[1]["health_check"][rng.choice(["healthy_threshold", "unhealthy_threshold"])] = 0
    return f"{c[0]['name']}/{c[1]['name']}"


def _deps(doc):
    return [(s, d) for s in doc["services"] for d in s["depends_on"]]


def dp_cycle(doc, rng):
    svc = {s["name"]: s for s in doc["services"]}
    cands = [(s, svc[d["service"]]) for s, d in _deps(doc) if d["service"] in svc and d["service"] != s["name"]]
    c = _pick(rng, cands)
    if not c:
        return None
    a, b = c
    port = rng.choice(a["listeners"])["port"]
    if any(x["service"] == a["name"] and x["port"] == port for x in b["depends_on"]):
        return None
    b["depends_on"].append({"service": a["name"], "port": port})
    _add_allow(doc, b["name"], a["name"], port)
    return f"{b['name']}->{a['name']}"


def dp_dangling(doc, rng):
    c = _pick(rng, _deps(doc))
    if not c:
        return None
    c[1]["service"] = "ghost-svc"
    return f"{c[0]['name']}->ghost-svc"


def dp_tier_inversion(doc, rng):
    data = [s for s in doc["services"] if s["tier"] == "data"]
    edge = [s for s in doc["services"] if s["tier"] == "edge"]
    if not data or not edge:
        return None
    d, e = rng.choice(data), rng.choice(edge)
    port = rng.choice(e["listeners"])["port"]
    d["depends_on"].append({"service": e["name"], "port": port})
    _add_allow(doc, d["name"], e["name"], port)
    return f"{d['name']}->{e['name']}"


def dp_bad_port(doc, rng):
    c = _pick(rng, _deps(doc))
    if not c:
        return None
    for r in doc["policies"]:
        if r["effect"] == "allow" and (r["src"], r["dst"], r["port"]) == (c[0]["name"], c[1]["service"], c[1]["port"]):
            r["port"] = GHOST_PORT
    c[1]["port"] = GHOST_PORT
    return f"{c[0]['name']}->{c[1]['service']}"


def pl_conflict(doc, rng):
    c = _pick(rng, _allow_rules(doc))
    if not c:
        return None
    doc["policies"].append({"name": "conflict-" + c["name"][:40], "priority": c["priority"], "effect": "deny",
                            "src": c["src"], "dst": c["dst"], "port": c["port"]})
    return c["name"]


def pl_shadow_deny(doc, rng):
    used = _used_priorities(doc)
    c = _pick(rng, [r for r in _allow_rules(doc) if r["priority"] - 1 >= 1 and r["priority"] - 1 not in used])
    if not c:
        return None
    doc["policies"].append({"name": "deny-" + c["name"][:40], "priority": c["priority"] - 1, "effect": "deny",
                            "src": c["src"], "dst": c["dst"], "port": c["port"]})
    return c["name"]


def pl_undefined_principal(doc, rng):
    c = _pick(rng, _allow_rules(doc))
    if not c:
        return None
    c["src"] = "ghost-src"
    return c["name"]


def _drop_rule(doc, src, dst, port):
    for i, r in enumerate(doc["policies"]):
        if r["effect"] == "allow" and (r["src"], r["dst"], r["port"]) == (src, dst, port):
            del doc["policies"][i]
            return r["name"]
    return None


def pl_remove_lb_allow(doc, rng):
    c = _pick(rng, [(lb["name"], m["service"], m["port"]) for lb, p in _pools(doc) for m in p["members"]])
    if not c:
        return None
    return _drop_rule(doc, *c)


def pl_remove_dep_allow(doc, rng):
    c = _pick(rng, [(s["name"], d["service"], d["port"]) for s, d in _deps(doc)])
    if not c:
        return None
    return _drop_rule(doc, *c)


def gp_dup_listener_port(doc, rng):
    c = _pick(rng, [(lb, li) for lb, li in _listeners(doc) if li["protocol"] == "http"
                    and any(x["port"] == 443 for x in lb["listeners"])])
    if not c:
        return None
    c[1]["port"] = 443
    return f"{c[0]['name']}/{c[1]['name']}"


def gp_dead_host_route(doc, rng):
    c = _pick(rng, [(lb, li, r) for lb, li, r in _routes(doc) if r["match"].get("host")])
    if not c:
        return None
    c[2]["match"]["host"] = "ghost.example.test"
    return f"{c[0]['name']}/{c[1]['name']}/{c[2]['name']}"


def gp_orphan_pool(doc, rng):
    c = _pick(rng, [(lb, p) for lb, p in _pools(doc) if p["members"]])
    if not c:
        return None
    twin = copy.deepcopy(c[1])
    twin["name"] = "pool-orphan"
    c[0]["pools"].append(twin)
    return f"{c[0]['name']}/pool-orphan"


def gp_overpermissive(doc, rng):
    doc["policies"].append({"name": "allow-everything", "priority": 60000, "effect": "allow", "src": "*",
                            "dst": "*", "port": "*"})
    return "allow-everything"


def gp_wrong_backend(doc, rng):
    cands = []
    for lb, li, r in _forward_routes(doc):
        if len(r["action"]["pools"]) != 1:
            continue
        cur = next((p for p in lb["pools"] if p["name"] == r["action"]["pools"][0]["pool"]), None)
        alts = [p["name"] for p in lb["pools"] if cur and p is not cur and p["upstream_protocol"] == cur["upstream_protocol"]
                and {m["port"] for m in p["members"]} == {m["port"] for m in cur["members"]}]
        if alts:
            cands.append((lb, li, r, alts))
    c = _pick(rng, cands)
    if not c:
        return None
    c[2]["action"]["pools"][0]["pool"] = rng.choice(c[3])
    return f"{c[0]['name']}/{c[1]['name']}/{c[2]['name']}"


def b_rename(doc, rng):
    s = rng.choice(doc["services"])
    old, new = s["name"], s["name"] + "-r"
    s["name"] = new
    for x in doc["services"]:
        for d in x["depends_on"]:
            if d["service"] == old:
                d["service"] = new
    for _, p in _pools(doc):
        for m in p["members"]:
            if m["service"] == old:
                m["service"] = new
    for r in doc["policies"]:
        for end in ("src", "dst"):
            if r[end] == old:
                r[end] = new
    return old


def b_shuffle(doc, rng):
    for key in ("services", "certificates", "load_balancers", "policies"):
        rng.shuffle(doc[key])
    for s in doc["services"]:
        rng.shuffle(s["depends_on"])
        rng.shuffle(s["listeners"])
    for lb in doc["load_balancers"]:
        rng.shuffle(lb["pools"])
        rng.shuffle(lb["listeners"])
        for p in lb["pools"]:
            rng.shuffle(p["members"])
        for li in lb["listeners"]:
            rng.shuffle(li["routes"])
    return "all"


def b_renumber(doc, rng):
    for _, _, r in _routes(doc):
        r["priority"] *= 3
        if r["priority"] > 65535:
            r["priority"] = 65535
    if max(r["priority"] for r in doc["policies"]) * 2 <= 65535:
        for r in doc["policies"]:
            r["priority"] *= 2
    return "priorities"


def b_tune(doc, rng):
    for _, li in _secure_listeners(doc):
        if li["tls"]["min_version"] == "1.2":
            li["tls"]["min_version"] = "1.3"
    for _, p in _pools(doc):
        if p["algorithm"] == "weighted":
            for m in p["members"]:
                m["weight"] = min(1000, m["weight"] * 2)
        if p.get("health_check"):
            p["health_check"]["interval_s"] += 10
    return "parameters"


def b_add_service(doc, rng):
    n = len(doc["services"])
    doc["services"].append({"name": f"data-iso-{n:03d}", "tier": "data", "depends_on": [],
                            "listeners": [{"name": "db", "port": 5432, "protocol": "tcp"}]})
    return f"data-iso-{n:03d}"


OPERATORS: list[Operator] = [
    Operator("LB-EMPTY-POOL", "LB", ("LB001",), lb_empty_pool),
    Operator("LB-DANGLING-MEMBER", "LB", ("LB002",), lb_dangling_member),
    Operator("LB-ZERO-WEIGHTS", "LB", ("LB004",), lb_zero_weights),
    Operator("LB-BAD-MEMBER-PORT", "LB", ("LB003",), lb_bad_member_port),
    Operator("LB-DUP-MEMBER", "LB", ("LB005",), lb_dup_member),
    Operator("RT-SHADOW", "RT", ("RT001",), rt_shadow),
    Operator("RT-SAME-PRIORITY", "RT", ("RT002",), rt_same_priority),
    Operator("RT-UNDEFINED-POOL", "RT", ("RT003",), rt_undefined_pool),
    Operator("RT-NO-DEFAULT", "RT", ("RT004",), rt_no_default),
    Operator("RT-REDIRECT-LOOP", "RT", ("RT005",), rt_redirect_loop),
    Operator("RT-ZERO-SPLIT", "RT", ("RT006",), rt_zero_split),
    Operator("TL-WEAK-VERSION", "TL", ("TL001",), tl_weak_version),
    Operator("TL-SAN-MISMATCH", "TL", ("TL002",), tl_san_mismatch),
    Operator("TL-EXPIRED", "TL", ("TL003",), tl_expired),
    Operator("TL-MISSING-TLS", "TL", ("TL004",), tl_missing_tls),
    Operator("TL-UPSTREAM-MISMATCH", "TL", ("TL005",), tl_upstream_mismatch),
    Operator("TL-WEAK-KEY", "TL", ("TL006",), tl_weak_key),
    Operator("TL-UPSTREAM-SAN", "TL", ("TL007",), tl_upstream_san),
    Operator("HC-TIMEOUT", "HC", ("HC001",), hc_timeout),
    Operator("HC-BAD-PORT", "HC", ("HC002",), hc_bad_port),
    Operator("HC-PROTO-MISMATCH", "HC", ("HC003",), hc_proto_mismatch),
    Operator("HC-REMOVE", "HC", ("HC005",), hc_remove),
    Operator("HC-ZERO-THRESHOLD", "HC", ("SCH001",), hc_zero_threshold),
    Operator("DP-CYCLE", "DP", ("DP001",), dp_cycle),
    Operator("DP-DANGLING", "DP", ("DP002",), dp_dangling),
    Operator("DP-TIER-INVERSION", "DP", ("DP003",), dp_tier_inversion),
    Operator("DP-BAD-PORT", "DP", ("DP005",), dp_bad_port),
    Operator("PL-CONFLICT", "PL", ("PL001",), pl_conflict),
    Operator("PL-SHADOW-DENY", "PL", ("PL002",), pl_shadow_deny),
    Operator("PL-UNDEFINED-PRINCIPAL", "PL", ("PL003",), pl_undefined_principal),
    Operator("PL-REMOVE-LB-ALLOW", "PL", ("PL004",), pl_remove_lb_allow),
    Operator("PL-REMOVE-DEP-ALLOW", "PL", ("DP004",), pl_remove_dep_allow),
    Operator("GP-DUP-LISTENER-PORT", "GP", ("LB007",), gp_dup_listener_port, gap_kind="missing-rule"),
    Operator("GP-DEAD-HOST-ROUTE", "GP", ("RT008",), gp_dead_host_route, gap_kind="missing-rule"),
    Operator("GP-ORPHAN-POOL", "GP", ("LB008",), gp_orphan_pool, gap_kind="missing-rule"),
    Operator("GP-OVERPERMISSIVE", "GP", (), gp_overpermissive, gap_kind="unspecified-intent"),
    Operator("GP-WRONG-BACKEND", "GP", (), gp_wrong_backend, gap_kind="unspecified-intent"),
    Operator("BN-RENAME", "BN", (), b_rename, True),
    Operator("BN-SHUFFLE", "BN", (), b_shuffle, True),
    Operator("BN-RENUMBER", "BN", (), b_renumber, True),
    Operator("BN-TUNE", "BN", (), b_tune, True),
    Operator("BN-ADD-SERVICE", "BN", (), b_add_service, True),
]
BY_ID = {o.id: o for o in OPERATORS}


def seed_for(base_id: str, op_id: str, rep: int) -> int:
    h = hashlib.sha256(f"{base_id}|{op_id}|{rep}".encode()).digest()
    return int.from_bytes(h[:8], "big")


def apply(doc: dict, op: Operator, seed: int) -> tuple[dict, str] | None:
    """Return (mutant, site) or None when the operator has no applicable site. The input is not modified."""
    work = copy.deepcopy(doc)
    site = op.fn(work, random.Random(seed))
    if site is None or work == doc:
        return None
    return work, site
