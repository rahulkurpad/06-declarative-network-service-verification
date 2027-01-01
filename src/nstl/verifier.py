"""Static verifier for NSTL core documents.

Rules are grouped in families (SCH, LB, RT, TL, HC, DP, PL). Each rule has a stable identifier so that
a detection can be attributed to an injected fault class. Thirty-five rules form the core set. Three more
(LB007, LB008, RT008) are extension rules that target the missing-rule gap operators;
`verify(..., extended=False)` runs the core set only.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator

from .semantics import (SECURE_PROTOCOLS, TIER_RANK, TLS_RANK, PolicyIndex, cert_covers, fqdn, first_route,
                        health_compatible, hosts_intersect, is_catch_all, match_covers, match_intersects,
                        upstream_compatible)

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schema" / "nstl.schema.json"
FAMILIES = ("SCH", "LB", "RT", "TL", "HC", "DP", "PL")

RULES = {
    "SCH001": "document violates the NSTL JSON Schema",
    "LB001": "pool has no members",
    "LB002": "pool member names an undefined service",
    "LB003": "pool member port is not a listener of the member service",
    "LB004": "weighted pool whose member weights are all zero",
    "LB005": "pool lists the same member twice",
    "LB006": "duplicate name in a shared namespace",
    "LB007": "two listeners on one port are not distinct (different protocols, or a shared host name)",
    "LB008": "pool is not referenced by any route of its load balancer",
    "RT001": "route is shadowed by an earlier route that covers its match",
    "RT002": "overlapping routes share a priority and differ in action",
    "RT003": "route forwards to an undefined pool",
    "RT004": "listener has no catch-all route",
    "RT005": "redirects form a loop",
    "RT006": "forward action has total weight zero",
    "RT007": "redirect within the document targets a scheme with no listener on the load balancer",
    "RT008": "route host is not served by any host name of its listener",
    "TL001": "minimum TLS version below 1.2",
    "TL002": "certificate does not cover a listener hostname",
    "TL003": "certificate expired at the reference day",
    "TL004": "secure listener lacks TLS settings or names an undefined certificate",
    "TL005": "pool upstream protocol differs from the member listener protocol",
    "TL006": "weak certificate key",
    "TL007": "member certificate does not cover the member service name under https upstream",
    "HC001": "health-check timeout is not shorter than the interval",
    "HC002": "health-check port is not a listener of a member service",
    "HC003": "health-check protocol is incompatible with the member listener",
    "HC004": "http or https health check without a path",
    "HC005": "pool has no health check",
    "DP001": "dependency cycle",
    "DP002": "dependency names an undefined service",
    "DP003": "dependency points to a shallower tier",
    "DP004": "policy denies a declared dependency flow",
    "DP005": "dependency port is not a listener of the target",
    "PL001": "overlapping allow and deny rules share a priority",
    "PL002": "rule is dead because an earlier rule covers it",
    "PL003": "rule names an undefined principal",
    "PL004": "policy denies a load balancer to member flow",
}


EXTENSION_RULES = frozenset({"LB007", "LB008", "RT008"})


def family(rule: str) -> str:
    return "SCH" if rule.startswith("SCH") else rule[:2]


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    message: str

    @property
    def family(self) -> str:
        return family(self.rule)


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def schema_findings(doc: dict, limit: int = 25) -> list[Finding]:
    out = []
    for err in _validator().iter_errors(doc):
        out.append(Finding("SCH001", "/".join(str(p) for p in err.absolute_path), err.message[:160]))
        if len(out) >= limit:
            break
    return out


class Ctx:
    def __init__(self, doc: dict):
        self.doc = doc
        self.services = {s["name"]: s for s in doc.get("services", [])}
        self.lbs = doc.get("load_balancers", [])
        self.certs = {c["name"]: c for c in doc.get("certificates", [])}
        self.ref_day = doc.get("reference_day", 0)
        self.policies = doc.get("policies", [])
        self.policy = PolicyIndex(self.policies, doc.get("default_policy", "deny"))
        self.principals = set(self.services) | {lb["name"] for lb in self.lbs}
        self.ports = {n: {li["port"]: li for li in s["listeners"]} for n, s in self.services.items()}


def check_lb(c: Ctx):
    seen: dict[str, int] = {}
    for s in c.doc.get("services", []):
        seen[s["name"]] = seen.get(s["name"], 0) + 1
    for lb in c.lbs:
        seen[lb["name"]] = seen.get(lb["name"], 0) + 1
    for n, k in seen.items():
        if k > 1:
            yield Finding("LB006", n, f"name {n} defined {k} times among services and load balancers")
    for lb in c.lbs:
        names: dict[str, int] = {}
        for p in lb["pools"]:
            names[p["name"]] = names.get(p["name"], 0) + 1
        for n, k in names.items():
            if k > 1:
                yield Finding("LB006", f"{lb['name']}/pools/{n}", f"pool name {n} defined {k} times")
        on_port: dict[int, list[dict]] = {}
        for li in lb["listeners"]:
            on_port.setdefault(li["port"], []).append(li)
        for port, ls in on_port.items():
            clash = [(a, b) for i, a in enumerate(ls) for b in ls[i + 1:] if not _distinct(a, b)]
            if clash:
                a, b = clash[0]
                yield Finding("LB007", f"{lb['name']}/listeners",
                              f"port {port}: listeners {a['name']} and {b['name']} are not distinct")
        used = {ref["pool"] for li in lb["listeners"] for r in li["routes"] if r["action"]["type"] == "forward"
                for ref in r["action"]["pools"]}
        for p in lb["pools"]:
            path = f"{lb['name']}/pools/{p['name']}"
            if p["name"] not in used:
                yield Finding("LB008", path, "no route forwards to this pool")
            members = p["members"]
            if not members:
                yield Finding("LB001", path, "pool has no members")
            seen_m: set = set()
            for m in members:
                key = (m["service"], m["port"])
                if key in seen_m:
                    yield Finding("LB005", path, f"member {m['service']}:{m['port']} listed twice")
                seen_m.add(key)
                s = c.services.get(m["service"])
                if s is None:
                    yield Finding("LB002", path, f"member service {m['service']} is not defined")
                elif m["port"] not in c.ports[m["service"]]:
                    yield Finding("LB003", path, f"{m['service']} has no listener on port {m['port']}")
            if members and p["algorithm"] == "weighted" and sum(m["weight"] for m in members) == 0:
                yield Finding("LB004", path, "all member weights are zero")


def _distinct(a: dict, b: dict) -> bool:
    """Listeners sharing a port are distinct when they use one protocol and no host name is served by both."""
    if a["protocol"] != b["protocol"]:
        return False
    return not ({h.lower() for h in a.get("hostnames") or []} & {h.lower() for h in b.get("hostnames") or []})


def _redirect_loop(lb: dict, listener: dict, route: dict) -> bool:
    start = (listener["name"], route["name"])
    cur_l, cur_r = listener, route
    for _ in range(sum(len(li["routes"]) for li in lb["listeners"]) + 2):
        t = cur_r["action"]["redirect_to"]
        nxt = next((li for li in lb["listeners"] if li["protocol"] == t["scheme"]), None)
        if nxt is None:
            return False
        nr = first_route(nxt["routes"], t["host"], t["path"], "GET")
        if nr is None or nr["action"]["type"] != "redirect" or nr["action"]["redirect_to"].get("external"):
            return False
        if (nxt["name"], nr["name"]) == start:
            return True
        cur_l, cur_r = nxt, nr
    return False


def check_rt(c: Ctx):
    for lb in c.lbs:
        pools = {p["name"] for p in lb["pools"]}
        for li in lb["listeners"]:
            routes = li["routes"]
            base = f"{lb['name']}/{li['name']}"
            rnames: dict[str, int] = {}
            for r in routes:
                rnames[r["name"]] = rnames.get(r["name"], 0) + 1
            for n, k in rnames.items():
                if k > 1:
                    yield Finding("LB006", f"{base}/{n}", f"route name {n} defined {k} times")
            for r in routes:
                for q in routes:
                    if q is not r and q["priority"] < r["priority"] and match_covers(q["match"], r["match"]):
                        yield Finding("RT001", f"{base}/{r['name']}", f"shadowed by {q['name']}")
                        break
            by_pri: dict[int, list[dict]] = {}
            for r in routes:
                by_pri.setdefault(r["priority"], []).append(r)
            for pri, grp in by_pri.items():
                for i in range(len(grp)):
                    for j in range(i + 1, len(grp)):
                        a, b = grp[i], grp[j]
                        if match_intersects(a["match"], b["match"]) and a["action"] != b["action"]:
                            yield Finding("RT002", f"{base}/{a['name']}", f"{a['name']} and {b['name']} tie at {pri}")
            served = li.get("hostnames")
            for r in routes:
                h = r["match"].get("host")
                if h is not None and served and not any(hosts_intersect(h, x) for x in served):
                    yield Finding("RT008", f"{base}/{r['name']}", f"host {h} is not served by listener {li['name']}")
            if not any(is_catch_all(r["match"]) for r in routes):
                yield Finding("RT004", base, "no catch-all route")
            for r in routes:
                act = r["action"]
                if act["type"] == "forward":
                    for ref in act["pools"]:
                        if ref["pool"] not in pools:
                            yield Finding("RT003", f"{base}/{r['name']}", f"pool {ref['pool']} is not defined")
                    if sum(ref["weight"] for ref in act["pools"]) == 0:
                        yield Finding("RT006", f"{base}/{r['name']}", "forward weights sum to zero")
                elif act["type"] == "redirect" and not act["redirect_to"].get("external"):
                    t = act["redirect_to"]
                    if not any(x["protocol"] == t["scheme"] for x in lb["listeners"]):
                        yield Finding("RT007", f"{base}/{r['name']}", f"no {t['scheme']} listener on {lb['name']}")
                    elif _redirect_loop(lb, li, r):
                        yield Finding("RT005", f"{base}/{r['name']}", "redirect loop")


def _check_tls(c: Ctx, path: str, tls: dict | None, hostnames=None):
    if tls is None:
        yield Finding("TL004", path, "secure listener without tls settings")
        return
    if TLS_RANK[tls["min_version"]] < TLS_RANK["1.2"]:
        yield Finding("TL001", path, f"min_version {tls['min_version']} is below 1.2")
    cert = c.certs.get(tls["certificate"])
    if cert is None:
        yield Finding("TL004", path, f"certificate {tls['certificate']} is not defined")
    elif hostnames:
        missing = [h for h in hostnames if not cert_covers(cert, h)]
        if missing:
            yield Finding("TL002", path, f"certificate {cert['name']} does not cover {missing[0]}")


def check_tl(c: Ctx):
    for s in c.doc.get("services", []):
        for li in s["listeners"]:
            if li["protocol"] in SECURE_PROTOCOLS:
                yield from _check_tls(c, f"{s['name']}/{li['name']}", li.get("tls"))
    for lb in c.lbs:
        for li in lb["listeners"]:
            if li["protocol"] == "https":
                yield from _check_tls(c, f"{lb['name']}/{li['name']}", li.get("tls"), li["hostnames"])
        for p in lb["pools"]:
            path = f"{lb['name']}/pools/{p['name']}"
            bad = False
            san_bad = False
            for m in p["members"]:
                if m["service"] not in c.services:
                    continue
                li = c.ports[m["service"]].get(m["port"])
                if li is None:
                    continue
                if not upstream_compatible(p["upstream_protocol"], li["protocol"]):
                    bad = True
                elif p["upstream_protocol"] == "https" and li.get("tls"):
                    cert = c.certs.get(li["tls"]["certificate"])
                    if cert is not None and not cert_covers(cert, fqdn(m["service"])):
                        san_bad = True
            if bad:
                yield Finding("TL005", path, f"upstream {p['upstream_protocol']} does not match a member listener")
            if san_bad:
                yield Finding("TL007", path, "member certificate does not cover the member service name")
    for cert in c.certs.values():
        if cert["not_after"] < c.ref_day:
            yield Finding("TL003", cert["name"], f"expired at day {cert['not_after']}, reference day {c.ref_day}")
        k = cert["key"]
        if (k["type"] == "rsa" and k["bits"] < 2048) or (k["type"] == "ecdsa" and k["bits"] < 256):
            yield Finding("TL006", cert["name"], f"{k['type']} key with {k['bits']} bits")


def check_hc(c: Ctx):
    for lb in c.lbs:
        for p in lb["pools"]:
            path = f"{lb['name']}/pools/{p['name']}"
            hc = p.get("health_check")
            if hc is None:
                yield Finding("HC005", path, "pool has no health check")
                continue
            if hc["timeout_s"] >= hc["interval_s"]:
                yield Finding("HC001", path, f"timeout {hc['timeout_s']} >= interval {hc['interval_s']}")
            if hc["protocol"] in ("http", "https") and "path" not in hc:
                yield Finding("HC004", path, "health check without path")
            no_port = incompatible = False
            for m in p["members"]:
                if m["service"] not in c.services:
                    continue
                li = c.ports[m["service"]].get(hc["port"])
                if li is None:
                    no_port = True
                elif not health_compatible(hc["protocol"], li["protocol"]):
                    incompatible = True
            if no_port:
                yield Finding("HC002", path, f"health-check port {hc['port']} missing on a member")
            if incompatible:
                yield Finding("HC003", path, f"{hc['protocol']} check against a different listener protocol")


def _sccs(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on: set[str] = set()
    stack: list[str] = []
    out: list[list[str]] = []
    counter = 0
    for root in nodes:
        if root in index:
            continue
        work = [(root, iter(adj.get(root, [])))]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(adj.get(w, []))))
                    advanced = True
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                u = work[-1][0]
                low[u] = min(low[u], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                out.append(comp)
    return out


def check_dp(c: Ctx):
    adj: dict[str, list[str]] = {n: [] for n in c.services}
    selfloop: set[str] = set()
    for s in c.doc.get("services", []):
        for d in s["depends_on"]:
            path = f"{s['name']}->{d['service']}:{d['port']}"
            t = c.services.get(d["service"])
            if t is None:
                yield Finding("DP002", path, f"{d['service']} is not defined")
                continue
            adj[s["name"]].append(t["name"])
            if t["name"] == s["name"]:
                selfloop.add(s["name"])
            if d["port"] not in c.ports[t["name"]]:
                yield Finding("DP005", path, f"{t['name']} has no listener on port {d['port']}")
            if TIER_RANK[t["tier"]] < TIER_RANK[s["tier"]]:
                yield Finding("DP003", path, f"{s['tier']} depends on shallower tier {t['tier']}")
            if c.policy.decide(s["name"], t["name"], d["port"]) == "deny":
                yield Finding("DP004", path, "flow is denied by policy")
    for comp in _sccs(list(c.services), adj):
        if len(comp) > 1 or comp[0] in selfloop:
            yield Finding("DP001", ",".join(sorted(comp)[:4]), f"dependency cycle over {len(comp)} service(s)")


def check_pl(c: Ctx):
    rules = c.policies
    for r in rules:
        for end in ("src", "dst"):
            if r[end] != "*" and r[end] not in c.principals:
                yield Finding("PL003", r["name"], f"{end} {r[end]} is not defined")
    by_pri: dict[int, list[dict]] = {}
    for r in rules:
        by_pri.setdefault(r["priority"], []).append(r)
    from .semantics import rule_overlaps
    for pri, grp in by_pri.items():
        for i in range(len(grp)):
            for j in range(i + 1, len(grp)):
                a, b = grp[i], grp[j]
                if a["effect"] != b["effect"] and rule_overlaps(a, b):
                    yield Finding("PL001", a["name"], f"{a['name']} and {b['name']} conflict at priority {pri}")
    for r in rules:
        dead = False
        for k in PolicyIndex.generalisations(r["src"], r["dst"], r["port"]):
            for q in c.policy.buckets.get(k, ()):
                if q is not r and q["priority"] < r["priority"]:
                    dead = True
                    break
            if dead:
                break
        if dead:
            yield Finding("PL002", r["name"], "covered by a rule of higher precedence")
    for lb in c.lbs:
        for p in lb["pools"]:
            for m in p["members"]:
                if m["service"] in c.services and m["port"] in c.ports[m["service"]]:
                    if c.policy.decide(lb["name"], m["service"], m["port"]) == "deny":
                        yield Finding("PL004", f"{lb['name']}->{m['service']}:{m['port']}", "flow is denied by policy")


_CHECKS = {"LB": check_lb, "RT": check_rt, "TL": check_tl, "HC": check_hc, "DP": check_dp, "PL": check_pl}


def verify(doc: dict, families: tuple[str, ...] = FAMILIES, extended: bool = True) -> list[Finding]:
    """Run the enabled rule families. Rule failures are reported as ERR findings (never counted as detections).

    With extended=False the three rules in EXTENSION_RULES are dropped from the result.
    """
    out = _verify(doc, families)
    return out if extended else [f for f in out if f.rule not in EXTENSION_RULES]


def _verify(doc: dict, families: tuple[str, ...]) -> list[Finding]:
    out: list[Finding] = []
    if "SCH" in families:
        out.extend(schema_findings(doc))
    try:
        c = Ctx(doc)
    except (KeyError, TypeError, AttributeError) as exc:
        return out + [Finding("ERR001", "", f"context: {exc!r}")]
    for fam, fn in _CHECKS.items():
        if fam not in families:
            continue
        try:
            out.extend(fn(c))
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            out.append(Finding("ERR001", fam, f"{fam}: {exc!r}"))
    return out


def errors(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if not f.rule.startswith("ERR")]
