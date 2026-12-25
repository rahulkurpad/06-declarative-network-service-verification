"""Independent oracles for parts of the reference semantics.

Nothing here imports `nstl.semantics` or `nstl.verifier`. Each oracle answers a question by enumerating concrete
requests or flows, by a regular expression, by a linear scan, or by a graph library, so it shares no code with the
closed-form functions it is compared against. The oracles check the semantics module and a few rules. They do not
check the fault model: the operators, the expected rule identifiers and the labels still come from the author.
"""
from __future__ import annotations

import re
from itertools import product

import networkx as nx

METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")


def host_regex(pattern: str | None) -> re.Pattern:
    """None matches every host; a leading `*.` matches exactly one label; anything else matches itself."""
    if pattern is None:
        return re.compile(r".*")
    if pattern.startswith("*."):
        return re.compile(r"[^.]+" + re.escape(pattern[1:]))
    return re.compile(re.escape(pattern))


def path_regex(prefix: str | None) -> re.Pattern:
    """A prefix matches the path itself and everything below it on a segment boundary."""
    if prefix is None or prefix == "/":
        return re.compile(r"/.*")
    return re.compile(re.escape(prefix) + r"(/.*)?")


def instances(patterns: list[str | None]) -> list[str]:
    """Concrete hosts that distinguish the given patterns: each exact name, one- and two-label wildcard fills,
    the wildcard suffix itself, and one unrelated host."""
    out: set[str] = {"unrelated.invalid"}
    for p in patterns:
        if p is None:
            continue
        if p.startswith("*."):
            suffix = p[2:]
            out.update({f"w1.{suffix}", f"w2.w1.{suffix}", suffix})
        else:
            out.add(p)
            out.add("w1." + p)
    return sorted(out)


def path_instances(prefixes: list[str | None]) -> list[str]:
    out: set[str] = {"/", "/zz"}
    for p in prefixes:
        if p is None or p == "/":
            continue
        out.update({p, p + "/x", p + "x", p + "/x/y"})
    return sorted(out)


class Universe:
    """A finite set of concrete requests built from the patterns that occur in a comparison."""

    def __init__(self, hosts, paths, methods=METHODS):
        self.requests = list(product(hosts, paths, methods))

    def matched(self, m: dict) -> frozenset:
        h, p = host_regex(m.get("host")), path_regex(m.get("path_prefix"))
        ms = m.get("methods")
        return frozenset(r for r in self.requests
                         if h.fullmatch(r[0]) and p.fullmatch(r[1]) and (ms is None or r[2] in ms))


def universe_for(matches: list[dict]) -> Universe:
    return Universe(instances([m.get("host") for m in matches]), path_instances([m.get("path_prefix") for m in matches]))


def covers(a: dict, b: dict, u: Universe) -> bool:
    return u.matched(b) <= u.matched(a)


def intersects(a: dict, b: dict, u: Universe) -> bool:
    return bool(u.matched(a) & u.matched(b))


def dead_routes(routes: list[dict]) -> set[str]:
    """Routes that match at least one request but never have the smallest priority number for any request."""
    if not routes:
        return set()
    u = universe_for([r["match"] for r in routes])
    sets = {r["name"]: u.matched(r["match"]) for r in routes}
    pri = {r["name"]: r["priority"] for r in routes}
    dead = set()
    for n, reqs in sets.items():
        if not reqs:
            continue
        if all(any(pri[o] < pri[n] and req in sets[o] for o in sets if o != n) for req in reqs):
            dead.add(n)
    return dead


def decide(policies: list[dict], src: str, dst: str, port: int, default: str) -> str:
    """Linear scan: collect applicable rules, take the smallest priority number, a deny wins a tie."""
    app = [r for r in policies if r["src"] in (src, "*") and r["dst"] in (dst, "*") and r["port"] in (port, "*")]
    if not app:
        return default
    best = min(r["priority"] for r in app)
    return "deny" if any(r["effect"] == "deny" for r in app if r["priority"] == best) else "allow"


def has_dependency_cycle(services: list[dict]) -> bool:
    names = {s["name"] for s in services}
    g = nx.DiGraph()
    g.add_nodes_from(names)
    for s in services:
        for d in s["depends_on"]:
            if d["service"] in names:
                g.add_edge(s["name"], d["service"])
    return not nx.is_directed_acyclic_graph(g)


def denied_flows(doc: dict) -> tuple[set[str], set[str]]:
    """Dependency flows and balancer-to-member flows that the policy denies, named like the verifier names them."""
    svc = {s["name"]: s for s in doc["services"]}
    ports = {n: {li["port"] for li in s["listeners"]} for n, s in svc.items()}
    pol, dflt = doc["policies"], doc["default_policy"]
    dep, lbm = set(), set()
    for s in doc["services"]:
        for d in s["depends_on"]:
            if d["service"] in svc and decide(pol, s["name"], d["service"], d["port"], dflt) == "deny":
                dep.add(f"{s['name']}->{d['service']}:{d['port']}")
    for lb in doc["load_balancers"]:
        for p in lb["pools"]:
            for m in p["members"]:
                if m["service"] in svc and m["port"] in ports[m["service"]]:
                    if decide(pol, lb["name"], m["service"], m["port"], dflt) == "deny":
                        lbm.add(f"{lb['name']}->{m['service']}:{m['port']}")
    return dep, lbm
