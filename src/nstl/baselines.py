"""Baseline checkers compared with the verifier.

Each baseline maps a document to a list of Finding objects; a document is flagged when the list is non-empty.
  schema_only      JSON Schema validation only
  local_lint       single-object property checks, no name resolution and no cross-object reasoning
  ref_integrity    schema plus resolution of every name and port reference
  simulated_probe  synthetic requests run through a model of the declared network (reachability, routing, TLS, policy)

The simulated probe is not a traffic test. It never touches a network, and it calls the same matching, precedence and
policy functions in `semantics.py` as the verifier. A mistake in those functions is therefore shared by both, and the
probe is a second checking strategy over one set of semantics, not an independent oracle.
"""
from __future__ import annotations

from .semantics import (SECURE_PROTOCOLS, TLS_RANK, PolicyIndex, cert_covers, first_route, fqdn, health_compatible,
                        host_matches_pattern, is_catch_all, upstream_compatible)
from .verifier import Ctx, Finding, schema_findings


def schema_only(doc: dict) -> list[Finding]:
    return schema_findings(doc)


def local_lint(doc: dict) -> list[Finding]:
    out: list[Finding] = []
    ref = doc.get("reference_day", 0)
    for c in doc.get("certificates", []):
        if c["not_after"] < ref:
            out.append(Finding("LINT-EXPIRED", c["name"], "certificate expired"))
        k = c["key"]
        if (k["type"] == "rsa" and k["bits"] < 2048):
            out.append(Finding("LINT-KEY", c["name"], "weak key"))
    for s in doc.get("services", []):
        for li in s["listeners"]:
            if li["protocol"] in SECURE_PROTOCOLS:
                if "tls" not in li:
                    out.append(Finding("LINT-NOTLS", s["name"], "secure listener without tls"))
                elif TLS_RANK[li["tls"]["min_version"]] < 2:
                    out.append(Finding("LINT-TLSVER", s["name"], "old TLS"))
    for lb in doc.get("load_balancers", []):
        for li in lb["listeners"]:
            if li["protocol"] == "https":
                if "tls" not in li:
                    out.append(Finding("LINT-NOTLS", lb["name"], "secure listener without tls"))
                elif TLS_RANK[li["tls"]["min_version"]] < 2:
                    out.append(Finding("LINT-TLSVER", lb["name"], "old TLS"))
            for r in li["routes"]:
                a = r["action"]
                if a["type"] == "forward" and sum(x["weight"] for x in a["pools"]) == 0:
                    out.append(Finding("LINT-SPLIT", r["name"], "zero split"))
        for p in lb["pools"]:
            if not p["members"]:
                out.append(Finding("LINT-EMPTY", p["name"], "empty pool"))
            if p["algorithm"] == "weighted" and p["members"] and sum(m["weight"] for m in p["members"]) == 0:
                out.append(Finding("LINT-WEIGHT", p["name"], "zero weights"))
            hc = p.get("health_check")
            if hc is None:
                out.append(Finding("LINT-NOHC", p["name"], "no health check"))
            else:
                if hc["timeout_s"] >= hc["interval_s"]:
                    out.append(Finding("LINT-HCTIME", p["name"], "timeout >= interval"))
                if hc["protocol"] != "tcp" and "path" not in hc:
                    out.append(Finding("LINT-HCPATH", p["name"], "no path"))
    return out


def ref_integrity(doc: dict) -> list[Finding]:
    out = schema_findings(doc)
    try:
        c = Ctx(doc)
        names = [s["name"] for s in doc["services"]] + [lb["name"] for lb in doc["load_balancers"]]
        for n in set(names):
            if names.count(n) > 1:
                out.append(Finding("REF-DUP", n, "duplicate name"))
        for s in doc["services"]:
            for li in s["listeners"]:
                t = li.get("tls")
                if t and t["certificate"] not in c.certs:
                    out.append(Finding("REF-CERT", s["name"], "undefined certificate"))
            for d in s["depends_on"]:
                if d["service"] not in c.services:
                    out.append(Finding("REF-DEP", s["name"], "undefined dependency"))
                elif d["port"] not in c.ports[d["service"]]:
                    out.append(Finding("REF-DEPPORT", s["name"], "dependency port not exposed"))
        for lb in doc["load_balancers"]:
            pools = {p["name"] for p in lb["pools"]}
            for li in lb["listeners"]:
                t = li.get("tls")
                if t and t["certificate"] not in c.certs:
                    out.append(Finding("REF-CERT", lb["name"], "undefined certificate"))
                for r in li["routes"]:
                    a = r["action"]
                    if a["type"] == "forward":
                        for ref in a["pools"]:
                            if ref["pool"] not in pools:
                                out.append(Finding("REF-POOL", r["name"], "undefined pool"))
            for p in lb["pools"]:
                for m in p["members"]:
                    if m["service"] not in c.services:
                        out.append(Finding("REF-MEMBER", p["name"], "undefined member"))
                    elif m["port"] not in c.ports[m["service"]]:
                        out.append(Finding("REF-MEMBERPORT", p["name"], "member port not exposed"))
                    elif p.get("health_check") and p["health_check"]["port"] not in c.ports[m["service"]]:
                        out.append(Finding("REF-HCPORT", p["name"], "health-check port not exposed"))
        for r in doc["policies"]:
            for end in ("src", "dst"):
                if r[end] != "*" and r[end] not in c.principals:
                    out.append(Finding("REF-PRINCIPAL", r["name"], "undefined principal"))
    except (KeyError, TypeError, AttributeError) as exc:
        out.append(Finding("ERR001", "", repr(exc)))
    return out


def _sample_host(match_host: str | None, hostnames: list[str]) -> str:
    if match_host is None:
        return hostnames[0]
    if match_host.startswith("*."):
        return "probe" + match_host[1:]
    return match_host


def _probe_pool(c: Ctx, lb: dict, pool: dict, src: str) -> str | None:
    """Return a failure description if no member of the pool can serve a probe, else None."""
    hc = pool.get("health_check")
    weighted = pool["algorithm"] == "weighted"
    last = "no members"
    for m in pool["members"]:
        if weighted and m["weight"] == 0:
            last = "all weights zero"
            continue
        s = c.services.get(m["service"])
        if s is None:
            last = "member service missing"
            continue
        li = c.ports[m["service"]].get(m["port"])
        if li is None:
            last = "member port closed"
            continue
        if hc is not None:
            hl = c.ports[m["service"]].get(hc["port"])
            if hl is None or not health_compatible(hc["protocol"], hl["protocol"]):
                last = "health check fails"
                continue
        if c.policy.decide(src, m["service"], m["port"]) == "deny":
            last = "policy denies"
            continue
        if not upstream_compatible(pool["upstream_protocol"], li["protocol"]):
            last = "protocol mismatch"
            continue
        if pool["upstream_protocol"] == "https":
            cert = c.certs.get(li.get("tls", {}).get("certificate", ""))
            if cert is None or not cert_covers(cert, fqdn(m["service"])) or cert["not_after"] < c.ref_day:
                last = "upstream handshake fails"
                continue
        return None
    return last


def simulated_probe(doc: dict) -> list[Finding]:
    out: list[Finding] = []
    try:
        c = Ctx(doc)
        for lb in c.lbs:
            pools = {p["name"]: p for p in lb["pools"]}
            for li in lb["listeners"]:
                base = f"{lb['name']}/{li['name']}"
                if li["protocol"] == "https":
                    t = li.get("tls")
                    cert = c.certs.get(t["certificate"]) if t else None
                    for h in li["hostnames"]:
                        if cert is None or not cert_covers(cert, h) or cert["not_after"] < c.ref_day:
                            out.append(Finding("PROBE-TLS", base, f"handshake for {h} fails"))
                            break
                routes = li["routes"]
                if not any(is_catch_all(r["match"]) for r in routes):
                    if first_route(routes, li["hostnames"][0], "/probe-unrouted", "GET") is None:
                        out.append(Finding("PROBE-NOROUTE", base, "unrouted request"))
                for r in routes:
                    path = r["match"].get("path_prefix") or "/"
                    path = ("" if path == "/" else path) + "/probe"
                    host = _sample_host(r["match"].get("host"), li["hostnames"])
                    method = (r["match"].get("methods") or ["GET"])[0]
                    hit = first_route(routes, host, path, method)
                    if hit is None or hit["action"] != r["action"]:
                        out.append(Finding("PROBE-MISROUTE", f"{base}/{r['name']}", "request reaches another action"))
                        continue
                    act = r["action"]
                    if act["type"] == "forward":
                        live = [x for x in act["pools"] if x["weight"] > 0]
                        if not live:
                            out.append(Finding("PROBE-NOPOOL", f"{base}/{r['name']}", "zero split"))
                        for ref in live:
                            p = pools.get(ref["pool"])
                            if p is None:
                                out.append(Finding("PROBE-NOPOOL", f"{base}/{r['name']}", "pool missing"))
                                continue
                            why = _probe_pool(c, lb, p, lb["name"])
                            if why:
                                out.append(Finding("PROBE-BACKEND", f"{base}/{r['name']}", why))
                    elif act["type"] == "redirect":
                        cur = r
                        seen = set()
                        for _ in range(8):
                            t = cur["action"]["redirect_to"]
                            nl = next((x for x in lb["listeners"] if x["protocol"] == t["scheme"]), None)
                            if nl is None:
                                out.append(Finding("PROBE-REDIRECT", f"{base}/{r['name']}", "no target listener"))
                                break
                            nr = first_route(nl["routes"], t["host"], t["path"], "GET")
                            if nr is None or nr["action"]["type"] != "redirect":
                                break
                            key = (nl["name"], nr["name"])
                            if key in seen:
                                out.append(Finding("PROBE-REDIRECT", f"{base}/{r['name']}", "redirect loop"))
                                break
                            seen.add(key)
                            cur = nr
        for s in doc["services"]:
            for d in s["depends_on"]:
                t = c.services.get(d["service"])
                path = f"{s['name']}->{d['service']}:{d['port']}"
                if t is None or d["port"] not in c.ports[t["name"]]:
                    out.append(Finding("PROBE-DEP", path, "target unreachable"))
                elif c.policy.decide(s["name"], t["name"], d["port"]) == "deny":
                    out.append(Finding("PROBE-DEP", path, "policy denies"))
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        out.append(Finding("PROBE-CRASH", "", repr(exc)))
    return out


BASELINES = {"schema_only": schema_only, "local_lint": local_lint, "ref_integrity": ref_integrity,
             "simulated_probe": simulated_probe}
