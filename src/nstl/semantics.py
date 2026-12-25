"""Reference semantics of NSTL: matching, precedence and policy decisions.

Both the static verifier and the probe simulator use these functions, so the two agree on what a
document means. Lower priority numbers take precedence for routes and policies.
"""
from __future__ import annotations

from itertools import product
from typing import Any, Iterable

TIER_RANK = {"edge": 0, "app": 1, "data": 2}
TLS_RANK = {"1.0": 0, "1.1": 1, "1.2": 2, "1.3": 3}
SECURE_PROTOCOLS = {"https", "tls"}
ALL_METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")


def fqdn(service: str) -> str:
    return f"{service}.svc.local"


def host_matches_pattern(pattern: str, host: str) -> bool:
    """A name matches a pattern exactly or through a single-label leftmost wildcard (RFC 9525, Sec. 6.3). DNS names compare case-insensitively."""
    pattern, host = pattern.lower(), host.lower()
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]
        if host.endswith(suffix):
            label = host[: -len(suffix)]
            return bool(label) and "." not in label and label != "*"
    return False


def host_covers(a: str | None, b: str | None) -> bool:
    """True if every request host matched by route host b is also matched by a (None means any host)."""
    if a is None:
        return True
    if b is None:
        return False
    return a.lower() == b.lower() or (not b.startswith("*.") and host_matches_pattern(a, b))


def hosts_intersect(a: str | None, b: str | None) -> bool:
    if a is None or b is None or a.lower() == b.lower():
        return True
    return host_matches_pattern(a, b) or host_matches_pattern(b, a)


def path_covers(p: str | None, q: str | None) -> bool:
    """Path prefixes match on segment boundaries: /a covers /a and /a/b but not /ab."""
    p = p or "/"
    q = q or "/"
    return p == "/" or q == p or q.startswith(p + "/")


def paths_intersect(p: str | None, q: str | None) -> bool:
    return path_covers(p, q) or path_covers(q, p)


def methods_cover(a: Iterable[str] | None, b: Iterable[str] | None) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    return set(b) <= set(a)


def methods_intersect(a: Iterable[str] | None, b: Iterable[str] | None) -> bool:
    if a is None or b is None:
        return True
    return bool(set(a) & set(b))


def match_covers(a: dict, b: dict) -> bool:
    return (host_covers(a.get("host"), b.get("host")) and path_covers(a.get("path_prefix"), b.get("path_prefix"))
            and methods_cover(a.get("methods"), b.get("methods")))


def match_intersects(a: dict, b: dict) -> bool:
    return (hosts_intersect(a.get("host"), b.get("host")) and paths_intersect(a.get("path_prefix"), b.get("path_prefix"))
            and methods_intersect(a.get("methods"), b.get("methods")))


def request_matches(match: dict, host: str, path: str, method: str) -> bool:
    h = match.get("host")
    if h is not None and not host_matches_pattern(h, host):
        return False
    if not path_covers(match.get("path_prefix"), path):
        return False
    m = match.get("methods")
    return m is None or method in m


def first_route(routes: list[dict], host: str, path: str, method: str) -> dict | None:
    """Lowest priority number wins; list order breaks ties (implementation-defined, flagged by the verifier)."""
    best = None
    for r in routes:
        if request_matches(r["match"], host, path, method) and (best is None or r["priority"] < best["priority"]):
            best = r
    return best


def is_catch_all(match: dict) -> bool:
    return match.get("host") is None and path_covers(match.get("path_prefix"), "/") and match.get("methods") is None


def cert_covers(cert: dict, host: str) -> bool:
    return any(host_matches_pattern(s, host) for s in cert["subjects"])


def listener_class(protocol: str) -> str:
    """Wire class of a service listener as seen by a proxy: tls is opaque TCP carrying TLS."""
    return {"http": "http", "https": "https", "tcp": "tcp", "tls": "tls"}[protocol]


def upstream_compatible(upstream: str, listener_protocol: str) -> bool:
    return upstream == listener_protocol


def health_compatible(hc_protocol: str, listener_protocol: str) -> bool:
    if hc_protocol == "tcp":
        return True
    return hc_protocol == listener_protocol


class PolicyIndex:
    """Constant-time policy decisions through a (src, dst, port) bucket index.

    Rule r applies to flow (s, d, p) when r.src in {s, *}, r.dst in {d, *} and r.port in {p, *}. The
    applicable rule with the smallest priority number decides; on equal priority a deny wins.
    """

    def __init__(self, policies: list[dict], default: str):
        self.default = default
        self.buckets: dict[tuple, list[dict]] = {}
        for r in policies:
            self.buckets.setdefault((r["src"], r["dst"], r["port"]), []).append(r)

    @staticmethod
    def generalisations(src: str, dst: str, port: Any) -> list[tuple]:
        return [k for k in product({src, "*"}, {dst, "*"}, {port, "*"})]

    def applicable(self, src: str, dst: str, port: Any) -> list[dict]:
        out: list[dict] = []
        for k in self.generalisations(src, dst, port):
            out.extend(self.buckets.get(k, ()))
        return out

    def decide(self, src: str, dst: str, port: int) -> str:
        rules = self.applicable(src, dst, port)
        if not rules:
            return self.default
        best = min(r["priority"] for r in rules)
        effects = {r["effect"] for r in rules if r["priority"] == best}
        return "deny" if "deny" in effects else effects.pop()


def rule_covers(a: dict, b: dict) -> bool:
    return ((a["src"] == "*" or a["src"] == b["src"]) and (a["dst"] == "*" or a["dst"] == b["dst"])
            and (a["port"] == "*" or a["port"] == b["port"]))


def rule_overlaps(a: dict, b: dict) -> bool:
    return ((a["src"] == "*" or b["src"] == "*" or a["src"] == b["src"])
            and (a["dst"] == "*" or b["dst"] == "*" or a["dst"] == b["dst"])
            and (a["port"] == "*" or b["port"] == "*" or a["port"] == b["port"]))
