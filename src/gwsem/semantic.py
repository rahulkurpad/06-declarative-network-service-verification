"""Cross-resource semantic layer: listener conflicts, route kinds and route attachment.

Specification text (Gateway API v1.2.1, gateway_types.go unless noted):
- Listeners on one port must be distinct (:72-:157). Same-port listeners are distinct when they all use HTTP and have
  unique host names, when they use HTTPS or TLS and have unique host names, or when they mix TCP and UDP with no
  protocol repeated on a port. Otherwise they are Conflicted, with ProtocolConflict (:1031) when the protocols clash
  and HostnameConflict (:1026) when the host names do.
- A RouteGroupKind must correspond to route kinds compatible with the listener protocol; an unsupported kind gives
  ResolvedRefs False with InvalidRouteKinds (:550, :1134). With no kinds, the protocol decides (:547). This checker
  treats HTTPRoute and GRPCRoute as the kinds for HTTP and HTTPS, TLSRoute for TLS, TCPRoute for TCP and UDPRoute for
  UDP, which is the standard and experimental route set of v1.2.1. Support for other kinds is implementation-specific.
- allowedRoutes.namespaces.from is Same (default), All or Selector (:566-:603); a Selector matches Namespace labels.
- A parentRef whose sectionName or port matches no listener gives NoMatchingParent (shared_types.go:336). A route no
  selected listener admits gives NotAllowedByListeners (:326). A route whose host names meet no admitting listener's
  gives NoMatchingListenerHostname (:330). A listener wildcard matches one or more labels (gateway_types.go:272).
- Listener.TLS "is required if the Protocol field is HTTPS or TLS" (:292). The CRD has no rule for it, so it is
  checked here and reported with the field-documentation text instead of a condition reason.
"""
from __future__ import annotations

from .model import GW_GROUP, Finding, Store, key, ns_of

KINDS_FOR_PROTOCOL = {
    "HTTP": {(GW_GROUP, "HTTPRoute"), (GW_GROUP, "GRPCRoute")},
    "HTTPS": {(GW_GROUP, "HTTPRoute"), (GW_GROUP, "GRPCRoute")},
    "TLS": {(GW_GROUP, "TLSRoute")},
    "TCP": {(GW_GROUP, "TCPRoute")},
    "UDP": {(GW_GROUP, "UDPRoute")},
}
HOSTNAME_PROTOCOLS = {"HTTP", "HTTPS", "TLS"}


def _wild(h: str) -> bool:
    return h.startswith("*.")


def _suffix_match(wild: str, host: str) -> bool:
    """`*.example.com` matches a name with at least one label in front of `.example.com`, never `example.com`."""
    suffix = wild[1:]
    return host.endswith(suffix) and len(host) > len(suffix)


def hosts_intersect(listener: str | None, route: str | None) -> bool:
    if not listener or not route:
        return True
    if not _wild(listener) and not _wild(route):
        return listener == route
    if _wild(listener) and not _wild(route):
        return _suffix_match(listener, route)
    if _wild(route) and not _wild(listener):
        return _suffix_match(route, listener)
    return route.endswith(listener[1:]) or listener.endswith(route[1:])


def listener_kinds(listener: dict) -> tuple[set, list]:
    """(admitted (group, kind) pairs, kinds the listener names that its protocol cannot carry)."""
    supported = KINDS_FOR_PROTOCOL.get(listener.get("protocol"), set())
    named = ((listener.get("allowedRoutes") or {}).get("kinds")) or []
    if not named:
        return set(supported), []
    pairs = [((k.get("group") if k.get("group") is not None else GW_GROUP), k.get("kind")) for k in named]
    return {p for p in pairs if p in supported}, [p for p in pairs if p not in supported]


def _selector_matches(sel: dict | None, labels: dict) -> bool:
    if sel is None:
        return False
    for k, v in (sel.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in sel.get("matchExpressions") or []:
        op, k, vals = e.get("operator"), e.get("key"), e.get("values") or []
        if op == "In" and labels.get(k) not in vals:
            return False
        if op == "NotIn" and k in labels and labels[k] in vals:
            return False
        if op == "Exists" and k not in labels:
            return False
        if op == "DoesNotExist" and k in labels:
            return False
    return True


def admits(store: Store, gw: dict, listener: dict, route: dict) -> bool:
    kinds, _ = listener_kinds(listener)
    group = (route.get("apiVersion") or "").split("/")[0]
    if (group, route.get("kind")) not in kinds:
        return False
    ns = ((listener.get("allowedRoutes") or {}).get("namespaces")) or {}
    frm = ns.get("from") or "Same"
    if frm == "All":
        return True
    if frm == "Same":
        return ns_of(route) == ns_of(gw)
    if frm == "Selector":
        return _selector_matches(ns.get("selector"), store.ns_labels.get(ns_of(route), {}))
    return False


def parent_gateway(store: Store, route: dict, pref: dict) -> dict | None:
    if (pref.get("group") or GW_GROUP) != GW_GROUP or (pref.get("kind") or "Gateway") != "Gateway":
        return None
    return store.get("Gateway", pref.get("namespace") or ns_of(route), pref.get("name"))


def attachment(store: Store, route: dict, pref: dict) -> tuple[str | None, list[dict]]:
    """(rule id of the failure or None, listeners of the parent Gateway the route attaches to through this parentRef).

    The checks run in the order the reasons are defined: NoMatchingParent, then NotAllowedByListeners, then
    NoMatchingListenerHostname.
    """
    gw = parent_gateway(store, route, pref)
    if gw is None:
        return "GT010", []
    sel = [x for x in (gw.get("spec") or {}).get("listeners") or []
           if (not pref.get("sectionName") or x.get("name") == pref["sectionName"])
           and (pref.get("port") in (None, 0) or x.get("port") == pref["port"])]
    if not sel:
        return "GT010", []
    allowed = [x for x in sel if admits(store, gw, x, route)]
    if not allowed:
        return "GT011", []
    hosts = (route.get("spec") or {}).get("hostnames") or []
    if hosts:
        allowed = [x for x in allowed if x.get("protocol") not in HOSTNAME_PROTOCOLS
                   or any(hosts_intersect(x.get("hostname"), h) for h in hosts)]
        if not allowed:
            return "GT012", []
    return None, allowed


def _distinct_protocols(a: str, b: str) -> bool:
    return a == b or {a, b} == {"HTTPS", "TLS"} or {a, b} == {"TCP", "UDP"}


def listener_conflicts(gw: dict) -> list[tuple[str, str, str]]:
    """(rule id, listener name, other listener name) for every non-distinct pair on one port."""
    ls = (gw.get("spec") or {}).get("listeners") or []
    out = []
    for i, a in enumerate(ls):
        for b in ls[i + 1:]:
            if a.get("port") != b.get("port"):
                continue
            pa, pb = a.get("protocol"), b.get("protocol")
            if not _distinct_protocols(pa, pb):
                out.append(("GT002", a.get("name"), b.get("name")))
            elif pa == pb and pa in ("TCP", "UDP"):
                out.append(("GT002", a.get("name"), b.get("name")))
            elif pa in HOSTNAME_PROTOCOLS and pb in HOSTNAME_PROTOCOLS and \
                    (a.get("hostname") or "") == (b.get("hostname") or ""):
                out.append(("GT003", a.get("name"), b.get("name")))
    return out


def check(store: Store) -> list[Finding]:
    out = []
    for g in store.all("Gateway"):
        for li, x in enumerate((g.get("spec") or {}).get("listeners") or []):
            _, bad = listener_kinds(x)
            if bad:
                out.append(Finding("GT001", key(g), f"spec.listeners[{li}].allowedRoutes.kinds",
                                   f"listener {x.get('name')} ({x.get('protocol')}): unsupported kinds {bad}"))
            if x.get("protocol") in ("HTTPS", "TLS") and not x.get("tls"):
                out.append(Finding("GT004", key(g), f"spec.listeners[{li}]",
                                   f"listener {x.get('name')} ({x.get('protocol')}) has no tls"))
        for rule, a, b in listener_conflicts(g):
            out.append(Finding(rule, key(g), "spec.listeners", f"listeners {a} and {b}"))
    for r in store.all("HTTPRoute"):
        for pi, p in enumerate((r.get("spec") or {}).get("parentRefs") or []):
            if (p.get("group") or GW_GROUP) != GW_GROUP or (p.get("kind") or "Gateway") != "Gateway":
                continue
            st, _ = attachment(store, r, p)
            if st:
                out.append(Finding(st, key(r), f"spec.parentRefs[{pi}]",
                                   f"parent {p.get('namespace') or ns_of(r)}/{p.get('name')}"))
    return out
