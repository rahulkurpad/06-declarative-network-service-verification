"""Reference-resolution layer: backendRefs, certificateRefs and the ReferenceGrants that permit them.

Specification text (Gateway API v1.2.1):
- A backendRef to another namespace needs a ReferenceGrant in the referent namespace (`HTTPBackendRef`,
  httproute_types.go:1282); without one the route's ResolvedRefs is False with RefNotPermitted (shared_types.go:380).
- An unknown group or kind gives InvalidKind (shared_types.go:385), a missing object BackendNotFound (:389).
- An appProtocol the route cannot speak gives UnsupportedProtocol (httproute_types.go:1299). Which protocols an
  HTTPRoute can speak is implementation-specific; this checker accepts no appProtocol, `http`, `https` and the three
  KEP-3726 names `kubernetes.io/h2c`, `kubernetes.io/ws` and `kubernetes.io/wss`.
- A certificateRef to another namespace needs a ReferenceGrant (gateway_types.go:439) and otherwise gives
  RefNotPermitted (:1140). An unsupported kind, a missing Secret or malformed data gives InvalidCertificateRef (:1130).
  Core support is a Secret of type kubernetes.io/tls (gateway_types.go:451).
- ReferenceGrant `to.name` unset means every object of that group and kind in the namespace (referencegrants CRD).
"""
from __future__ import annotations

import base64
from functools import lru_cache

from .model import GW_GROUP, Finding, Store, key, ns_of

ROUTE_APP_PROTOCOLS = {None, "http", "https", "kubernetes.io/h2c", "kubernetes.io/ws", "kubernetes.io/wss"}


def grant_permits(store: Store, from_kind: str, from_ns: str, to_group: str, to_kind: str, to_ns: str,
                  to_name: str) -> bool:
    for g in store.all("ReferenceGrant"):
        if ns_of(g) != to_ns:
            continue
        spec = g.get("spec") or {}
        frm = any(f.get("group") == GW_GROUP and f.get("kind") == from_kind and f.get("namespace") == from_ns
                  for f in spec.get("from") or [])
        to = any((t.get("group") or "") == to_group and t.get("kind") == to_kind and t.get("name") in (None, "", to_name)
                 for t in spec.get("to") or [])
        if frm and to:
            return True
    return False


def backend_status(store: Store, route: dict, ref: dict) -> str | None:
    """None when the backendRef resolves, else the rule id that explains why it does not."""
    group, kind = ref.get("group") or "", ref.get("kind") or "Service"
    if (group, kind) != ("", "Service"):
        return "GR001"
    ns = ref.get("namespace") or ns_of(route)
    if ns != ns_of(route) and not grant_permits(store, route.get("kind"), ns_of(route), "", "Service", ns,
                                                ref.get("name")):
        return "GR002"
    svc = store.get("Service", ns, ref.get("name"))
    if svc is None:
        return "GR003"
    for p in (svc.get("spec") or {}).get("ports") or []:
        if p.get("port") == ref.get("port") and p.get("appProtocol") not in ROUTE_APP_PROTOCOLS:
            return "GR004"
    return None


def secret_wellformed(secret: dict) -> bool:
    if secret.get("type") != "kubernetes.io/tls":
        return False
    data = secret.get("data") or {}
    crt, k = data.get("tls.crt"), data.get("tls.key")
    return isinstance(crt, str) and isinstance(k, str) and _pair_parses(crt, k)


@lru_cache(maxsize=256)
def _pair_parses(crt: str, k: str) -> bool:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        x509.load_pem_x509_certificate(base64.b64decode(crt))
        load_pem_private_key(base64.b64decode(k), password=None)
    except (ValueError, TypeError):
        return False
    return True


def cert_status(store: Store, gw: dict, ref: dict) -> str | None:
    group, kind = ref.get("group") or "", ref.get("kind") or "Secret"
    if (group, kind) != ("", "Secret"):
        return "GR010"
    ns = ref.get("namespace") or ns_of(gw)
    if ns != ns_of(gw) and not grant_permits(store, "Gateway", ns_of(gw), "", "Secret", ns, ref.get("name")):
        return "GR011"
    s = store.get("Secret", ns, ref.get("name"))
    if s is None:
        return "GR012"
    return None if secret_wellformed(s) else "GR013"


def route_backend_refs(route: dict):
    """(path, ref) for every backendRef of an HTTPRoute, including request-mirror backends."""
    for ri, rule in enumerate((route.get("spec") or {}).get("rules") or []):
        for bi, b in enumerate(rule.get("backendRefs") or []):
            yield f"spec.rules[{ri}].backendRefs[{bi}]", b
            for fi, f in enumerate(b.get("filters") or []):
                if f.get("type") == "RequestMirror" and (f.get("requestMirror") or {}).get("backendRef"):
                    yield f"spec.rules[{ri}].backendRefs[{bi}].filters[{fi}]", f["requestMirror"]["backendRef"]
        for fi, f in enumerate(rule.get("filters") or []):
            if f.get("type") == "RequestMirror" and (f.get("requestMirror") or {}).get("backendRef"):
                yield f"spec.rules[{ri}].filters[{fi}].requestMirror.backendRef", f["requestMirror"]["backendRef"]


def check(store: Store) -> list[Finding]:
    out = []
    for r in store.all("HTTPRoute"):
        for path, b in route_backend_refs(r):
            st = backend_status(store, r, b)
            if st:
                out.append(Finding(st, key(r), path, f"backendRef {b.get('namespace') or ns_of(r)}/{b.get('name')}"))
    for g in store.all("Gateway"):
        for li, x in enumerate((g.get("spec") or {}).get("listeners") or []):
            tls = x.get("tls")
            if x.get("protocol") not in ("HTTPS", "TLS") or not tls or (tls.get("mode") or "Terminate") != "Terminate":
                continue
            for ci, c in enumerate(tls.get("certificateRefs") or []):
                st = cert_status(store, g, c)
                if st:
                    out.append(Finding(st, key(g), f"spec.listeners[{li}].tls.certificateRefs[{ci}]",
                                       f"listener {x.get('name')}: certificateRef {c.get('namespace') or ns_of(g)}/"
                                       f"{c.get('name')}"))
    return out
