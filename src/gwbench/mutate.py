"""Spec-derived mutation operators over Gateway API v1.2.1 manifests.

Each fault operator is tied to one upstream statement of invalidity, quoted in `ref`: a condition reason constant in
`apis/v1/*.go`, a field-documentation requirement, or a CRD validation message in `config/crd/standard/*.yaml`. The
list was enumerated from those files, not from the NSTL rule table, and this module does not import `nstl`.
`layer` is the upstream layer that states the fault: `admission` for OpenAPI and CEL validation in the CRDs,
`status` for conditions a controller reports.
"""
from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Callable

from .gwapi import GW_GROUP, clone, key, ns_of

UNUSED_PORT = 8999
ABSENT = "absent"


@dataclass(frozen=True)
class Op:
    id: str
    layer: str           # admission | status | benign
    reason: str          # upstream reason constant, CRD message, or "benign"
    ref: str             # upstream file and line
    sites: Callable      # docs -> list of site tuples
    apply: Callable      # (docs, site) -> target object key or None
    benign: bool = False


def _routes(docs):
    return [(i, d) for i, d in enumerate(docs) if d.get("kind") == "HTTPRoute"]


def _gateways(docs):
    return [(i, d) for i, d in enumerate(docs) if d.get("kind") == "Gateway"]


def _service_refs(docs):
    out = []
    for i, r in _routes(docs):
        for ri, rule in enumerate((r.get("spec") or {}).get("rules") or []):
            for bi, b in enumerate(rule.get("backendRefs") or []):
                if (b.get("group") or "") == "" and (b.get("kind") or "Service") == "Service":
                    out.append((i, ri, bi))
    return out


def _backend(docs, site):
    i, ri, bi = site
    return docs[i]["spec"]["rules"][ri]["backendRefs"][bi]


def _listeners(docs, protos=("HTTP", "HTTPS")):
    """Listeners of the given protocols on Gateways that at least one HTTPRoute of the case names as parent."""
    return [(i, li) for i, g in _gateways(docs) if _attached(docs, i)
            for li, x in enumerate(g["spec"].get("listeners") or []) if x.get("protocol") in protos]


def _attached(docs, gi):
    """HTTPRoutes whose parentRefs name Gateway docs[gi] (by name and namespace)."""
    g = docs[gi]
    gname, gns = g["metadata"]["name"], ns_of(g)
    out = []
    for i, r in _routes(docs):
        for p in (r.get("spec") or {}).get("parentRefs") or []:
            if p.get("name") == gname and (p.get("namespace") or ns_of(r)) == gns \
                    and (p.get("kind") or "Gateway") == "Gateway":
                out.append((i, p.get("sectionName")))
    return out


def _services(docs):
    return {(ns_of(d), d["metadata"]["name"]): d for d in docs if d.get("kind") == "Service"}


def _grants_allow(docs, from_ns, to_ns, name):
    for d in docs:
        if d.get("kind") != "ReferenceGrant" or ns_of(d) != to_ns:
            continue
        spec = d.get("spec") or {}
        frm = any(f.get("kind") == "HTTPRoute" and f.get("namespace") == from_ns for f in spec.get("from") or [])
        to = any((t.get("group") or "") == "" and t.get("kind") == "Service" and t.get("name") in (None, name)
                 for t in spec.get("to") or [])
        if frm and to:
            return True
    return False


# ---- fault operators: status layer ---------------------------------------------------------------------------

def _set_backend_name(docs, site):
    b = _backend(docs, site)
    b["name"] = f"{b['name']}-{ABSENT}"
    return key(docs[site[0]])


def _set_backend_kind(docs, site):
    b = _backend(docs, site)
    b["group"], b["kind"] = "unknownkind.example.test", "UnknownKind"
    return key(docs[site[0]])


def _parent_sites(docs, field):
    out = []
    for i, r in _routes(docs):
        for pi, p in enumerate((r.get("spec") or {}).get("parentRefs") or []):
            if (p.get("kind") or "Gateway") == "Gateway":
                out.append((i, pi))
    return out


def _set_section(docs, site):
    i, pi = site
    docs[i]["spec"]["parentRefs"][pi]["sectionName"] = f"{ABSENT}-listener"
    return key(docs[i])


def _set_parent_port(docs, site):
    i, pi = site
    p = docs[i]["spec"]["parentRefs"][pi]
    p.pop("sectionName", None)
    p["port"] = UNUSED_PORT
    return key(docs[i])


def _hostname_sites(docs):
    gws = {(ns_of(g), g["metadata"]["name"]): g for _, g in _gateways(docs)}
    out = []
    for i, r in _routes(docs):
        refs = (r.get("spec") or {}).get("parentRefs") or []
        ok = bool(refs)
        for p in refs:
            g = gws.get((p.get("namespace") or ns_of(r), p.get("name")))
            if g is None:
                ok = False
                break
            ls = [x for x in g["spec"].get("listeners") or []
                  if "sectionName" not in p or x.get("name") == p["sectionName"]]
            if not ls or any("hostname" not in x for x in ls):
                ok = False
        if ok:
            out.append((i,))
    return out


def _set_unmatched_host(docs, site):
    docs[site[0]]["spec"]["hostnames"] = ["unmatched.example.test"]
    return key(docs[site[0]])


def _https_sites(docs):
    return [(i, li) for i, li in _listeners(docs, ("HTTPS",))
            if (docs[i]["spec"]["listeners"][li].get("tls") or {}).get("certificateRefs")]


def _cert_missing(docs, site):
    i, li = site
    docs[i]["spec"]["listeners"][li]["tls"]["certificateRefs"][0]["name"] = f"{ABSENT}-certificate"
    return key(docs[i])


def _cert_kind(docs, site):
    i, li = site
    docs[i]["spec"]["listeners"][li]["tls"]["certificateRefs"][0]["kind"] = "ConfigMap"
    return key(docs[i])


def _listener_invalid_kind(docs, site):
    i, li = site
    docs[i]["spec"]["listeners"][li].setdefault("allowedRoutes", {})["kinds"] = [
        {"group": GW_GROUP, "kind": "UnknownRoute"}]
    return key(docs[i])


def _kind_not_allowed_sites(docs):
    out = []
    for gi, g in _gateways(docs):
        att = _attached(docs, gi)
        for li, x in enumerate(g["spec"].get("listeners") or []):
            if x.get("protocol") != "HTTP":
                continue
            hit = [ri for ri, sec in att if sec in (None, x.get("name"))]
            if hit:
                out.append((gi, li, hit[0]))
    return out


def _kind_not_allowed(docs, site):
    gi, li, ri = site
    for x in docs[gi]["spec"]["listeners"]:
        x.setdefault("allowedRoutes", {})["kinds"] = [{"group": GW_GROUP, "kind": "GRPCRoute"}]
    return key(docs[ri])


def _ns_not_allowed_sites(docs):
    out = []
    for gi, g in _gateways(docs):
        gns = ns_of(g)
        for ri, sec in _attached(docs, gi):
            if ns_of(docs[ri]) != gns:
                out.append((gi, ri))
    return out


def _ns_not_allowed(docs, site):
    gi, ri = site
    for x in docs[gi]["spec"]["listeners"]:
        x.setdefault("allowedRoutes", {})["namespaces"] = {"from": "Same"}
    return key(docs[ri])


def _cross_ns_sites(docs):
    svcs = _services(docs)
    out = []
    for site in _service_refs(docs):
        i = site[0]
        rns = ns_of(docs[i])
        for (sns, sname) in sorted(svcs):
            if sns != rns and not _grants_allow(docs, rns, sns, sname) and svcs[(sns, sname)]["spec"].get("ports"):
                out.append(site + (sns, sname))
                break
    return out


def _cross_ns(docs, site):
    i, ri, bi, sns, sname = site
    b = docs[i]["spec"]["rules"][ri]["backendRefs"][bi]
    port = _services(docs)[(sns, sname)]["spec"]["ports"][0]["port"]
    b.update({"name": sname, "namespace": sns, "port": port})
    return key(docs[i])


def _protocol_conflict_sites(docs):
    secrets = {(ns_of(d), d["metadata"]["name"]) for d in docs if d.get("kind") == "Secret"}
    secrets |= {("gateway-conformance-infra", "tls-validity-checks-certificate")}
    return [(i, li) for i, li in _listeners(docs, ("HTTP",))
            if (ns_of(docs[i]), "tls-validity-checks-certificate") in secrets]


def _protocol_conflict(docs, site):
    i, li = site
    src = docs[i]["spec"]["listeners"][li]
    new = {"name": f"{src['name']}-conflict", "port": src["port"], "protocol": "HTTPS",
           "tls": {"certificateRefs": [{"group": "", "kind": "Secret", "name": "tls-validity-checks-certificate"}]}}
    if "hostname" in src:
        new["hostname"] = src["hostname"]
    docs[i]["spec"]["listeners"].append(new)
    return key(docs[i])


def _unsupported_protocol(docs, site):
    b = _backend(docs, site)
    svcs = _services(docs)
    i = site[0]
    s = svcs.get((b.get("namespace") or ns_of(docs[i]), b.get("name")))
    for p in s["spec"]["ports"]:
        if p.get("port") == b.get("port"):
            p["appProtocol"] = "example.test/unknown-protocol"
    return key(docs[i])


def _unsupported_sites(docs):
    svcs = _services(docs)
    out = []
    for site in _service_refs(docs):
        b = _backend(docs, site)
        s = svcs.get((b.get("namespace") or ns_of(docs[site[0]]), b.get("name")))
        if s and any(p.get("port") == b.get("port") for p in s["spec"].get("ports") or []):
            out.append(site)
    return out


def _https_no_tls(docs, site):
    i, li = site
    docs[i]["spec"]["listeners"][li].pop("tls", None)
    return key(docs[i])


# ---- fault operators: admission layer ------------------------------------------------------------------------

def _dup_name(docs, site):
    i, li = site
    src = dict(docs[i]["spec"]["listeners"][li])
    src["port"] = UNUSED_PORT
    docs[i]["spec"]["listeners"].append(src)
    return key(docs[i])


def _dup_combo(docs, site):
    i, li = site
    src = dict(docs[i]["spec"]["listeners"][li])
    src["name"] = f"{src['name']}-copy"
    docs[i]["spec"]["listeners"].append(src)
    return key(docs[i])


def _tls_on_http(docs, site):
    i, li = site
    docs[i]["spec"]["listeners"][li]["tls"] = {
        "certificateRefs": [{"group": "", "kind": "Secret", "name": "tls-validity-checks-certificate"}]}
    return key(docs[i])


def _path_sites(docs):
    out = []
    for i, r in _routes(docs):
        for ri, rule in enumerate((r.get("spec") or {}).get("rules") or []):
            for mi, m in enumerate(rule.get("matches") or []):
                v = (m.get("path") or {}).get("value")
                if isinstance(v, str) and len(v) > 1 and (m["path"].get("type", "PathPrefix") == "PathPrefix"):
                    out.append((i, ri, mi))
    return out


def _path_relative(docs, site):
    i, ri, mi = site
    p = docs[i]["spec"]["rules"][ri]["matches"][mi]["path"]
    p["value"] = p["value"].lstrip("/")
    return key(docs[i])


def _drop_port(docs, site):
    _backend(docs, site).pop("port", None)
    return key(docs[site[0]])


def _redirect_sites(docs):
    out = []
    for i, r in _routes(docs):
        for ri, rule in enumerate((r.get("spec") or {}).get("rules") or []):
            if rule.get("backendRefs") and not any(f.get("type") == "RequestRedirect"
                                                   for f in rule.get("filters") or []):
                out.append((i, ri))
    return out


def _redirect_with_backends(docs, site):
    i, ri = site
    docs[i]["spec"]["rules"][ri].setdefault("filters", []).append(
        {"type": "RequestRedirect", "requestRedirect": {"scheme": "https"}})
    return key(docs[i])


def _route_host_sites(docs):
    return [(i,) for i, r in _routes(docs) if (r.get("spec") or {}).get("hostnames")]


def _route_host_invalid(docs, site):
    hs = docs[site[0]]["spec"]["hostnames"]
    hs[0] = "Invalid_Host." + hs[0].lstrip("*.")
    return key(docs[site[0]])


def _port_range(docs, site):
    i, li = site
    docs[i]["spec"]["listeners"][li]["port"] = 70000
    return key(docs[i])


def _weight_range(docs, site):
    _backend(docs, site)["weight"] = 1000001
    return key(docs[site[0]])


def _listener_host_sites(docs):
    return [(i, li) for i, li in _listeners(docs) if "hostname" in docs[i]["spec"]["listeners"][li]]


def _listener_host_invalid(docs, site):
    i, li = site
    x = docs[i]["spec"]["listeners"][li]
    x["hostname"] = "Invalid_Host." + x["hostname"].lstrip("*.")
    return key(docs[i])


# ---- benign operators ----------------------------------------------------------------------------------------

def _reverse_rules_sites(docs):
    return [(i,) for i, r in _routes(docs) if len((r.get("spec") or {}).get("rules") or []) >= 2]


def _reverse_rules(docs, site):
    docs[site[0]]["spec"]["rules"].reverse()
    return None


def _add_service(docs, site):
    docs.append({"apiVersion": "v1", "kind": "Service",
                 "metadata": {"name": "benign-extra-backend", "namespace": "gateway-conformance-infra"},
                 "spec": {"selector": {"app": "benign-extra-backend"},
                          "ports": [{"name": "http", "protocol": "TCP", "port": 8080, "targetPort": 3000}]}})
    return None


def _reverse_docs(docs, site):
    docs.reverse()
    return None


def _rename_route(docs, site):
    docs[site[0]]["metadata"]["name"] += "-renamed"
    return None


S = "apis/v1/shared_types.go"
G = "apis/v1/gateway_types.go"
CG = "config/crd/standard/gateway.networking.k8s.io_gateways.yaml"
CH = "config/crd/standard/gateway.networking.k8s.io_httproutes.yaml"

OPERATORS: list[Op] = [
    Op("GW-BACKEND-NOT-FOUND", "status", "RouteReasonBackendNotFound", f"{S}:389", _service_refs, _set_backend_name),
    Op("GW-BACKEND-INVALID-KIND", "status", "RouteReasonInvalidKind", f"{S}:385", _service_refs, _set_backend_kind),
    Op("GW-BACKEND-REF-NOT-PERMITTED", "status", "RouteReasonRefNotPermitted", f"{S}:380", _cross_ns_sites,
       _cross_ns),
    Op("GW-BACKEND-UNSUPPORTED-PROTOCOL", "status", "RouteReasonUnsupportedProtocol", f"{S}:394",
       _unsupported_sites, _unsupported_protocol),
    Op("GW-PARENT-SECTION-NO-MATCH", "status", "RouteReasonNoMatchingParent", f"{S}:336",
       lambda d: _parent_sites(d, "sectionName"), _set_section),
    Op("GW-PARENT-PORT-NO-MATCH", "status", "RouteReasonNoMatchingParent", f"{S}:336",
       lambda d: _parent_sites(d, "port"), _set_parent_port),
    Op("GW-HOSTNAME-NO-INTERSECTION", "status", "RouteReasonNoMatchingListenerHostname", f"{S}:330",
       _hostname_sites, _set_unmatched_host),
    Op("GW-ROUTE-KIND-NOT-ALLOWED", "status", "RouteReasonNotAllowedByListeners", f"{S}:326",
       _kind_not_allowed_sites, _kind_not_allowed),
    Op("GW-ROUTE-NAMESPACE-NOT-ALLOWED", "status", "RouteReasonNotAllowedByListeners", f"{S}:326",
       _ns_not_allowed_sites, _ns_not_allowed),
    Op("GW-CERT-REF-MISSING", "status", "ListenerReasonInvalidCertificateRef", f"{G}:1130", _https_sites,
       _cert_missing),
    Op("GW-CERT-REF-WRONG-KIND", "status", "ListenerReasonInvalidCertificateRef", f"{G}:1130", _https_sites,
       _cert_kind),
    Op("GW-LISTENER-INVALID-ROUTE-KIND", "status", "ListenerReasonInvalidRouteKinds", f"{G}:1134",
       lambda d: _listeners(d), _listener_invalid_kind),
    Op("GW-LISTENER-PROTOCOL-CONFLICT", "status", "ListenerReasonProtocolConflict", f"{G}:1031",
       _protocol_conflict_sites, _protocol_conflict),
    Op("GW-HTTPS-WITHOUT-TLS", "status", "Listener.TLS is required if the Protocol field is HTTPS", f"{G}:292",
       _https_sites, _https_no_tls),
    Op("GW-LISTENER-NAME-DUPLICATE", "admission", "Listener name must be unique within the Gateway", f"{CG}:747",
       lambda d: _listeners(d), _dup_name),
    Op("GW-LISTENER-COMBINATION-DUPLICATE", "admission",
       "Combination of port, protocol and hostname must be unique for each listener", f"{CG}:749",
       lambda d: _listeners(d), _dup_combo),
    Op("GW-TLS-ON-HTTP-LISTENER", "admission", "tls must not be specified for protocols ['HTTP', 'TCP', 'UDP']",
       f"{CG}:737", lambda d: _listeners(d, ("HTTP",)), _tls_on_http),
    Op("GW-LISTENER-PORT-OUT-OF-RANGE", "admission", "OpenAPI maximum 65535 on listener port", f"{CG}:571",
       lambda d: _listeners(d), _port_range),
    Op("GW-LISTENER-HOSTNAME-INVALID", "admission", "OpenAPI pattern on listener hostname", f"{CG}:552",
       _listener_host_sites, _listener_host_invalid),
    Op("GW-PATH-NOT-ABSOLUTE", "admission",
       "value must be an absolute path and start with '/' when type one of ['Exact', 'PathPrefix']", f"{CH}:2272",
       _path_sites, _path_relative),
    Op("GW-BACKEND-PORT-MISSING", "admission", "Must have port for Service reference", f"{CH}:1289", _service_refs,
       _drop_port),
    Op("GW-REDIRECT-WITH-BACKENDS", "admission", "RequestRedirect filter must not be used together with backendRefs",
       f"{CH}:2451", _redirect_sites, _redirect_with_backends),
    Op("GW-ROUTE-HOSTNAME-INVALID", "admission", "OpenAPI pattern on HTTPRoute hostnames", f"{CH}:130", _route_host_sites,
       _route_host_invalid),
    Op("GW-BACKEND-WEIGHT-OUT-OF-RANGE", "admission", "OpenAPI maximum 1000000 on backendRef weight", f"{CH}:1282",
       _service_refs, _weight_range),
    Op("BN-REVERSE-RULES", "benign", "benign", "", _reverse_rules_sites, _reverse_rules, True),
    Op("BN-ADD-UNUSED-SERVICE", "benign", "benign", "", lambda d: [()], _add_service, True),
    Op("BN-REVERSE-DOCUMENTS", "benign", "benign", "", lambda d: [()], _reverse_docs, True),
    Op("BN-RENAME-ROUTE", "benign", "benign", "", lambda d: [(i,) for i, _ in _routes(d)], _rename_route, True),
]
OP_BY_ID = {o.id: o for o in OPERATORS}
SITES_PER_BASE = 2


def seed_for(base_id: str, op_id: str) -> int:
    return int(hashlib.sha256(f"{base_id}|{op_id}".encode()).hexdigest()[:12], 16)


def mutants(base_id: str, docs: list[dict]):
    """Yield (op, replicate, site, mutated docs, target key) for every operator and up to SITES_PER_BASE sites."""
    for op in OPERATORS:
        sites = op.sites(docs)
        if not sites:
            continue
        rng = random.Random(seed_for(base_id, op.id))
        chosen = rng.sample(range(len(sites)), min(SITES_PER_BASE, len(sites)))
        for rep, idx in enumerate(sorted(chosen)):
            m = clone(docs)
            target = op.apply(m, sites[idx])
            yield op, rep, sites[idx], m, target
