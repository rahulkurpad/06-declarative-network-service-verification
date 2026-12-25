"""Translate Gateway API v1.2.1 objects (Gateway, HTTPRoute, Service, TLS Secret) into one NSTL core document.

The translator resolves references (which Gateway listener a parentRef selects, which Service a backendRef names, which
Secret a certificateRef names) and copies values literally. It does not judge whether a value is valid; that is left
to the checker. Every place where Gateway API and NSTL cannot say the same thing is logged as an event, and the
evaluation marks a detection as translator-dependent when an event touched the detected object. The rules are listed
in `docs/gateway_translation.md` and were fixed before the evaluation ran.
"""
from __future__ import annotations

import base64

from dataclasses import dataclass, field

from .gwapi import GW_GROUP, hostname_intersection, is_wild, key, ns_of

ANY_HOST = "any.invalid"
SYN_PRIORITY = 65535
# Events that copy a dangling reference literally. A detection that rests only on these is not translator-dependent.
LITERAL_EVENTS = frozenset({"cert-ref-missing", "backend-missing"})
# Events after which the translator, not the source, decided what NSTL sees. Detections on the object are marked.
DEPENDENT_EVENTS = frozenset({"backend-not-service", "cert-ref-not-secret", "cert-ref-unusable", "cert-ref-absent",
                              "secret-unparseable", "hostname-no-intersection-fallback", "service-app-protocol",
                              "listener-any-host", "redirect-path-unchanged-as-root", "redirect-host-unresolved",
                              "redirect-port-dropped", "redirect-with-backends"})
# Events where the translator itself could not place an object. NSTL never sees the fault; the translator did.
TRANSLATOR_NOTICED = frozenset({"no-matching-parent", "parent-gateway-missing", "parent-not-gateway"})
HTTP_APP = {None, "http", "kubernetes.io/h2c", "kubernetes.io/ws"}
HTTPS_APP = {"https", "kubernetes.io/wss"}


@dataclass
class Translation:
    doc: dict
    prov: dict = field(default_factory=dict)        # NSTL element id -> source object key
    events: list = field(default_factory=list)      # {"code", "object", "detail"}
    synthetic: set = field(default_factory=set)     # NSTL route names the translator added

    def event(self, code: str, obj: str, detail: str = "") -> None:
        self.events.append({"code": code, "object": obj, "detail": detail})


def _service_protocol(app: str | None) -> str:
    if app in HTTP_APP:
        return "http"
    if app in HTTPS_APP:
        return "https"
    return "tcp"


def _parse_cert(secret: dict):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    data = (secret.get("data") or {}).get("tls.crt")
    if not data:
        return None, "no tls.crt"
    try:
        cert = x509.load_pem_x509_certificate(base64.b64decode(data))
    except Exception as exc:  # noqa: BLE001 - any parse failure means no usable certificate
        return None, f"tls.crt does not parse: {type(exc).__name__}"
    try:
        sans = [n.lower() for n in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                .value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        sans = []
    if not sans:
        return None, "certificate has no DNS subject alternative name"
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        k = {"type": "rsa", "bits": pub.key_size}
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        k = {"type": "ecdsa", "bits": pub.curve.key_size}
    else:
        return None, "unsupported key type"
    not_after = cert.not_valid_after_utc.date().toordinal() - 719163
    return {"subjects": sans, "not_after": not_after, "key": k}, ""


def _path(value) -> str:
    v = value if isinstance(value, str) else "/"
    if len(v) > 1 and v.endswith("/"):
        v = v.rstrip("/") or "/"
    return v


def _host_rank(h: str | None) -> tuple:
    """HTTPRoute `hostnames` precedence: characters in a non-wildcard host name, then characters in any host name."""
    if not h:
        return (0, 0)
    return (0 if is_wild(h) else -len(h), -len(h))


def translate(docs: list[dict], reference_day: int) -> Translation:
    t = Translation(doc={})
    services, secrets, gateways, routes = {}, {}, [], []
    for o in docs:
        kind = o.get("kind")
        nm = (o.get("metadata") or {}).get("name")
        if kind == "Service":
            services[(ns_of(o), nm)] = o
        elif kind == "Secret":
            secrets[(ns_of(o), nm)] = o
        elif kind == "Gateway":
            gateways.append(o)
        elif kind == "HTTPRoute":
            routes.append(o)
        elif kind in ("GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute"):
            t.event("kind-out-of-scope", key(o), kind)

    # Services
    svc_name, svc_ports, nstl_services = {}, {}, []
    for i, ((ns, nm), s) in enumerate(sorted(services.items())):
        n = f"svc-{i + 1:03d}"
        svc_name[(ns, nm)] = n
        t.prov[n] = key(s)
        listeners, used = [], set()
        ports = {}
        for p in (s.get("spec") or {}).get("ports") or []:
            lname = p.get("name") or f"p{p.get('port')}"
            while lname in used:
                lname += "-x"
            used.add(lname)
            app = p.get("appProtocol")
            proto = _service_protocol(app)
            if app not in HTTP_APP:
                t.event("service-app-protocol", key(s), f"appProtocol {app} -> {proto}")
            listeners.append({"name": lname, "port": p.get("port"), "protocol": proto})
            ports[p.get("port")] = proto
        svc_ports[n] = ports
        nstl_services.append({"name": n, "tier": "app", "listeners": listeners, "depends_on": []})

    # Certificates
    cert_name, certs = {}, []
    for (ns, nm), s in sorted(secrets.items()):
        if s.get("type") != "kubernetes.io/tls":
            continue
        parsed, why = _parse_cert(s)
        if parsed is None:
            t.event("secret-unparseable", key(s), why)
            continue
        n = f"cert-{len(certs) + 1:03d}"
        cert_name[(ns, nm)] = n
        t.prov[n] = key(s)
        certs.append({"name": n, **parsed})

    # Gateways and listeners
    lbs, lb_of_gw, unresolved = [], {}, [0]

    def placeholder(prefix: str) -> str:
        unresolved[0] += 1
        return f"{prefix}-{unresolved[0]:03d}"

    for gi, g in enumerate(gateways):
        gk = key(g)
        lb = {"name": f"gw-{gi + 1:03d}", "listeners": [], "pools": []}
        t.prov[lb["name"]] = gk
        meta = []
        for li in (g.get("spec") or {}).get("listeners") or []:
            proto = li.get("protocol")
            if proto not in ("HTTP", "HTTPS"):
                t.event("listener-out-of-scope", gk, f"{li.get('name')}: protocol {proto}")
                meta.append((li, None))
                continue
            nl = {"name": li.get("name"), "port": li.get("port"), "protocol": proto.lower(), "hostnames": [],
                  "routes": []}
            if proto == "HTTPS" and "tls" in li:
                refs = (li.get("tls") or {}).get("certificateRefs") or []
                if not refs:
                    t.event("cert-ref-absent", gk, li.get("name"))
                    nl["tls"] = {"min_version": "1.2", "certificate": placeholder("unresolved-cert")}
                else:
                    r = refs[0]
                    rk = ((r.get("group") or ""), r.get("kind", "Secret"))
                    sk = (r.get("namespace") or ns_of(g), r.get("name"))
                    if rk != ("", "Secret"):
                        t.event("cert-ref-not-secret", gk, f"{rk}")
                        cn = placeholder("unresolved-cert")
                    elif sk not in cert_name:
                        code = "cert-ref-unusable" if sk in secrets else "cert-ref-missing"
                        t.event(code, gk, f"{sk[0]}/{sk[1]}")
                        cn = placeholder("unresolved-cert")
                    else:
                        cn = cert_name[sk]
                    nl["tls"] = {"min_version": "1.2", "certificate": cn}
            elif proto == "HTTP" and "tls" in li:
                t.event("tls-on-http-ignored", gk, li.get("name"))
            lb["listeners"].append(nl)
            meta.append((li, nl))
        lb_of_gw[(ns_of(g), (g.get("metadata") or {}).get("name"))] = (lb, meta)
        lbs.append(lb)

    # Routes
    placed = {}   # id(nstl listener) -> list of (sort key, route dict)
    pool_n = [0]
    route_n = [0]
    for r in sorted(routes, key=lambda o: key(o)):
        rk = key(r)
        spec = r.get("spec") or {}
        hosts = spec.get("hostnames") or []
        for pref in spec.get("parentRefs") or []:
            if (pref.get("group") or GW_GROUP) != GW_GROUP or (pref.get("kind") or "Gateway") != "Gateway":
                t.event("parent-not-gateway", rk, str(pref))
                continue
            gw = lb_of_gw.get((pref.get("namespace") or ns_of(r), pref.get("name")))
            if gw is None:
                t.event("parent-gateway-missing", rk, str(pref.get("name")))
                continue
            lb, meta = gw
            cands = [(li, nl) for li, nl in meta
                     if ("sectionName" not in pref or li.get("name") == pref["sectionName"])
                     and ("port" not in pref or li.get("port") == pref["port"])]
            if cands and all(nl is None for _, nl in cands):
                t.event("parent-listener-out-of-scope", rk, str(pref))
                continue
            cands = [(li, nl) for li, nl in cands if nl is not None]
            if not cands:
                t.event("no-matching-parent", rk, str(pref))
                continue
            attach = []
            for li, nl in cands:
                eff = [hostname_intersection(li.get("hostname"), h) for h in hosts] if hosts else \
                    [hostname_intersection(li.get("hostname"), None)]
                eff = [e for e in eff if e is not None]
                if eff:
                    attach.append((li, nl, eff))
            if not attach:
                t.event("hostname-no-intersection-fallback", rk, str(hosts))
                attach = [(li, nl, list(hosts)) for li, nl in cands]
            for li, nl, eff in attach:
                for ri, rule in enumerate(spec.get("rules") or [{}]):
                    kept_matches = []
                    for mi, m in enumerate(rule.get("matches") or [{}]):
                        p = m.get("path") or {}
                        ptype = p.get("type", "PathPrefix")
                        if ptype != "PathPrefix":
                            t.event("match-path-type-skipped", rk, f"rule {ri} match {mi}: {ptype}")
                            continue
                        if m.get("headers") or m.get("queryParams"):
                            t.event("match-header-or-query-skipped", rk, f"rule {ri} match {mi}")
                            continue
                        kept_matches.append((mi, m, p))
                    if not kept_matches:
                        continue
                    action = _action(t, rk, rule, nl, eff, lb, svc_name, svc_ports, pool_n, placeholder)
                    if action is None:
                        continue
                    for mi, m, p in kept_matches:
                        for h in sorted(set(eff)):
                            match = {"path_prefix": _path(p.get("value", "/"))}
                            if h:
                                match["host"] = h
                            if m.get("method"):
                                match["methods"] = [m["method"]]
                            act = action(h) if callable(action) else action
                            if act is None:
                                continue
                            route_n[0] += 1
                            name = f"rt-{route_n[0]:03d}"
                            t.prov[name] = rk
                            sk = (_host_rank(h), -len(match["path_prefix"]), 0 if "methods" in match else 1,
                                  rk.split("/", 1)[1], ri, mi)
                            placed.setdefault(id(nl), []).append(
                                (sk, {"name": name, "priority": 0, "match": match, "action": act}))

    for lb, meta in lb_of_gw.values():
        for li, nl in meta:
            if nl is None:
                continue
            got = sorted(placed.get(id(nl), []), key=lambda x: x[0])
            for i, (_, rt) in enumerate(got):
                rt["priority"] = min(10 * (i + 1), SYN_PRIORITY - 1)
                nl["routes"].append(rt)
            if li.get("hostname") is not None:
                nl["hostnames"] = [li["hostname"]]
            else:
                hs = sorted({rt["match"]["host"] for rt in nl["routes"] if "host" in rt["match"]})
                nl["hostnames"] = hs or [ANY_HOST]
                if not hs:
                    t.event("listener-any-host", t.prov[lb["name"]], str(li.get("name")))
            if not nl["routes"]:
                route_n[0] += 1
                name = f"rt-{route_n[0]:03d}"
                t.synthetic.add(name)
                t.prov[name] = t.prov[lb["name"]]
                nl["routes"].append({"name": name, "priority": SYN_PRIORITY, "match": {},
                                     "action": {"type": "deny", "status": 404}})
    kept = []
    for lb in lbs:
        if lb["listeners"]:
            kept.append(lb)
        else:
            t.event("gateway-no-in-scope-listener", t.prov[lb["name"]])
    t.doc = {"nstl": "1.0", "description": "translated from Gateway API v1.2.1 objects",
             "reference_day": reference_day, "services": nstl_services, "load_balancers": kept,
             "certificates": certs, "policies": [], "default_policy": "allow"}
    return t


def _action(t, rk, rule, nl, eff, lb, svc_name, svc_ports, pool_n, placeholder):
    filters = rule.get("filters") or []
    redirect = next((f.get("requestRedirect") or {} for f in filters if f.get("type") == "RequestRedirect"), None)
    if redirect is not None:
        if rule.get("backendRefs"):
            t.event("redirect-with-backends", rk, "redirect wins")
        scheme = (redirect.get("scheme") or nl["protocol"]).lower()
        rp = redirect.get("path") or {}
        if rp.get("type") == "ReplaceFullPath":
            target_path = rp.get("replaceFullPath")
        elif rp.get("type") == "ReplacePrefixMatch":
            target_path = rp.get("replacePrefixMatch")
        else:
            target_path = None
        if redirect.get("port") is not None:
            t.event("redirect-port-dropped", rk, str(redirect.get("port")))

        def make(h):
            host = redirect.get("hostname") or (h if h and not is_wild(h) else None)
            if host is None:
                t.event("redirect-host-unresolved", rk)
                return None
            path = target_path
            if path is None:
                path = "/"
                t.event("redirect-path-unchanged-as-root", rk)
            return {"type": "redirect", "redirect_to": {"scheme": scheme, "host": host, "path": _path(path)}}
        return make
    refs = rule.get("backendRefs") or []
    if not refs:
        t.event("rule-without-backends", rk)
        return None
    pools = []
    for b in refs:
        group, kind = b.get("group") or "", b.get("kind") or "Service"
        sk = (b.get("namespace") or rk.split("/")[1], b.get("name"))
        member = {"weight": 1}
        upstream = "http"
        if (group, kind) == ("", "Service") and sk in svc_name:
            member["service"] = svc_name[sk]
            proto = svc_ports[svc_name[sk]].get(b.get("port"))
            if proto == "https":
                upstream = "https"
        else:
            code = "backend-not-service" if (group, kind) != ("", "Service") else "backend-missing"
            t.event(code, rk, f"{group}/{kind} {sk[0]}/{sk[1]}")
            member["service"] = placeholder("unresolved-backend")
        if "port" in b:
            member["port"] = b["port"]
        member = {"service": member["service"], **({"port": member["port"]} if "port" in member else {}),
                  "weight": 1}
        pool_n[0] += 1
        pn = f"pool-{pool_n[0]:03d}"
        t.prov[pn] = rk
        lb["pools"].append({"name": pn, "algorithm": "round_robin", "upstream_protocol": upstream,
                            "members": [member]})
        pools.append({"pool": pn, "weight": b.get("weight", 1)})
    return {"type": "forward", "pools": pools}

