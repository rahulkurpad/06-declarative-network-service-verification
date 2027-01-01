"""Admission layer: the CEL validation rules of the vendored Gateway API v1.2.1 standard CRDs.

There is no CEL interpreter here. Each rule message found in the CRDs is mapped to a Python predicate written from
the rule text, and the predicate is evaluated at every node of the defaulted object where the CRD attaches that
message, exactly as the API server would place it. Rules that read `oldSelf` apply only to updates and are skipped.
A message without a predicate is reported by `coverage()` and never fires. A predicate that raises counts as a
failed rule, because the API server rejects an object whose rule cannot be evaluated.
"""
from __future__ import annotations

import re

from .model import Finding, key
from .schema import crds, defaulted, schema_for

HOST_RE = re.compile(r"^(\*\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
KEY_RE = re.compile(r"^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?([A-Za-z0-9][-A-Za-z0-9_.]{0,61})?"
                    r"[A-Za-z0-9]$")
PATH_CHARS = re.compile(r"^(?:[-A-Za-z0-9/._~!$&'()*+,;=:@]|[%][0-9a-fA-F]{2})+$")
GRPC_SERVICE = re.compile(r"(?i)^\.?[a-z_][a-z_0-9]*(\.[a-z_][a-z_0-9]*)*$")
GRPC_METHOD = re.compile(r"^[A-Za-z_][A-Za-z_0-9]*$")
DUR_PART = re.compile(r"([0-9]+)(ms|h|m|s)")
FILTER_FIELDS = {"RequestHeaderModifier": "requestHeaderModifier", "ResponseHeaderModifier": "responseHeaderModifier",
                 "RequestMirror": "requestMirror", "RequestRedirect": "requestRedirect", "URLRewrite": "urlRewrite",
                 "ExtensionRef": "extensionRef"}


def has(o, f) -> bool:
    return isinstance(o, dict) and f in o


def _blank(o, f) -> bool:
    return not has(o, f) or o[f] in ("", None)


def _exists_one(xs, pred) -> bool:
    return sum(1 for x in xs if pred(x)) == 1


def _all_unique(xs, same) -> bool:
    return all(_exists_one(xs, lambda b, a=a: same(a, b)) for a in xs)


def _seconds(d: str) -> float:
    return sum(int(n) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[u] for n, u in DUR_PART.findall(d))


def _same_parent(a, b) -> bool:
    ns_same = (_blank(a, "namespace") and _blank(b, "namespace")) or \
        (has(a, "namespace") and has(b, "namespace") and a["namespace"] == b["namespace"])
    return a.get("group") == b.get("group") and a.get("kind") == b.get("kind") and a.get("name") == b.get("name") \
        and ns_same


def _section_same(a, b) -> bool:
    return (_blank(a, "sectionName") and _blank(b, "sectionName")) or \
        (has(a, "sectionName") and has(b, "sectionName") and a["sectionName"] == b["sectionName"])


def _addr_unique(t):
    return lambda s: all(_exists_one(s, lambda b, a=a: b.get("type") == a.get("type") and b.get("value") ==
                                      a.get("value")) for a in s if a.get("type") == t)


def _combo(l1, l2) -> bool:
    if has(l1, "hostname") and has(l2, "hostname"):
        h = l1["hostname"] == l2["hostname"]
    else:
        h = not has(l1, "hostname") and not has(l2, "hostname")
    return l1.get("port") == l2.get("port") and l1.get("protocol") == l2.get("protocol") and h


def _prefix_rule(field: str, inside_backends: bool):
    def uses(filters) -> bool:
        return _exists_one(filters or [], lambda f: has(f, field) and has(f[field], "path")
                           and f[field]["path"].get("type") == "ReplacePrefixMatch"
                           and has(f[field]["path"], "replacePrefixMatch"))

    def pred(s) -> bool:
        if inside_backends:
            trig = has(s, "backendRefs") and _exists_one(s["backendRefs"], lambda b: has(b, "filters")
                                                         and uses(b["filters"]))
        else:
            trig = has(s, "filters") and uses(s["filters"])
        if not trig:
            return True
        m = s["matches"]
        return not (len(m) != 1 or not has(m[0], "path") or m[0]["path"].get("type") != "PathPrefix")
    return pred


def _path_rule(test):
    return lambda s: test(s["value"]) if s.get("type") in ("Exact", "PathPrefix") else True


def _modifier(field_type: str, field: str):
    return lambda s: (has(s, field) if s.get("type") == field_type else True) and \
        (s.get("type") == field_type if has(s, field) else True)


PRED = {
    # gateways
    "IPAddress values must be unique": _addr_unique("IPAddress"),
    "Hostname values must be unique": _addr_unique("Hostname"),
    "Hostname value must only contain valid characters (matching ^(\\*\\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]"
    "([-a-z0-9]*[a-z0-9])?)*$)": lambda s: bool(HOST_RE.match(s["value"])) if s.get("type") == "Hostname" else True,
    "Annotation keys must be in the form of an optional DNS subdomain prefix followed by a required name segment of up "
    "to 63 characters.": lambda s: all(KEY_RE.match(k) for k in s),
    "If specified, the annotation key's prefix must be a DNS subdomain not longer than 253 characters in total.":
        lambda s: all(len(k.split("/")[0]) < 253 for k in s),
    "Label keys must be in the form of an optional DNS subdomain prefix followed by a required name segment of up to 63 "
    "characters.": lambda s: all(KEY_RE.match(k) for k in s),
    "If specified, the label key's prefix must be a DNS subdomain not longer than 253 characters in total.":
        lambda s: all(len(k.split("/")[0]) < 253 for k in s),
    "tls must not be specified for protocols ['HTTP', 'TCP', 'UDP']":
        lambda s: all(not has(x, "tls") for x in s if x.get("protocol") in ("HTTP", "TCP", "UDP")),
    "tls mode must be Terminate for protocol HTTPS":
        lambda s: all(x["tls"].get("mode") in ("", "Terminate") for x in s
                      if x.get("protocol") == "HTTPS" and has(x, "tls")),
    "hostname must not be specified for protocols ['TCP', 'UDP']":
        lambda s: all(_blank(x, "hostname") for x in s if x.get("protocol") in ("TCP", "UDP")),
    "Listener name must be unique within the Gateway": lambda s: _all_unique(s, lambda a, b: a["name"] == b["name"]),
    "Combination of port, protocol and hostname must be unique for each listener": lambda s: _all_unique(s, _combo),
    "certificateRefs or options must be specified when mode is Terminate":
        lambda s: (len(s["certificateRefs"]) > 0 or len(s["options"]) > 0) if s.get("mode") == "Terminate" else True,
    # httproutes
    "sectionName must be specified when parentRefs includes 2 or more references to the same parent":
        lambda s: all(_blank(a, "sectionName") == _blank(b, "sectionName") for a in s for b in s
                      if _same_parent(a, b)),
    "sectionName must be unique when parentRefs includes 2 or more references to the same parent":
        lambda s: _all_unique(s, lambda a, b: _same_parent(a, b) and _section_same(a, b)),
    "While 16 rules and 64 matches per rule are allowed, the total number of matches across all rules in a route must "
    "be less than 128": lambda s: sum(len(r.get("matches") or []) for r in s[:16]) <= 128,
    "RequestRedirect filter must not be used together with backendRefs":
        lambda s: (not has(s, "filters") or all(not has(f, "requestRedirect") for f in s["filters"]))
        if has(s, "backendRefs") and len(s["backendRefs"]) > 0 else True,
    "When using RequestRedirect filter with path.replacePrefixMatch, exactly one PathPrefix match must be specified":
        _prefix_rule("requestRedirect", False),
    "When using URLRewrite filter with path.replacePrefixMatch, exactly one PathPrefix match must be specified":
        _prefix_rule("urlRewrite", False),
    "Within backendRefs, when using RequestRedirect filter with path.replacePrefixMatch, exactly one PathPrefix match "
    "must be specified": _prefix_rule("requestRedirect", True),
    "Within backendRefs, When using URLRewrite filter with path.replacePrefixMatch, exactly one PathPrefix match must "
    "be specified": _prefix_rule("urlRewrite", True),
    "Must have port for Service reference":
        lambda s: has(s, "port") if (len(s["group"]) == 0 and s["kind"] == "Service") else True,
    "May specify either httpRouteFilterRequestRedirect or httpRouteFilterRequestRewrite, but not both":
        lambda s: not (any(f.get("type") == "RequestRedirect" for f in s) and any(f.get("type") == "URLRewrite"
                                                                                 for f in s)),
    "replaceFullPath must be specified when type is set to 'ReplaceFullPath'":
        lambda s: has(s, "replaceFullPath") if s.get("type") == "ReplaceFullPath" else True,
    "type must be 'ReplaceFullPath' when replaceFullPath is set":
        lambda s: s.get("type") == "ReplaceFullPath" if has(s, "replaceFullPath") else True,
    "replacePrefixMatch must be specified when type is set to 'ReplacePrefixMatch'":
        lambda s: has(s, "replacePrefixMatch") if s.get("type") == "ReplacePrefixMatch" else True,
    "type must be 'ReplacePrefixMatch' when replacePrefixMatch is set":
        lambda s: s.get("type") == "ReplacePrefixMatch" if has(s, "replacePrefixMatch") else True,
    "value must be an absolute path and start with '/' when type one of ['Exact', 'PathPrefix']":
        _path_rule(lambda v: v.startswith("/")),
    "must not contain '//' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: "//" not in v),
    "must not contain '/./' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: "/./" not in v),
    "must not contain '/../' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: "/../" not in v),
    "must not contain '%2f' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: "%2f" not in v),
    "must not contain '%2F' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: "%2F" not in v),
    "must not contain '#' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: "#" not in v),
    "must not end with '/..' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: not v.endswith("/..")),
    "must not end with '/.' when type one of ['Exact', 'PathPrefix']": _path_rule(lambda v: not v.endswith("/.")),
    "type must be one of ['Exact', 'PathPrefix', 'RegularExpression']":
        lambda s: s.get("type") in ("Exact", "PathPrefix", "RegularExpression"),
    "must only contain valid characters (matching ^(?:[-A-Za-z0-9/._~!$&'()*+,;=:@]|[%][0-9a-fA-F]{2})+$) for types "
    "['Exact', 'PathPrefix']": _path_rule(lambda v: bool(PATH_CHARS.match(v))),
    # grpcroutes
    "One or both of 'service' or 'method' must be specified":
        lambda s: (has(s, "service") or has(s, "method")) if has(s, "type") else True,
    "service must only contain valid characters (matching ^(?i)\\.?[a-z_][a-z_0-9]*(\\.[a-z_][a-z_0-9]*)*$)":
        lambda s: bool(GRPC_SERVICE.match(s["service"])) if (s.get("type") in (None, "Exact") and has(s, "service"))
        else True,
    "method must only contain valid characters (matching ^[A-Za-z_][A-Za-z_0-9]*$)":
        lambda s: bool(GRPC_METHOD.match(s["method"])) if (s.get("type") in (None, "Exact") and has(s, "method"))
        else True,
    "backendRequest timeout cannot be longer than request timeout":
        lambda s: not (has(s, "request") and has(s, "backendRequest") and _seconds(s["request"]) != 0
                       and _seconds(s["backendRequest"]) > _seconds(s["request"])),
}
for _t, _f in FILTER_FIELDS.items():
    if _t not in ("RequestMirror", "ExtensionRef"):
        PRED[f"{_t} filter cannot be repeated"] = \
            (lambda t: lambda s: sum(1 for f in s if f.get("type") == t) <= 1)(_t)
    PRED[f"filter.{_f} must be nil if the filter.type is not {_t}"] = \
        (lambda t, f: lambda s: not (has(s, f) and s.get("type") != t))(_t, _f)
    PRED[f"filter.{_f} must be specified for {_t} filter.type"] = \
        (lambda t, f: lambda s: not (not has(s, f) and s.get("type") == t))(_t, _f)


def _rules_at(schema: dict, value, path: str, out: list, seen: set):
    for r in schema.get("x-kubernetes-validations") or []:
        msg = " ".join(r.get("message", "").split())
        seen.add(msg)
        if "oldSelf" in r.get("rule", ""):
            continue
        pred = PRED.get(msg)
        if pred is None:
            continue
        try:
            ok = bool(pred(value))
        except (KeyError, TypeError, AttributeError, IndexError, ValueError):
            ok = False
        if not ok:
            out.append((path, msg))
    if isinstance(value, dict) and schema.get("type") == "object":
        for prop, ps in (schema.get("properties") or {}).items():
            if prop in value and prop != "status":
                _rules_at(ps, value[prop], f"{path}.{prop}", out, seen)
    elif isinstance(value, list) and schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        for i, x in enumerate(value):
            _rules_at(schema["items"], x, f"{path}[{i}]", out, seen)


def check(obj: dict) -> list[Finding]:
    s = schema_for(obj)
    if s is None:
        return []
    out: list = []
    _rules_at(s, defaulted(obj), "", out, set())
    return [Finding("GA001", key(obj), p, m) for p, m in out]


def coverage() -> dict:
    """Messages attached to the storage versions of the vendored CRDs, and which of them have a predicate."""
    msgs = {}

    def walk(n, kind):
        if isinstance(n, dict):
            for r in n.get("x-kubernetes-validations") or []:
                m = " ".join(r.get("message", "").split())
                msgs.setdefault(m, {"kinds": set(), "transition": "oldSelf" in r.get("rule", "")})["kinds"].add(kind)
            for k, v in n.items():
                if k == "properties":
                    for pv in v.values():
                        walk(pv, kind)
                elif k == "items":
                    walk(v, kind)
    for (g, v, kind), s in crds().items():
        walk(s, kind)
    return {m: {"kinds": sorted(d["kinds"]), "transition": d["transition"], "implemented": m in PRED}
            for m, d in sorted(msgs.items())}
