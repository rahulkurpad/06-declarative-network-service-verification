"""The layered Gateway API checker: one test per rule, its spec citations, and its independence from the translator."""
import ast
import copy
import itertools
from pathlib import Path

import pytest

from gwbench.gwapi import hostname_intersection, load_docs
from gwbench.fixtures import runtime_secrets
from gwsem import check
from gwsem.cel import PRED, coverage
from gwsem.model import RULES, Store
from gwsem.semantic import hosts_intersect

ROOT = Path(__file__).resolve().parents[1]
UP = ROOT / "data" / "independent" / "upstream" / "gateway-api-v1.2.1"

BASE = """
apiVersion: v1
kind: Namespace
metadata: {name: app, labels: {team: a}}
---
apiVersion: v1
kind: Namespace
metadata: {name: other, labels: {team: b}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: gw, namespace: app}
spec:
  gatewayClassName: x
  listeners:
  - {name: http, port: 80, protocol: HTTP, hostname: "*.example.test"}
  - name: https
    port: 443
    protocol: HTTPS
    hostname: "*.example.test"
    tls: {certificateRefs: [{name: cert}]}
---
apiVersion: v1
kind: Service
metadata: {name: svc, namespace: app}
spec: {ports: [{name: web, port: 8080}]}
---
apiVersion: v1
kind: Service
metadata: {name: far, namespace: other}
spec: {ports: [{name: web, port: 8080}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: r, namespace: app}
spec:
  parentRefs: [{name: gw, sectionName: http}]
  hostnames: [a.example.test]
  rules:
  - backendRefs: [{name: svc, port: 8080}]
"""


def base() -> list[dict]:
    docs = load_docs(BASE)
    sec = copy.deepcopy(runtime_secrets()[1])
    sec["metadata"] = {"name": "cert", "namespace": "app"}
    return docs + [sec]


def obj(docs, kind, name):
    return next(d for d in docs if d.get("kind") == kind and d["metadata"]["name"] == name)


def rules_of(docs, key=None):
    return {f.rule for f in check(docs) if key is None or f.object == key}


def test_base_is_clean():
    assert check(base()) == []


def test_every_rule_cites_a_vendored_line():
    for rid, (layer, reason, what, ref) in RULES.items():
        assert layer in ("schema", "admission", "refs", "semantic"), rid
        if ".go:" in ref:
            path, line = ref.rsplit(":", 1)
            lines = (UP / path).read_text().splitlines()
            assert 1 <= int(line) <= len(lines), rid


def test_condition_reason_rules_point_at_their_constant():
    for rid, (layer, reason, what, ref) in RULES.items():
        if reason.startswith(("RouteReason", "ListenerReason")) and ref.startswith("apis/v1/") and "shared" in ref \
                or reason.startswith("ListenerReason"):
            path, line = ref.rsplit(":", 1)
            text = (UP / path).read_text().splitlines()[int(line) - 1]
            assert reason in text, (rid, text)


def test_cel_coverage_leaves_only_the_update_rule():
    cov = coverage()
    missing = [m for m, v in cov.items() if not v["implemented"]]
    assert missing == ["Value is immutable"] and cov["Value is immutable"]["transition"]
    assert all(m in cov for m in PRED)


def test_gwsem_imports_neither_nstl_nor_gwbench():
    for f in (ROOT / "src" / "gwsem").glob("*.py"):
        for node in ast.walk(ast.parse(f.read_text())):
            mods = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and node.module and node.level == 0 else []
            assert not any(m.split(".")[0] in ("nstl", "gwbench") for m in mods), f


# ---- one trigger per rule ------------------------------------------------------------------------------------

def t_gs001(d):
    obj(d, "Gateway", "gw")["spec"]["listeners"][0]["port"] = 70000


def t_gs002(d):
    hs = obj(d, "HTTPRoute", "r")["spec"]
    hs["rules"][0]["filters"] = [{"type": "RequestHeaderModifier", "requestHeaderModifier": {
        "set": [{"name": "X-A", "value": "1"}, {"name": "X-A", "value": "2"}]}}]


def t_gs003(d):
    obj(d, "HTTPRoute", "r")["metadata"]["name"] = "Not_A_Name"


def t_ga001(d):
    obj(d, "HTTPRoute", "r")["spec"]["rules"][0]["filters"] = [
        {"type": "RequestRedirect", "requestRedirect": {"scheme": "https"}}]


def t_gr001(d):
    obj(d, "HTTPRoute", "r")["spec"]["rules"][0]["backendRefs"][0].update(group="example.test", kind="Thing")


def t_gr002(d):
    obj(d, "HTTPRoute", "r")["spec"]["rules"][0]["backendRefs"][0].update(name="far", namespace="other")


def t_gr003(d):
    obj(d, "HTTPRoute", "r")["spec"]["rules"][0]["backendRefs"][0]["name"] = "absent"


def t_gr004(d):
    obj(d, "Service", "svc")["spec"]["ports"][0]["appProtocol"] = "example.test/unknown"


def t_gr010(d):
    obj(d, "Gateway", "gw")["spec"]["listeners"][1]["tls"]["certificateRefs"][0]["kind"] = "ConfigMap"


def t_gr011(d):
    obj(d, "Gateway", "gw")["spec"]["listeners"][1]["tls"]["certificateRefs"][0]["namespace"] = "other"


def t_gr012(d):
    obj(d, "Gateway", "gw")["spec"]["listeners"][1]["tls"]["certificateRefs"][0]["name"] = "absent"


def t_gr013(d):
    next(x for x in d if x.get("kind") == "Secret")["data"]["tls.crt"] = "SGVsbG8K"


def t_gt001(d):
    obj(d, "Gateway", "gw")["spec"]["listeners"][0]["allowedRoutes"] = {"kinds": [{"kind": "TCPRoute"}]}


def t_gt002(d):
    obj(d, "Gateway", "gw")["spec"]["listeners"][0]["port"] = 443


def t_gt003(d):
    ls = obj(d, "Gateway", "gw")["spec"]["listeners"]
    ls.append({"name": "tls", "port": 443, "protocol": "TLS", "hostname": "*.example.test",
               "tls": {"mode": "Passthrough"}})


def t_gt004(d):
    obj(d, "Gateway", "gw")["spec"]["listeners"][1].pop("tls")


def t_gt010(d):
    obj(d, "HTTPRoute", "r")["spec"]["parentRefs"][0]["sectionName"] = "absent"


def t_gt011(d):
    obj(d, "HTTPRoute", "r")["metadata"]["namespace"] = "other"
    obj(d, "HTTPRoute", "r")["spec"]["parentRefs"][0]["namespace"] = "app"
    obj(d, "HTTPRoute", "r")["spec"]["rules"][0]["backendRefs"][0].update(name="far")


def t_gt012(d):
    obj(d, "HTTPRoute", "r")["spec"]["hostnames"] = ["a.example.org"]


TRIGGERS = {"GS001": t_gs001, "GS002": t_gs002, "GS003": t_gs003, "GA001": t_ga001, "GR001": t_gr001,
            "GR002": t_gr002, "GR003": t_gr003, "GR004": t_gr004, "GR010": t_gr010, "GR011": t_gr011,
            "GR012": t_gr012, "GR013": t_gr013, "GT001": t_gt001, "GT002": t_gt002, "GT003": t_gt003,
            "GT004": t_gt004, "GT010": t_gt010, "GT011": t_gt011, "GT012": t_gt012}


def test_every_rule_has_a_trigger():
    assert set(TRIGGERS) == set(RULES)


@pytest.mark.parametrize("rule", sorted(TRIGGERS))
def test_rule_fires_on_its_trigger(rule):
    d = base()
    TRIGGERS[rule](d)
    got = rules_of(d)
    assert rule in got, (rule, got)


def test_rejected_objects_are_invisible_to_later_layers():
    d = base()
    t_gs003(d)
    obj(d, "HTTPRoute", "Not_A_Name")["spec"]["rules"][0]["backendRefs"][0]["name"] = "absent"
    assert rules_of(d) == {"GS003"}


def test_grant_makes_a_cross_namespace_backend_resolve():
    d = base()
    t_gr002(d)
    d.append({"apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
              "metadata": {"name": "g", "namespace": "other"},
              "spec": {"from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "app"}],
                       "to": [{"group": "", "kind": "Service"}]}})
    assert rules_of(d) == set()
    d[-1]["spec"]["to"][0]["name"] = "someone-else"
    assert rules_of(d) == {"GR002"}


def test_selector_uses_the_automatic_namespace_name_label():
    d = base()
    obj(d, "Gateway", "gw")["spec"]["listeners"][0]["allowedRoutes"] = {
        "namespaces": {"from": "Selector", "selector": {"matchLabels": {"kubernetes.io/metadata.name": "other"}}}}
    t_gt011(d)
    assert "GT011" not in rules_of(d)
    obj(d, "Gateway", "gw")["spec"]["listeners"][0]["allowedRoutes"]["namespaces"]["selector"] = {
        "matchExpressions": [{"key": "team", "operator": "NotIn", "values": ["b"]}]}
    assert "GT011" in rules_of(d)


def test_listener_distinctness_follows_the_spec_examples():
    def gw(*ls):
        return {"spec": {"listeners": [dict(name=f"l{i}", **x) for i, x in enumerate(ls)]}}
    from gwsem.semantic import listener_conflicts
    assert listener_conflicts(gw({"port": 80, "protocol": "HTTP", "hostname": "a"},
                                 {"port": 80, "protocol": "HTTP", "hostname": "b"})) == []
    assert listener_conflicts(gw({"port": 443, "protocol": "HTTPS", "hostname": "a"},
                                 {"port": 443, "protocol": "TLS", "hostname": "b"})) == []
    assert listener_conflicts(gw({"port": 53, "protocol": "TCP"}, {"port": 53, "protocol": "UDP"})) == []
    assert [r for r, *_ in listener_conflicts(gw({"port": 80, "protocol": "HTTP"},
                                                 {"port": 80, "protocol": "HTTPS"}))] == ["GT002"]
    assert [r for r, *_ in listener_conflicts(gw({"port": 443, "protocol": "HTTPS", "hostname": "a"},
                                                 {"port": 443, "protocol": "TLS", "hostname": "a"}))] == ["GT003"]


def test_two_hostname_implementations_agree():
    names = [None, "example.test", "a.example.test", "b.a.example.test", "*.example.test", "*.a.example.test",
             "other.test", "*.other.test"]
    for li, ro in itertools.product(names, names):
        assert hosts_intersect(li, ro) == (hostname_intersection(li, ro) is not None), (li, ro)


def test_store_adds_metadata_name_label():
    st = Store(load_docs("apiVersion: v1\nkind: Namespace\nmetadata: {name: n}\n"))
    assert st.ns_labels["n"] == {"kubernetes.io/metadata.name": "n"}
