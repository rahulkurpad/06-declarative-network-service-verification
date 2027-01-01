"""Revision 2 of the Gateway API evaluation: regression tests for every miss and false alarm of the frozen run, the
translator and verifier changes behind them, and the bookkeeping that keeps the two runs apart."""
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from gwbench.corpus import build
from gwbench.fixtures import REFERENCE_DAY, runtime_secrets
from gwbench.gwapi import load_docs
from gwbench.translate import translate
from gwsem import check
from gwsem.model import CONDITION
from nstl.verifier import errors, verify

ROOT = Path(__file__).resolve().parents[1]
IND = ROOT / "data" / "independent"
V1 = ROOT / "results" / "independent" / "v1"
sys.path.insert(0, str(ROOT / "scripts"))


@pytest.fixture(scope="module")
def corpus():
    cases, labels, _ = build()
    return {c["case_id"]: c for c in cases}, labels, runtime_secrets()


def _reason_hit(findings, reason):
    for f in findings:
        if f.reason == reason or f.message == reason:
            return True
        if reason.endswith("(any reason)") and CONDITION.get(f.reason) == reason.replace("False(any reason)", ""):
            return True
    return False


def v1_upstream_misses():
    S = json.loads((V1 / "summary.json").read_text())
    return [(c["object"], c["reason"]) for c in S["upstream_cases"] if c["nstl38"] == 0]


def v1_false_alarms():
    rows = csv.DictReader(open(V1 / "scores.csv"))
    return sorted({(r["case_id"], r["object"], r["detail"]) for r in rows
                   if r["checker"] == "nstl38" and r["expected"] == "valid" and r["flagged"] == "1"})


def test_v1_had_twelve_upstream_misses_and_eleven_false_alarms():
    assert len(v1_upstream_misses()) == 12
    assert len(v1_false_alarms()) == 11


@pytest.mark.parametrize("obj,reason", v1_upstream_misses())
def test_every_v1_upstream_miss_is_reported_with_its_reason(corpus, obj, reason):
    by, labels, sec = corpus
    cid = next(lb["case_id"] for lb in labels if lb["object"] == obj and lb["reason"] == reason
               and by[lb["case_id"]]["source"] == "upstream-negative")
    fs = [f for f in check(by[cid]["docs"] + sec) if f.object == obj]
    assert _reason_hit(fs, reason), (obj, reason, [(f.rule, f.reason) for f in fs])


@pytest.mark.parametrize("cid,obj,rules", v1_false_alarms())
def test_every_v1_false_alarm_is_gone(corpus, cid, obj, rules):
    import run_independent as R
    by, _, sec = corpus
    r = R.nstl_case(by[cid]["docs"], sec, R.masked_rules())
    assert r["rules"].get(obj, []) == [], (obj, rules, r["rules"].get(obj))
    assert [f for f in check(by[cid]["docs"] + sec) if f.object == obj] == []


def test_reference_grant_faults_now_reach_nstl(corpus):
    """The frozen translator flattened namespaces, so NSTL never saw a missing grant; revision 2 leaves the ref
    unresolved, and the detection is marked translator-dependent."""
    import run_independent as R
    by, labels, sec = corpus
    for lb in labels:
        c = by[lb["case_id"]]
        if c["source"] == "upstream-negative" and lb["reason"].endswith("RefNotPermitted"):
            r = R.nstl_case(c["docs"], sec, R.masked_rules())
            assert set(r["rules"].get(lb["object"], [])) & {"LB002", "TL004"}, lb["object"]
            assert set(r["dependent"].get(lb["object"], [])) & {"backend-ref-not-permitted", "cert-ref-not-permitted"}


def _first_mutant(by, op):
    return next(c for c in by.values() if c["op"] == op)


@pytest.mark.parametrize("op", ["GW-BACKEND-REF-NOT-PERMITTED", "GW-PARENT-SECTION-NO-MATCH",
                                "GW-PARENT-PORT-NO-MATCH", "GW-ROUTE-KIND-NOT-ALLOWED",
                                "GW-ROUTE-NAMESPACE-NOT-ALLOWED", "GW-LISTENER-INVALID-ROUTE-KIND",
                                "GW-LISTENER-NAME-DUPLICATE", "GW-TLS-ON-HTTP-LISTENER",
                                "GW-REDIRECT-WITH-BACKENDS"])
def test_operators_nstl_never_flagged_are_reported_by_the_layered_checker(corpus, op):
    by, labels, sec = corpus
    c = _first_mutant(by, op)
    lb = next(x for x in labels if x["case_id"] == c["case_id"])
    par = {(f.rule, f.message) for f in check(by[c["base_case"]]["docs"] + sec) if f.object == lb["object"]}
    new = [f for f in check(c["docs"] + sec) if f.object == lb["object"] and (f.rule, f.message) not in par]
    assert _reason_hit(new, lb["reason"]), (op, [(f.rule, f.reason, f.message[:60]) for f in new])


# ---- translator and verifier changes --------------------------------------------------------------------------

GW = """
apiVersion: v1
kind: Namespace
metadata: {name: app}
---
apiVersion: v1
kind: Namespace
metadata: {name: web}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: g, namespace: app}
spec:
  gatewayClassName: x
  listeners:
  - {name: wild, port: 80, protocol: HTTP, hostname: "*.example.test"}
  - {name: exact, port: 80, protocol: HTTP, hostname: "a.b.example.test"}
---
apiVersion: v1
kind: Service
metadata: {name: s, namespace: app}
spec: {ports: [{name: web, port: 8080}]}
---
apiVersion: v1
kind: Service
metadata: {name: t, namespace: web}
spec: {ports: [{name: web, port: 8080}]}
"""


def route(spec: str) -> str:
    return GW + "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: r, namespace: " \
                "app}\nspec:\n" + spec


def tr(text):
    return translate(load_docs(text), REFERENCE_DAY)


def test_same_port_listeners_with_distinct_hosts_are_not_lb007():
    t = tr(route("  parentRefs: [{name: g}]\n  rules: [{backendRefs: [{name: s, port: 8080}]}]\n"))
    assert "LB007" not in {f.rule for f in errors(verify(t.doc))}


def test_multilabel_host_is_served_and_isolated_host_is_dropped():
    t = tr(route("  parentRefs: [{name: g, sectionName: wild}]\n  hostnames: [c.d.example.test, a.b.example.test]\n"
                 "  rules: [{backendRefs: [{name: s, port: 8080}]}]\n"))
    lb = t.doc["load_balancers"][0]
    wild = next(li for li in lb["listeners"] if li["name"] == "wild")
    assert wild["hostnames"] == ["*.example.test", "c.d.example.test"]
    assert {r["match"].get("host") for r in wild["routes"]} == {"c.d.example.test"}
    codes = {e["code"] for e in t.events}
    assert {"listener-wildcard-multilabel", "host-isolated"} <= codes
    assert not {f.rule for f in errors(verify(t.doc))} & {"RT008", "LB007"}


def test_route_not_admitted_by_listeners_is_not_placed():
    text = route("  parentRefs: [{name: g}]\n  rules: [{backendRefs: [{name: s, port: 8080}]}]\n")
    text = text.replace("metadata: {name: r, namespace: app}", "metadata: {name: r, namespace: web}")
    text = text.replace("parentRefs: [{name: g}]", "parentRefs: [{name: g, namespace: app}]")
    t = translate(load_docs(text), REFERENCE_DAY)
    assert "not-allowed-by-listeners" in {e["code"] for e in t.events}
    assert all(r["name"] in t.synthetic for li in t.doc["load_balancers"][0]["listeners"] for r in li["routes"])


def test_cross_namespace_backend_needs_a_grant():
    spec = "  parentRefs: [{name: g, sectionName: wild}]\n  rules: [{backendRefs: [{name: t, namespace: web, port: 8080}]}]\n"
    t = tr(route(spec))
    assert "backend-ref-not-permitted" in {e["code"] for e in t.events}
    assert "LB002" in {f.rule for f in errors(verify(t.doc))}
    grant = ("---\napiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata: {name: x, "
             "namespace: web}\nspec:\n  from: [{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: app}]\n"
             "  to: [{group: '', kind: Service}]\n")
    t2 = tr(route(spec) + grant)
    assert "LB002" not in {f.rule for f in errors(verify(t2.doc))}


@pytest.mark.parametrize("redirect,external", [
    ("{scheme: https, hostname: x.example.test}", True),          # no 443 listener: port derived from the scheme
    ("{hostname: x.example.test}", False),                         # same scheme, listener port 80, served host
    ("{hostname: x.example.org}", True),                           # host no listener serves
    ("{hostname: x.example.test, port: 8080}", True),              # explicit port nobody listens on
])
def test_redirect_targets_are_resolved_against_the_gateway(redirect, external):
    spec = ("  parentRefs: [{name: g, sectionName: wild}]\n  hostnames: [x.example.test]\n  rules:\n"
            f"  - filters: [{{type: RequestRedirect, requestRedirect: {redirect}}}]\n")
    t = tr(route(spec))
    rd = [r["action"]["redirect_to"] for li in t.doc["load_balancers"][0]["listeners"] for r in li["routes"]
          if r["action"]["type"] == "redirect"]
    assert rd and all(bool(x.get("external")) == external for x in rd)
    assert "RT007" not in {f.rule for f in errors(verify(t.doc))}


def test_verifier_still_flags_a_local_redirect_without_a_listener():
    from tests.test_verifier_rules import base, f_rt007
    d = base()
    f_rt007(d)
    assert "RT007" in {f.rule for f in errors(verify(d))}
    d["load_balancers"][0]["listeners"][0]["routes"][0]["action"]["redirect_to"]["external"] = True
    assert "RT007" not in {f.rule for f in errors(verify(d))}


def test_lb007_fires_on_protocol_clash_and_shared_host_only():
    from tests.test_verifier_rules import base
    d = base()
    lb = d["load_balancers"][0]
    https = next(li for li in lb["listeners"] if li["protocol"] == "https")
    http = next(li for li in lb["listeners"] if li["protocol"] == "http")
    twin = dict(https, name="twin", hostnames=["other.example.test"], routes=[])
    lb["listeners"].append(twin)
    assert "LB007" not in {f.rule for f in errors(verify(d))}
    twin["hostnames"] = [https["hostnames"][0]]
    assert "LB007" in {f.rule for f in errors(verify(d))}
    twin["hostnames"] = ["other.example.test"]
    http["port"] = 443
    assert "LB007" in {f.rule for f in errors(verify(d))}


# ---- bookkeeping --------------------------------------------------------------------------------------------

def test_v1_translator_is_recoverable_from_git():
    freeze = json.loads((IND / "FREEZE.json").read_text())
    rel = "studies/06-declarative-network-service-verification/src/gwbench/translate.py"
    r = subprocess.run(["git", "show", f"a5dbea8:{rel}"], capture_output=True, cwd=ROOT)
    if r.returncode != 0:
        pytest.skip("git history not available")
    assert hashlib.sha256(r.stdout).hexdigest() == freeze["sha256"]["src/gwbench/translate.py"]


def test_v2_freeze_precedes_both_v2_runs():
    f2 = json.loads((IND / "FREEZE_V2.json").read_text())
    env = json.loads((ROOT / "results" / "independent" / "v2" / "environment.json").read_text())
    ho = json.loads((ROOT / "results" / "independent" / "v2" / "heldout" / "summary.json").read_text())
    assert env["freeze_v2_utc"] == f2["frozen_utc"] < env["evaluated_utc"]
    assert f2["frozen_utc"] < ho["evaluated_utc"]
    v1 = json.loads((V1 / "environment.json").read_text())
    assert v1["evaluated_utc"] < f2["frozen_utc"]


def test_heldout_files_are_separate_from_the_corpus():
    up = {ln.split("  ", 1)[1] for ln in (IND / "upstream" / "gateway-api-v1.2.1" / "UPSTREAM_SHA256SUMS")
          .read_text().splitlines()}
    ho = {ln.split("  ", 1)[1] for ln in (IND / "heldout" / "gateway-api-v1.2.1" / "HELDOUT_SHA256SUMS")
          .read_text().splitlines()}
    assert not (up & ho) - {"LICENSE"}
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_heldout.py"), "--check"], capture_output=True,
                       text=True)
    assert r.returncode == 0, r.stdout
