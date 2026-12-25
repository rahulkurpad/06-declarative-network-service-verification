import copy

import pytest

from nstl.generator import generate
from nstl.verifier import EXTENSION_RULES, RULES, errors, family, verify


def base():
    return copy.deepcopy(generate(2024, 30))


def https_listener(doc):
    lb = doc["load_balancers"][0]
    return lb, next(li for li in lb["listeners"] if li["protocol"] == "https")


def pool_with_hc(doc):
    for lb in doc["load_balancers"]:
        for p in lb["pools"]:
            if p.get("health_check") and p["members"]:
                return lb, p
    raise AssertionError


def weighted_pool(doc):
    for lb in doc["load_balancers"]:
        for p in lb["pools"]:
            if p["algorithm"] == "weighted":
                return p
    raise AssertionError


def allow_rule(doc):
    return next(r for r in doc["policies"] if r["effect"] == "allow" and r["src"].startswith("app-"))


def f_sch(d):
    pool_with_hc(d)[1]["health_check"]["interval_s"] = 0


def f_lb001(d):
    pool_with_hc(d)[1]["members"] = []


def f_lb002(d):
    pool_with_hc(d)[1]["members"][0]["service"] = "ghost-a"


def f_lb003(d):
    pool_with_hc(d)[1]["members"][0]["port"] = 9999


def f_lb004(d):
    for m in weighted_pool(d)["members"]:
        m["weight"] = 0


def f_lb005(d):
    p = pool_with_hc(d)[1]
    p["members"].append(copy.deepcopy(p["members"][0]))


def f_lb006(d):
    d["services"][1]["name"] = d["services"][0]["name"]


def f_rt001(d):
    lb, li = https_listener(d)
    r = next(x for x in li["routes"] if x["name"].startswith("r-pool"))
    li["routes"].append({"name": "broad", "priority": r["priority"] - 1, "match": {"path_prefix": "/"},
                         "action": {"type": "deny", "status": 403}})


def f_lb007(d):
    lb = d["load_balancers"][0]
    next(li for li in lb["listeners"] if li["protocol"] == "http")["port"] = 443


def f_lb008(d):
    lb, p = pool_with_hc(d)
    twin = copy.deepcopy(p)
    twin["name"] = "orphan"
    lb["pools"].append(twin)


def f_rt002(d):
    lb, li = https_listener(d)
    r = next(x for x in li["routes"] if x["name"].startswith("r-pool"))
    r["priority"] = 1000


def f_rt003(d):
    https_listener(d)[1]["routes"][0]["action"] = {"type": "forward", "pools": [{"pool": "nope", "weight": 1}]}


def f_rt004(d):
    li = https_listener(d)[1]
    li["routes"] = [r for r in li["routes"] if r["name"] != "r-default"]


def f_rt005(d):
    lb, li = https_listener(d)
    host = li["hostnames"][0]
    default = next(r for r in li["routes"] if r["name"] == "r-default")
    default["action"] = {"type": "redirect", "redirect_to": {"scheme": "http", "host": host, "path": "/"}}


def f_rt006(d):
    li = https_listener(d)[1]
    default = next(r for r in li["routes"] if r["name"] == "r-default")
    for ref in default["action"]["pools"]:
        ref["weight"] = 0


def f_rt008(d):
    li = https_listener(d)[1]
    next(r for r in li["routes"] if r["match"].get("host"))["match"]["host"] = "ghost.example.test"


def f_rt007(d):
    lb = d["load_balancers"][0]
    lb["listeners"] = [li for li in lb["listeners"] if li["protocol"] == "http"]
    lb["listeners"][0]["routes"][0]["action"]["redirect_to"]["scheme"] = "https"


def f_tl001(d):
    https_listener(d)[1]["tls"]["min_version"] = "1.1"


def f_tl002(d):
    li = https_listener(d)[1]
    next(c for c in d["certificates"] if c["name"] == li["tls"]["certificate"])["subjects"] = ["x.example.test"]


def f_tl003(d):
    d["certificates"][0]["not_after"] = d["reference_day"] - 1


def f_tl004(d):
    del https_listener(d)[1]["tls"]


def f_tl005(d):
    p = pool_with_hc(d)[1]
    p["upstream_protocol"] = "https" if p["upstream_protocol"] == "http" else "http"


def f_tl006(d):
    d["certificates"][0]["key"] = {"type": "rsa", "bits": 1024}


def f_tl007(d):
    for lb in d["load_balancers"]:
        if any(p["upstream_protocol"] == "https" for p in lb["pools"]):
            break
    next(c for c in d["certificates"] if c["name"] == "svc-wild")["subjects"] = ["*.other.test"]


def f_hc001(d):
    hc = pool_with_hc(d)[1]["health_check"]
    hc["timeout_s"] = hc["interval_s"]


def f_hc002(d):
    pool_with_hc(d)[1]["health_check"]["port"] = 9999


def f_hc003(d):
    p = pool_with_hc(d)[1]
    hc = p["health_check"]
    hc["protocol"] = "https" if p["upstream_protocol"] == "http" else "http"
    hc["path"] = "/healthz"


def f_hc004(d):
    p = next(p for lb in d["load_balancers"] for p in lb["pools"] if p["health_check"]["protocol"] != "tcp")
    del p["health_check"]["path"]


def f_hc005(d):
    del pool_with_hc(d)[1]["health_check"]


def f_dp001(d):
    s = next(s for s in d["services"] if s["tier"] == "app" and s["depends_on"])
    t = next(x for x in d["services"] if x["name"] == s["depends_on"][0]["service"])
    t["depends_on"].append({"service": s["name"], "port": s["listeners"][0]["port"]})


def f_dp002(d):
    next(s for s in d["services"] if s["depends_on"])["depends_on"][0]["service"] = "ghost-svc"


def f_dp003(d):
    data = next(s for s in d["services"] if s["tier"] == "data")
    edge = next(s for s in d["services"] if s["tier"] == "edge")
    data["depends_on"].append({"service": edge["name"], "port": edge["listeners"][0]["port"]})


def f_dp004(d):
    r = allow_rule(d)
    d["policies"].remove(r)


def f_dp005(d):
    next(s for s in d["services"] if s["depends_on"])["depends_on"][0]["port"] = 9999


def f_pl001(d):
    r = allow_rule(d)
    d["policies"].append({**r, "name": "dup", "effect": "deny"})


def f_pl002(d):
    r = allow_rule(d)
    d["policies"].append({**r, "name": "earlier", "effect": "deny", "priority": r["priority"] - 1})


def f_pl003(d):
    allow_rule(d)["src"] = "ghost-src"


def f_pl004(d):
    lb = d["load_balancers"][0]
    m = lb["pools"][0]["members"][0]
    d["policies"] = [r for r in d["policies"] if (r["src"], r["dst"], r["port"]) != (lb["name"], m["service"], m["port"])]


TRIGGERS = {"SCH001": f_sch, "LB001": f_lb001, "LB002": f_lb002, "LB003": f_lb003, "LB004": f_lb004, "LB005": f_lb005,
            "LB006": f_lb006, "LB007": f_lb007, "LB008": f_lb008, "RT001": f_rt001, "RT002": f_rt002, "RT003": f_rt003, "RT004": f_rt004,
            "RT005": f_rt005, "RT006": f_rt006, "RT007": f_rt007, "RT008": f_rt008, "TL001": f_tl001, "TL002": f_tl002,
            "TL003": f_tl003, "TL004": f_tl004, "TL005": f_tl005, "TL006": f_tl006, "TL007": f_tl007,
            "HC001": f_hc001, "HC002": f_hc002, "HC003": f_hc003, "HC004": f_hc004, "HC005": f_hc005,
            "DP001": f_dp001, "DP002": f_dp002, "DP003": f_dp003, "DP004": f_dp004, "DP005": f_dp005,
            "PL001": f_pl001, "PL002": f_pl002, "PL003": f_pl003, "PL004": f_pl004}


def test_every_rule_has_a_trigger():
    assert set(TRIGGERS) == set(RULES)


def test_baseline_document_is_clean():
    assert errors(verify(base())) == []


@pytest.mark.parametrize("rule", sorted(TRIGGERS))
def test_rule_fires(rule):
    doc = base()
    TRIGGERS[rule](doc)
    rules = {f.rule for f in errors(verify(doc))}
    assert rule in rules, (rule, rules)


@pytest.mark.parametrize("rule", sorted(TRIGGERS))
def test_family_switch_disables_rule(rule):
    doc = base()
    TRIGGERS[rule](doc)
    others = tuple(f for f in ("SCH", "LB", "RT", "TL", "HC", "DP", "PL") if f != family(rule))
    rules = {f.rule for f in errors(verify(doc, families=others))}
    assert rule not in rules


def test_no_internal_errors_on_malformed_documents():
    for doc in ({}, {"services": 3}, {"services": [{"name": "a"}]}):
        out = verify(doc)
        assert any(f.rule.startswith("ERR") or f.rule == "SCH001" for f in out)
        assert errors(out) and all(not f.rule.startswith("ERR") for f in errors(out))


def test_redirect_loop_requires_a_cycle():
    doc = base()
    f_rt005(doc)
    li = https_listener(doc)[1]
    default = next(r for r in li["routes"] if r["name"] == "r-default")
    default["action"] = {"type": "forward", "pools": [{"pool": doc["load_balancers"][0]["pools"][0]["name"], "weight": 1}]}
    assert "RT005" not in {f.rule for f in verify(doc)}


def test_shadowing_requires_higher_precedence():
    doc = base()
    li = https_listener(doc)[1]
    li["routes"].append({"name": "late", "priority": 2000, "match": {"path_prefix": "/"},
                         "action": {"type": "deny", "status": 403}})
    shadowed = {f.path.rsplit("/", 1)[-1] for f in verify(doc) if f.rule == "RT001"}
    assert shadowed == {"late"}


def test_extension_rules_can_be_switched_off():
    for rule in sorted(EXTENSION_RULES):
        doc = base()
        TRIGGERS[rule](doc)
        assert rule in {f.rule for f in errors(verify(doc))}
        assert rule not in {f.rule for f in errors(verify(doc, extended=False))}
    assert len(RULES) - len(EXTENSION_RULES) == 35


def test_route_host_served_by_a_wildcard_listener_name():
    doc = base()
    li = https_listener(doc)[1]
    li["hostnames"] = ["*.lb-00.example.test"]
    r = next(x for x in li["routes"] if x["match"].get("host"))
    r["match"]["host"] = "api.lb-00.example.test"
    assert "RT008" not in {f.rule for f in verify(doc)}
