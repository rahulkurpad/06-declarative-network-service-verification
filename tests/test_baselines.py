import copy

from nstl.baselines import BASELINES, local_lint, simulated_probe, ref_integrity, schema_only
from nstl.generator import generate

DOC = generate(2024, 30)


def fresh():
    return copy.deepcopy(DOC)


def first_pool(d):
    return next(p for lb in d["load_balancers"] for p in lb["pools"] if p["members"] and p.get("health_check"))


def test_baselines_are_silent_on_clean_documents():
    for name, fn in BASELINES.items():
        assert fn(fresh()) == [], name


def test_schema_only_sees_structure_not_references():
    d = fresh()
    first_pool(d)["members"][0]["service"] = "ghost-a"
    assert schema_only(d) == []
    first_pool(d)["health_check"]["timeout_s"] = 0
    assert schema_only(d)


def test_local_lint_misses_dangling_reference_but_sees_expiry():
    d = fresh()
    first_pool(d)["members"][0]["service"] = "ghost-a"
    assert local_lint(d) == []
    d["certificates"][0]["not_after"] = d["reference_day"] - 1
    assert local_lint(d)


def test_ref_integrity_sees_dangling_but_not_weak_tls():
    d = fresh()
    li = next(li for lb in d["load_balancers"] for li in lb["listeners"] if li["protocol"] == "https")
    li["tls"]["min_version"] = "1.0"
    assert ref_integrity(d) == []
    first_pool(d)["members"][0]["service"] = "ghost-a"
    assert ref_integrity(d)


def test_simulated_probe_ignores_weak_tls():
    d = fresh()
    li = next(li for lb in d["load_balancers"] for li in lb["listeners"] if li["protocol"] == "https")
    li["tls"]["min_version"] = "1.0"
    assert simulated_probe(d) == []


def test_simulated_probe_sees_blocked_flow_to_a_sole_member():
    d = fresh()
    lb, pool = next((lb, p) for lb in d["load_balancers"] for p in lb["pools"] if len(p["members"]) == 1)
    m = pool["members"][0]
    d["policies"] = [r for r in d["policies"] if (r["src"], r["dst"], r["port"]) != (lb["name"], m["service"], m["port"])]
    assert any(f.rule == "PROBE-BACKEND" for f in simulated_probe(d))


def test_simulated_probe_sees_shadowed_route():
    d = fresh()
    li = next(li for li in d["load_balancers"][0]["listeners"] if li["protocol"] == "https")
    r = next(x for x in li["routes"] if x["name"].startswith("r-pool"))
    li["routes"].append({"name": "broad", "priority": r["priority"] - 1, "match": {"path_prefix": "/"},
                         "action": {"type": "deny", "status": 403}})
    assert any(f.rule == "PROBE-MISROUTE" for f in simulated_probe(d))


def test_simulated_probe_needs_every_member_to_fail_to_notice_a_bad_member():
    d = next(x for x in (generate(s, 45) for s in range(20))
             if any(len(p["members"]) > 1 for lb in x["load_balancers"] for p in lb["pools"]))
    pool = next(p for lb in d["load_balancers"] for p in lb["pools"] if len(p["members"]) > 1)
    pool["members"][0]["port"] = 9999
    assert not [f for f in simulated_probe(d) if f.rule == "PROBE-BACKEND"]
