import random

from nstl import oracle as O
from nstl import semantics as S


def test_oracle_matcher_basics():
    u = O.universe_for([{"host": "*.example.test"}, {"host": "a.example.test"}])
    assert O.covers({"host": "*.example.test"}, {"host": "a.example.test"}, u)
    assert not O.covers({"host": "a.example.test"}, {"host": "*.example.test"}, u)
    u = O.universe_for([{"path_prefix": "/a"}, {"path_prefix": "/ab"}])
    assert not O.intersects({"path_prefix": "/a"}, {"path_prefix": "/ab"}, u)
    assert not O.covers({"path_prefix": "/a"}, {"path_prefix": "/ab"}, u)


def test_dead_routes_union_shadow():
    r = lambda n, p, m: {"name": n, "priority": p, "match": m}
    routes = [r("a", 1, {"methods": ["GET"]}), r("b", 1, {"methods": ["POST"]}),
              r("c", 2, {"methods": ["GET", "POST"]})]
    assert O.dead_routes(routes) == {"c"}


def test_match_algebra_agrees_on_a_sample():
    rng = random.Random(1)
    hosts = [None, "a.example.test", "*.example.test", "*.a.example.test"]
    paths = [None, "/a", "/ab", "/a/b"]
    for _ in range(500):
        a = {"host": rng.choice(hosts), "path_prefix": rng.choice(paths)}
        b = {"host": rng.choice(hosts), "path_prefix": rng.choice(paths)}
        u = O.universe_for([a, b])
        assert S.match_covers(a, b) == O.covers(a, b, u)
        assert S.match_intersects(a, b) == O.intersects(a, b, u)


def test_policy_and_cycle_oracles():
    pol = [{"priority": 1, "effect": "allow", "src": "a", "dst": "*", "port": 80},
           {"priority": 1, "effect": "deny", "src": "*", "dst": "b", "port": "*"}]
    assert O.decide(pol, "a", "b", 80, "allow") == "deny"
    assert O.decide(pol, "a", "c", 80, "deny") == "allow"
    svc = [{"name": "x", "depends_on": [{"service": "y"}]}, {"name": "y", "depends_on": [{"service": "x"}]}]
    assert O.has_dependency_cycle(svc)
    assert not O.has_dependency_cycle(svc[:1] + [{"name": "y", "depends_on": []}])
