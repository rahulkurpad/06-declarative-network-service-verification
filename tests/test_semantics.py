from nstl.semantics import (PolicyIndex, first_route, host_covers, host_matches_pattern, hosts_intersect, is_catch_all,
                            match_covers, match_intersects, methods_cover, path_covers, request_matches)


def test_wildcard_matches_one_label_only():
    assert host_matches_pattern("*.example.test", "a.example.test")
    assert not host_matches_pattern("*.example.test", "a.b.example.test")
    assert not host_matches_pattern("*.example.test", "example.test")
    assert host_matches_pattern("a.example.test", "a.example.test")


def test_host_cover_and_intersection():
    assert host_covers(None, "a.example.test")
    assert not host_covers("a.example.test", None)
    assert host_covers("*.example.test", "a.example.test")
    assert not host_covers("*.example.test", "*.b.example.test")
    assert hosts_intersect("*.example.test", "a.example.test")
    assert not hosts_intersect("a.example.test", "b.example.test")


def test_path_prefix_uses_segment_boundaries():
    assert path_covers("/a", "/a")
    assert path_covers("/a", "/a/b")
    assert not path_covers("/a", "/ab")
    assert path_covers("/", "/anything")
    assert path_covers(None, "/x")


def test_methods():
    assert methods_cover(None, ["GET"])
    assert not methods_cover(["GET"], None)
    assert methods_cover(["GET", "HEAD"], ["GET"])


def test_match_cover_and_overlap():
    broad = {"path_prefix": "/"}
    narrow = {"host": "a.example.test", "path_prefix": "/x", "methods": ["GET"]}
    assert match_covers(broad, narrow)
    assert not match_covers(narrow, broad)
    assert match_intersects(broad, narrow)
    assert not match_intersects({"path_prefix": "/a"}, {"path_prefix": "/b"})
    assert not match_intersects({"methods": ["GET"]}, {"methods": ["POST"]})


def test_first_route_prefers_lower_priority_number():
    routes = [{"name": "a", "priority": 20, "match": {"path_prefix": "/"}, "action": {}},
              {"name": "b", "priority": 10, "match": {"path_prefix": "/x"}, "action": {}}]
    assert first_route(routes, "h.example.test", "/x/y", "GET")["name"] == "b"
    assert first_route(routes, "h.example.test", "/z", "GET")["name"] == "a"
    assert request_matches({"methods": ["GET"]}, "h", "/", "GET")
    assert is_catch_all({"path_prefix": "/"})
    assert not is_catch_all({"path_prefix": "/x"})


def test_policy_decision_order_and_tie_break():
    rules = [{"name": "a", "priority": 5, "effect": "allow", "src": "x", "dst": "y", "port": 80},
             {"name": "b", "priority": 1, "effect": "deny", "src": "*", "dst": "*", "port": 80},
             {"name": "c", "priority": 9, "effect": "allow", "src": "p", "dst": "q", "port": "*"},
             {"name": "d", "priority": 9, "effect": "deny", "src": "p", "dst": "q", "port": 22}]
    idx = PolicyIndex(rules, "deny")
    assert idx.decide("x", "y", 80) == "deny"
    assert idx.decide("p", "q", 443) == "allow"
    assert idx.decide("p", "q", 22) == "deny"
    assert idx.decide("u", "v", 1) == "deny"
    assert PolicyIndex([], "allow").decide("u", "v", 1) == "allow"


def test_host_names_compare_case_insensitively():
    from nstl.semantics import host_covers, host_matches_pattern, hosts_intersect
    assert host_matches_pattern("a.example.test", "A.EXAMPLE.TEST")
    assert host_matches_pattern("*.Example.test", "x.EXAMPLE.test")
    assert not host_matches_pattern("*.example.test", "x.y.EXAMPLE.test")
    assert host_covers("A.example.test", "a.EXAMPLE.test")
    assert hosts_intersect("*.example.test", "X.Example.Test")
