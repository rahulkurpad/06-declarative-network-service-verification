"""Seeded generator of synthetic, fault-free NSTL documents.

Names use the reserved example.test and svc.local suffixes. No real hosts, addresses or certificates appear.
"""
from __future__ import annotations

import random

REFERENCE_DAY = 20000
MAX_POOL = 3


def _chunks(items: list, rng: random.Random) -> list[list]:
    out, i = [], 0
    while i < len(items):
        k = rng.randint(1, MAX_POOL)
        out.append(items[i:i + k])
        i += k
    return out


def generate(seed: int, n_services: int = 24) -> dict:
    """Build a clean document with about n_services services and n_services/12 load balancers."""
    rng = random.Random(seed)
    n_services = max(10, n_services)
    n_edge = max(2, n_services // 6)
    n_data = max(2, n_services // 4)
    n_app = max(2, n_services - n_edge - n_data)
    n_lb = max(1, min(n_edge, n_services // 12))

    certs = [{"name": "svc-wild", "subjects": ["*.svc.local"], "not_after": REFERENCE_DAY + rng.randint(200, 900),
              "key": {"type": "ecdsa", "bits": rng.choice([256, 384])}}]

    def tls(version_choices=("1.2", "1.3")):
        return {"min_version": rng.choice(version_choices), "certificate": "svc-wild"}

    edge, app, data = [], [], []
    for i in range(n_edge):
        secure = rng.random() < 0.6
        li = ({"name": "https", "port": 8443, "protocol": "https", "tls": tls()} if secure
              else {"name": "http", "port": 8080, "protocol": "http"})
        edge.append({"name": f"edge-{i:03d}", "tier": "edge", "listeners": [li], "depends_on": []})
    for i in range(n_app):
        app.append({"name": f"app-{i:03d}", "tier": "app", "depends_on": [], "listeners": [
            {"name": "http", "port": 8080, "protocol": "http"},
            {"name": "https", "port": 8443, "protocol": "https", "tls": tls()}]})
    for i in range(n_data):
        ls = [{"name": "db", "port": 5432, "protocol": "tcp"}]
        if rng.random() < 0.4:
            ls.append({"name": "dbtls", "port": 5433, "protocol": "tls", "tls": tls()})
        data.append({"name": f"data-{i:03d}", "tier": "data", "listeners": ls, "depends_on": []})

    def add_dep(src: dict, dst: dict):
        port = rng.choice([li["port"] for li in dst["listeners"]])
        if not any(d["service"] == dst["name"] and d["port"] == port for d in src["depends_on"]):
            src["depends_on"].append({"service": dst["name"], "port": port})

    for s in edge:
        for t in rng.sample(app, min(len(app), rng.randint(1, 2))):
            add_dep(s, t)
    for i, s in enumerate(app):
        for t in rng.sample(data, min(len(data), rng.randint(1, 2))):
            add_dep(s, t)
        later = app[i + 1:]
        if later and rng.random() < 0.3:
            add_dep(s, rng.choice(later))
    for i, s in enumerate(data):
        later = data[i + 1:]
        if later and rng.random() < 0.1:
            add_dep(s, rng.choice(later))
    services = edge + app + data

    lbs = []
    lb_edges: list[list[dict]] = [[] for _ in range(n_lb)]
    for i, s in enumerate(edge):
        lb_edges[i % n_lb].append(s)
    host_suffix = "example.test"
    for k in range(n_lb):
        lname = f"lb-{k:02d}"
        host = f"{lname}.{host_suffix}"
        hostnames = [host, f"api.{host}", f"web.{host}"]
        certs.append({"name": f"cert-{lname}", "subjects": [host, f"*.{host}"],
                      "not_after": REFERENCE_DAY + rng.randint(200, 900),
                      "key": rng.choice([{"type": "ecdsa", "bits": 256}, {"type": "rsa", "bits": 2048},
                                         {"type": "rsa", "bits": 3072}])})
        groups: dict[str, list[dict]] = {"http": [], "https": []}
        for s in lb_edges[k]:
            groups[s["listeners"][0]["protocol"]].append(s)
        pools = []
        for proto in ("http", "https"):
            for grp in _chunks(groups[proto], rng):
                algo = rng.choice(["round_robin", "least_conn", "weighted", "weighted"])
                members = [{"service": s["name"], "port": s["listeners"][0]["port"],
                            "weight": rng.randint(1, 5) if algo == "weighted" else 1} for s in grp]
                hc_proto = proto if rng.random() < 0.8 else "tcp"
                hc = {"protocol": hc_proto, "port": members[0]["port"], "interval_s": rng.choice([10, 15, 30]),
                      "timeout_s": rng.choice([2, 3, 5]), "healthy_threshold": rng.randint(2, 3),
                      "unhealthy_threshold": rng.randint(2, 4)}
                if hc_proto != "tcp":
                    hc["path"] = "/healthz"
                pools.append({"name": f"pool-{len(pools)}", "algorithm": algo, "upstream_protocol": proto,
                              "members": members, "health_check": hc})
        routes = []
        for j, p in enumerate(pools):
            r = {"name": f"r-{p['name']}", "priority": 100 + 10 * j,
                 "match": {"path_prefix": f"/p{j}"},
                 "action": {"type": "forward", "pools": [{"pool": p["name"], "weight": 1}]}}
            if rng.random() < 0.3:
                r["match"]["methods"] = ["GET", "HEAD"]
            routes.append(r)
        routes.append({"name": "r-api", "priority": 20, "match": {"host": f"api.{host}", "path_prefix": "/v1"},
                       "action": {"type": "forward", "pools": [{"pool": pools[0]["name"], "weight": 1}]}})
        split = ([{"pool": pools[0]["name"], "weight": 90}, {"pool": pools[1]["name"], "weight": 10}]
                 if len(pools) > 1 else [{"pool": pools[0]["name"], "weight": 1}])
        routes.append({"name": "r-default", "priority": 1000, "match": {"path_prefix": "/"},
                       "action": {"type": "forward", "pools": split}})
        https_l = {"name": "https", "port": 443, "protocol": "https", "hostnames": hostnames,
                   "tls": {"min_version": rng.choice(["1.2", "1.3"]), "certificate": f"cert-{lname}"},
                   "routes": routes}
        http_l = {"name": "plain", "port": 80, "protocol": "http", "hostnames": hostnames,
                  "routes": [{"name": "to-https", "priority": 1000, "match": {"path_prefix": "/"},
                              "action": {"type": "redirect",
                                         "redirect_to": {"scheme": "https", "host": host, "path": "/"}}}]}
        lbs.append({"name": lname, "listeners": [https_l, http_l], "pools": pools})

    policies = [{"name": "deny-telnet", "priority": 10, "effect": "deny", "src": "*", "dst": "*", "port": 23}]
    seen: set = set()

    def allow(src: str, dst: str, port: int):
        key = (src, dst, port)
        if key in seen:
            return
        seen.add(key)
        policies.append({"name": f"allow-{len(policies)}", "priority": 100 + len(policies), "effect": "allow",
                         "src": src, "dst": dst, "port": port})

    for lb in lbs:
        for p in lb["pools"]:
            for m in p["members"]:
                allow(lb["name"], m["service"], m["port"])
    for s in services:
        for d in s["depends_on"]:
            allow(s["name"], d["service"], d["port"])

    return {"nstl": "1.0", "description": f"synthetic document, seed {seed}", "reference_day": REFERENCE_DAY,
            "services": services, "load_balancers": lbs, "certificates": certs, "policies": policies,
            "default_policy": "deny"}


def generate_dense(seed: int, n_routes: int) -> dict:
    """A clean document with one load balancer whose HTTPS listener holds about n_routes routes.

    The service count stays at the minimum, so the only quantity that grows is the number of routes per listener.
    Each added route has its own path prefix and a priority ahead of the catch-all, so none shadows or ties with another.
    """
    doc = generate(seed, 12)
    lb = doc["load_balancers"][0]
    li = next(x for x in lb["listeners"] if x["protocol"] == "https")
    pool = lb["pools"][0]["name"]
    have = len(li["routes"])
    next(r for r in li["routes"] if r["name"] == "r-default")["priority"] = 60000
    for i in range(max(0, n_routes - have)):
        li["routes"].append({"name": f"r-dense-{i}", "priority": 2000 + i, "match": {"path_prefix": f"/d{i}"},
                             "action": {"type": "forward", "pools": [{"pool": pool, "weight": 1}]}})
    return doc


def template_example(replicas: int = 3) -> dict:
    """A small parametric template; expanding it with the default parameters yields a clean document."""
    rep = {"count": "${replicas}", "var": "i", "start": 1}
    return {
        "params": {"replicas": replicas, "tls_min": "1.2", "check_interval": 10},
        "nstl": "1.0", "reference_day": REFERENCE_DAY,
        "certificates": [
            {"name": "svc-wild", "subjects": ["*.svc.local"], "not_after": REFERENCE_DAY + 400,
             "key": {"type": "ecdsa", "bits": 256}},
            {"name": "cert-front", "subjects": ["front.example.test", "*.front.example.test"],
             "not_after": REFERENCE_DAY + 400, "key": {"type": "rsa", "bits": 2048}}],
        "services": [
            {"$repeat": rep,
             "$body": {"name": "web-${i}", "tier": "edge", "depends_on": [{"service": "store", "port": 5432}],
                       "listeners": [{"name": "https", "port": 8443, "protocol": "https",
                                      "tls": {"min_version": "${tls_min}", "certificate": "svc-wild"}}]}},
            {"name": "store", "tier": "data", "depends_on": [],
             "listeners": [{"name": "db", "port": 5432, "protocol": "tcp"}]}],
        "load_balancers": [{
            "name": "lb-front",
            "pools": [{"name": "web", "algorithm": "round_robin", "upstream_protocol": "https",
                       "members": [{"$repeat": rep, "$body": {"service": "web-${i}", "port": 8443, "weight": 1}}],
                       "health_check": {"protocol": "https", "port": 8443, "path": "/healthz",
                                        "interval_s": "${check_interval}", "timeout_s": 2,
                                        "healthy_threshold": 2, "unhealthy_threshold": 3}}],
            "listeners": [
                {"name": "https", "port": 443, "protocol": "https",
                 "hostnames": ["front.example.test", "www.front.example.test"],
                 "tls": {"min_version": "${tls_min}", "certificate": "cert-front"},
                 "routes": [{"name": "default", "priority": 1000, "match": {"path_prefix": "/"},
                             "action": {"type": "forward", "pools": [{"pool": "web", "weight": 1}]}}]},
                {"name": "plain", "port": 80, "protocol": "http",
                 "hostnames": ["front.example.test"],
                 "routes": [{"name": "to-https", "priority": 1000, "match": {"path_prefix": "/"},
                             "action": {"type": "redirect",
                                        "redirect_to": {"scheme": "https", "host": "front.example.test",
                                                        "path": "/"}}}]}]}],
        "policies": [
            {"$repeat": rep,
             "$body": {"name": "lb-to-web-${i}", "priority": "${i}", "effect": "allow", "src": "lb-front",
                       "dst": "web-${i}", "port": 8443}},
            {"$repeat": rep,
             "$body": {"name": "web-${i}-to-store", "priority": "${i}", "effect": "allow", "src": "web-${i}",
                       "dst": "store", "port": 5432}}],
        "default_policy": "deny"}
