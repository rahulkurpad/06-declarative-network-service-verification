import json
import re

import pytest

from nstl.baselines import BASELINES
from nstl.generator import generate, generate_dense
from nstl.verifier import errors, verify

IPV4 = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")


def test_determinism():
    assert generate(5, 24) == generate(5, 24)
    assert generate(5, 24) != generate(6, 24)


@pytest.mark.parametrize("n", [10, 12, 24, 60, 120])
@pytest.mark.parametrize("seed", range(6))
def test_generated_documents_are_clean(seed, n):
    doc = generate(seed, n)
    assert errors(verify(doc)) == []


def test_only_reserved_names_and_no_addresses():
    text = json.dumps(generate(3, 60))
    assert not IPV4.search(text)
    hosts = set(re.findall(r'"((?:[a-z0-9*-]+\.)+[a-z]+)"', text))
    assert hosts
    assert all(h.endswith((".example.test", ".svc.local")) for h in hosts)


def test_generator_covers_the_features_operators_need():
    doc = generate(1001, 45)
    pools = [p for lb in doc["load_balancers"] for p in lb["pools"]]
    assert {"weighted", "round_robin", "least_conn"} & {p["algorithm"] for p in pools}
    assert {s["tier"] for s in doc["services"]} == {"edge", "app", "data"}
    assert any(len(lb["pools"]) > 1 for lb in doc["load_balancers"])


@pytest.mark.parametrize("n", [20, 80, 320])
def test_dense_documents_are_clean_and_hold_the_requested_routes(n):
    doc = generate_dense(7001, n)
    assert errors(verify(doc)) == []
    assert all(fn(doc) == [] for fn in BASELINES.values())
    routes = sum(len(li["routes"]) for lb in doc["load_balancers"] for li in lb["listeners"])
    assert n <= routes <= n + 2
    assert len(doc["services"]) == len(generate(7001, 12)["services"])
