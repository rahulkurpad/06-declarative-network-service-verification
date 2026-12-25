import copy

import pytest

from nstl.generator import generate
from nstl.baselines import simulated_probe
from nstl.mutation import BY_ID, OPERATORS, apply, seed_for
from nstl.verifier import errors, verify

BASES = [generate(1000 + i, s) for i, s in enumerate([12, 20, 30, 45, 60])]
FAULTS = [o for o in OPERATORS if not o.benign and o.cls != "GP"]
BENIGN = [o for o in OPERATORS if o.benign]
GAPS = [o for o in OPERATORS if o.cls == "GP"]


def first_applicable(op):
    for i, b in enumerate(BASES):
        for rep in range(3):
            r = apply(b, op, seed_for(f"t{i}", op.id, rep))
            if r:
                return b, r
    return None


def test_operator_ids_unique_and_counts():
    ids = [o.id for o in OPERATORS]
    assert len(ids) == len(set(ids))
    assert len(FAULTS) == 32 and len(BENIGN) == 5 and len(GAPS) == 5


@pytest.mark.parametrize("op", OPERATORS, ids=lambda o: o.id)
def test_operator_applies_and_leaves_input_untouched(op):
    snap = copy.deepcopy(BASES)
    hit = first_applicable(op)
    assert hit is not None
    base, (mut, site) = hit
    assert mut != base and site
    assert BASES == snap


@pytest.mark.parametrize("op", FAULTS, ids=lambda o: o.id)
def test_fault_is_detected_and_attributed(op):
    base, (mut, _) = first_applicable(op)
    rules = {f.rule for f in errors(verify(mut))}
    assert rules & set(op.expected), (op.id, rules)


@pytest.mark.parametrize("op", BENIGN, ids=lambda o: o.id)
def test_benign_mutation_stays_silent(op):
    for i, b in enumerate(BASES):
        r = apply(b, op, seed_for(f"t{i}", op.id, 0))
        assert r is not None
        assert errors(verify(r[0])) == []


MISSING_RULE = [o for o in GAPS if o.gap_kind == "missing-rule"]
UNSPECIFIED = [o for o in GAPS if o.gap_kind == "unspecified-intent"]


def test_gap_operators_are_split_by_kind():
    assert len(MISSING_RULE) == 3 and len(UNSPECIFIED) == 2
    assert all(o.expected for o in MISSING_RULE) and not any(o.expected for o in UNSPECIFIED)


@pytest.mark.parametrize("op", MISSING_RULE, ids=lambda o: o.id)
def test_missing_rule_gaps_are_silent_without_the_added_rule(op):
    base, (mut, _) = first_applicable(op)
    assert errors(verify(mut, extended=False)) == []
    assert {f.rule for f in errors(verify(mut))} & set(op.expected)


@pytest.mark.parametrize("op", UNSPECIFIED, ids=lambda o: o.id)
def test_unspecified_intent_gaps_are_silent_under_the_core_rules(op):
    base, (mut, _) = first_applicable(op)
    assert errors(verify(mut, extended=False)) == []


@pytest.mark.parametrize("op_id", ["DP-CYCLE", "DP-TIER-INVERSION", "DP-BAD-PORT"])
def test_dependency_operators_keep_the_policy_consistent(op_id):
    op = BY_ID[op_id]
    for i, b in enumerate(BASES):
        for rep in range(3):
            r = apply(b, op, seed_for(f"t{i}", op.id, rep))
            if not r:
                continue
            rules = {f.rule for f in errors(verify(r[0]))}
            assert "DP004" not in rules and not any(x.startswith("PL") for x in rules), (op_id, rules)
            if op_id != "DP-BAD-PORT":
                assert simulated_probe(r[0]) == [], op_id


def test_mutation_is_deterministic():
    op = FAULTS[0]
    a = apply(BASES[0], op, 5)
    b = apply(BASES[0], op, 5)
    assert a == b
    assert seed_for("x", "y", 0) != seed_for("x", "y", 1)


def test_operators_are_independent_of_verifier_rule_text():
    for op in FAULTS:
        assert op.expected and all(isinstance(e, str) for e in op.expected)
