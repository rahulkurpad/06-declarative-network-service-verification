import math

from make_stats import dedupe, fit


def test_dedupe_keeps_first_document_per_kind():
    mut = [{"mutant_id": "a", "kind": "single", "op": "X", "doc_sha256_16": "h1"},
           {"mutant_id": "b", "kind": "single", "op": "X", "doc_sha256_16": "h1"},
           {"mutant_id": "c", "kind": "single", "op": "Y", "doc_sha256_16": "h2"},
           {"mutant_id": "d", "kind": "gap", "op": "Z", "doc_sha256_16": "h1"}]
    det = [{"mutant_id": m["mutant_id"], "tool": "verifier"} for m in mut]
    rows, counts = dedupe(det, mut)
    assert [r["mutant_id"] for r in rows] == ["a", "c", "d"]
    assert counts["raw"]["single"] == 2 + 1 and counts["effective"]["single"] == 2
    assert counts["operators_with_duplicates"] == {"X": {"raw": 2, "effective": 1}}


def test_fit_recovers_known_exponents():
    linear = fit([(n, 0.5 * n) for n in (10, 100, 1000, 10000)], 100)
    quad = fit([(n, 1e-3 * n ** 2) for n in (10, 100, 1000, 10000)], 100)
    assert math.isclose(linear["slope"], 1.0, abs_tol=1e-9) and math.isclose(linear["slope_tail"], 1.0, abs_tol=1e-9)
    assert math.isclose(quad["slope"], 2.0, abs_tol=1e-9)
