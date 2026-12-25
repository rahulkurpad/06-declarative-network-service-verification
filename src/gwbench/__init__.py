"""Independent Gateway API corpus: loading, spec-derived mutation and translation to NSTL.

Nothing in this package imports `nstl`. The mutation operators come from the condition reasons and CRD validation
messages of Gateway API v1.2.1, and the translator maps Gateway API objects to NSTL documents without calling the
verifier. A test enforces the import boundary.
"""
