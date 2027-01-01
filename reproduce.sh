#!/bin/sh
# Reproduce every result: tests, experiments, statistics, figures, citation check, PDF and the final scan.
# Usage: ./reproduce.sh                      full run (about twenty minutes); needs tectonic, builds paper/paper.pdf
#        QUICK=1 ./reproduce.sh              reuse results/raw, recompute statistics, figures and paper; the PDF is
#                                            rebuilt when tectonic is available and otherwise the committed one is scanned
#        CITATIONS_OFFLINE=1 ./reproduce.sh  check references against refs/citation_verification.csv instead of the network
# Set TECTONIC to the binary path if tectonic is not on PATH. Python 3.10 or newer.
# The independent Gateway API evaluation (full run only) downloads kube-apiserver, etcd, kubectl and egctl into .tools/
# with pinned digests (darwin-arm64); QUICK=1 rescores the committed raw results instead. A full run reruns revision 2
# (R2); the frozen R1 results in results/independent/v1/ are only rescored, since R1's translator is in commit a5dbea8.
set -e
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
if [ ! -d .venv ]; then
  "$PY" -m venv .venv
fi
.venv/bin/pip install -q -r requirements.lock
.venv/bin/pip install -q --no-deps -e .
PYX=.venv/bin/python
if [ -z "$QUICK" ]; then
  export REQUIRE_PDF=1
fi
$PYX -m pytest -q tests -k 'not repository_scan and not pdf_exists and not submission_package'
if [ -z "$QUICK" ]; then
  $PYX scripts/run_experiments.py
  $PYX scripts/export_examples.py
  $PYX scripts/analyze_pairs.py
fi
$PYX scripts/fetch_gateway_api.py --check
$PYX scripts/build_independent_corpus.py --check
$PYX scripts/build_heldout.py --check
if [ -z "$QUICK" ]; then
  [ -x .tools/egctl ] || $PYX scripts/fetch_independent_tools.py
  $PYX scripts/run_independent.py > /dev/null
  $PYX scripts/run_heldout.py > /dev/null
  $PYX scripts/gw_scaling.py > /dev/null
fi
$PYX scripts/score_independent.py --run v1 > /dev/null
$PYX scripts/score_independent.py
$PYX scripts/make_independent_report.py
$PYX scripts/independent_validation.py > /dev/null
$PYX scripts/make_stats.py > /dev/null
$PYX scripts/make_report.py
if [ -n "$CITATIONS_OFFLINE" ]; then
  $PYX scripts/verify_citations.py --offline
else
  $PYX scripts/verify_citations.py
fi
sh scripts/build_paper.sh
$PYX scripts/make_submission.py > /dev/null
$PYX scripts/scan_repo.py
$PYX -m pytest -q tests
if [ -n "$CITATIONS_OFFLINE" ]; then
  $PYX scripts/check_readiness.py --offline
else
  $PYX scripts/check_readiness.py
fi
