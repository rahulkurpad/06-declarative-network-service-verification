#!/bin/sh
# Build paper/paper.pdf with tectonic (any recent release). Set TECTONIC to the binary path if it is not on PATH.
# Without tectonic the step is skipped with a notice (exit 0); REQUIRE_PDF=1 turns that into an error.
set -e
cd "$(dirname "$0")/../paper"
TECTONIC=${TECTONIC:-tectonic}
if ! command -v "$TECTONIC" >/dev/null 2>&1; then
  echo "paper: tectonic not found; paper/paper.pdf was not rebuilt." >&2
  [ -n "$REQUIRE_PDF" ] && exit 1
  exit 0
fi
SOURCE_DATE_EPOCH=1798000000 "$TECTONIC" paper.tex
shasum -a 256 paper.pdf > paper.pdf.sha256
cat paper.pdf.sha256
