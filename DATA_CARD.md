# Data card: NSTL mutation benchmark

## Summary

Synthetic output of a seeded document generator, a set of mutation operators and four baselines and the verifier. No real network,
host, address, certificate, person or organization is represented. Host names end in `.example.test` or `.svc.local`.
License: CC BY 4.0 (`LICENSE-DATA`). Code is Apache-2.0 and paper text CC BY 4.0, separately.

## Files

| File | Rows | Description |
| --- | --- | --- |
| `data/bases_manifest.csv` | 50 | Seed, object counts and a 16-hex-digit SHA-256 prefix of each base document (seeds 1000 to 1049) |
| `data/examples/*` | 43 | A clean document, the example template, and one mutant per operator that applied to it |
| `results/raw/mutants.csv` | 4750 | One row per evaluated document: id, base, kind, operator, class, site, hash prefix |
| `results/raw/pairs.csv` | 600 | Operator seeds, sites and verifier rules for each two-fault mutant |
| `results/raw/density.csv` | see file | Timings for 20 to 1280 routes on one listener, 12 services |
| `results/raw/detections.csv` | 28500 | One row per document and checker (the verifier, the 35-rule verifier and four baselines) |
| `results/raw/scaling.csv` | see file | Median-of-five timings for 10 to 1600 services, three seeds, six checkers plus template expand and verify |
| `results/raw/environment.json` | 1 | Library versions and experiment parameters |
| `results/raw/rerun_check_r2.json` | 1 | Row digests showing that a rerun with the revision-2 verifier reproduced detections, mutants and pairs exactly |
| `results/raw/independent_disagreements.csv` | 0 | Documents where an independent oracle disagreed with a rule (header only when none) |
| `data/operator_taxonomy.csv` | 37 | Fault kind and literature anchors per fault and gap operator |
| `results/summary/*` | | Statistics derived from the raw files by `scripts/make_stats.py`, and `independent_validation.json` from `scripts/independent_validation.py` |

The full mutant documents are not stored. They are regenerated from the seed, the operator identifier and the
replicate number (`nstl.mutation.seed_for`), and the hash prefix in `mutants.csv` lets you check the regeneration.

## Columns of `detections.csv`

| Column | Meaning |
| --- | --- |
| `mutant_id`, `base_id`, `size` | Document id, base id, nominal services in the base |
| `kind` | `clean`, `single`, `pair`, `benign` or `gap` |
| `op`, `cls` | Operator (pairs: `A+B`) and class (LB, RT, TL, HC, DP, PL, GP gap, BN benign) |
| `tool` | `verifier` (38 rules), `verifier_core` (the 35 core rules), `simulated_probe`, `local_lint`, `ref_integrity`, `schema_only` |
| `detected` | 1 if the checker returned at least one finding |
| `n_findings`, `rules` | Number of findings and the sorted distinct rule identifiers |
| `attributed` | Meaningful for the verifier only: a finding matched an expected rule (pairs: both injected faults) |
| `runtime_us` | Wall time of one run in microseconds, machine dependent |

## Generation and sizes

50 base documents, 12, 20, 30, 45 or 60 services (ten each). Each base receives every operator with two seeds
(operators with no applicable site yield no mutant), plus 12 two-fault mutants from operators of different classes.
Generated counts: 3156 single-fault, 600 two-fault, 500 benign, 444 gap and 50 clean documents. Two seeds can give the
same document, so the statistics count distinct documents (hash in `mutants.csv`): 2705 single-fault, 600 two-fault,
348 benign, 308 gap and 50 clean. Gap operators carry a kind, `missing-rule` or `unspecified-intent`.

## Independent corpus (`data/independent/`, `results/independent/`)

| File | Rows | Description |
| --- | --- | --- |
| `upstream/gateway-api-v1.2.1/` | 123 files | Verbatim subset of the Gateway API v1.2.1 release (Apache-2.0), digests in `UPSTREAM_SHA256SUMS` |
| `conformance_labels.csv` | 28 | Objects a conformance Go test requires to fail (21) or to be accepted (7), with reason and file:line |
| `cases.csv` | 976 | Case id, source, parent case, operator, upstream reason or CRD message, reference, fault author, license, SHA-256 |
| `labels.csv` | 1096 | One row per labelled object: expected `valid` or `invalid`, reason, layer, label source |
| `reason_rule_map.csv` | 24 | NSTL rules that count as a matched detection for each upstream reason |
| `rule_mask.csv` | 7 | Rules not counted on this corpus, with the reason |
| `FREEZE.json` | 1 | Freeze time and SHA-256 of every file that decides what is evaluated and how |
| `DEVIATIONS.md` | | Scoring decisions taken after the first evaluation |
| `reason_rule_map_v2.csv`, `gwsem_label_map.csv` | 24, 4 | R2 map (two rows differ), and the fields that make an OpenAPI finding of the layered checker match an OpenAPI label |
| `FREEZE_V2.json` | 1 | Freeze time and SHA-256 of every file R2 revised or added, written before R2 and before any run on the held-out set |
| `heldout/gateway-api-v1.2.1/` | 91 files | Verbatim `examples/standard/`, `hack/invalid-examples/standard/` and `hack/test-crds-validation.sh` of v1.2.1 (Apache-2.0), digests in `HELDOUT_SHA256SUMS` |
| `heldout/labels.csv` | 100 | 70 example objects that must be admitted and 30 invalid-example files that must be rejected, from the upstream script |
| `results/independent/v1/` | | R1, the frozen run: `raw/nstl_findings.csv`, `raw/admission.csv`, `raw/egctl_status.csv`, `raw/case_summary.csv`, `scores.csv` (8 rows per kept label), `summary.json`, `environment.json` |
| `results/independent/v2/` | | R2: the same files, plus `raw/gwsem_findings.csv` (layered-checker findings per case and object, as rule~reason~path), `raw/timing.csv` (per-case CPU time per component), `scores.csv` with 14 rows per kept label, `heldout/` and `scaling.csv` |

Sources: 53 conformance cases (the base manifests alone plus 52 tests; 5 tests excluded), 788 spec-derived fault mutants and 135 benign
mutants of the 36 positive cases, deduplicated by document hash (15 removed). Mutant documents are not stored; they are
rebuilt from the vendored files and the operator table and checked against the SHA-256 in `cases.csv`. The four TLS
Secrets the conformance suite creates at run time are rebuilt at evaluation time and never stored. Host names are the
upstream fixtures' (for example `example.com`, `second-example.org`) plus `example.test` names introduced by operators.
Faults in the negative cases were written by the Gateway API project; the mutants' fault classes come from its
specification, and their operators from this study. 41 benign labels name a renamed route and are skipped in scoring.

## Known biases

- The fault model and the verifier rules were written by the same author, so detection by the verifier measures
  consistency with that model and not recall on real configurations.
- Labels come from the operator that injected the fault, not from an independent oracle.
- Documents are regular and acyclic by construction.
- The simulated probe and the verifier share one semantics module, so the probe is not an independent oracle.
- Overall rates depend on the equal weight given to each operator.
