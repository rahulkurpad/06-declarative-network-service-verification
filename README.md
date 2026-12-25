# Study 06: declarative network-service verification

Research artifact for a paper prepared for IEEE submission (primary venue IEEE Access, fallback IEEE NetSoft; see `submission/VENUE.md`).
Author and contact: Rahul Kurpad (sole author), rahul.kurpad@gmail.com, ORCID 0009-0007-1478-9881.

NSTL is a small declarative template language for load balancing, routing, TLS, health checks, service
dependencies and access policy. This study contains the language schema, a template expander, a static verifier with
38 rules (35 core, 3 extension rules for the gap analysis), a seeded generator of synthetic documents, a mutation benchmark
with 32 fault operators, 5 benign operators and 5 gap operators (3 missing-rule, 2 unspecified-intent), four baseline
checkers, an independent evaluation on public Gateway API v1.2.1 conformance manifests, the raw results, the summaries, the figures and the IEEEtran paper. The paper frames the work as a mutation
benchmark and gap analysis. The verifier's 100% on the fault operators holds by construction and is not a recall
estimate. Mutants are deduplicated by document hash before counting. Baseline rates carry cluster-bootstrap intervals over
bases and over operators, and independent oracles (OpenSSL, NetworkX, brute force) check the shared semantics and four rules. The synthetic documents use reserved names (`example.test`, `svc.local`).

The independent evaluation breaks the circularity of the synthetic benchmark. Its corpus is the Gateway API v1.2.1
conformance suite (Apache-2.0): 16 negative tests whose 21 faulty objects were written and labelled by the Gateway API
project, 36 positive tests, and 788 mutants from 24 operators taken from the upstream condition reasons and CRD
validation rules. It was frozen before evaluation (`data/independent/FREEZE.json`) and translated to NSTL by
`src/gwbench`, which does not import the verifier. The verifier is compared with Kubernetes API server admission
(kube-apiserver v1.31.0 with the v1.2.1 CRDs, server-side dry run) and Envoy Gateway v1.2.1 `egctl x translate`. See
`docs/gateway_translation.md` for the rules and `data/independent/DEVIATIONS.md` for the scoring decisions taken
after the first run.

## Layout

| Path | Content |
| --- | --- |
| `schema/nstl.schema.json` | JSON Schema (draft 2020-12) of the core document |
| `src/nstl/` | `semantics`, `template`, `verifier`, `baselines`, `generator`, `mutation` |
| `scripts/` | experiments, statistics, report, citation check, repository scan, paper build |
| `tests/` | the test suite: semantics, every verifier rule, every operator, baselines, statistics, hygiene |
| `data/` | `bases_manifest.csv` (hash of each generated base), `examples/` (a clean document, a template, one mutant per operator) |
| `results/raw/` | `detections.csv` (one row per mutant and checker), `mutants.csv`, `pairs.csv`, `scaling.csv` (services), `density.csv` (routes), `environment.json` |
| `results/summary/` | `summary.json`, `by_class.csv`, `per_operator.csv`, `pair_misses.csv`, `scaling_table.csv`, `density_table.csv` |
| `paper/` | `paper.tex`, `references.bib`, `figures/`, `generated/` (tables and number macros), `paper.pdf` |
| `refs/citation_verification.csv` | per-reference check against Crossref or the publisher page |
| `docs/language.md` | short language reference |
| `data/operator_taxonomy.csv` | fault kind and literature anchors for every fault and gap operator |
| `src/nstl/oracle.py`, `scripts/independent_validation.py` | independent oracles and the comparison script |
| `src/gwbench/` | Gateway API loading, spec-derived mutation operators, translator to NSTL, corpus builder |
| `data/independent/` | vendored upstream files with digests, `cases.csv`, `labels.csv`, `conformance_labels.csv`, `reason_rule_map.csv`, `rule_mask.csv`, `FREEZE.json`, `DEVIATIONS.md` |
| `results/independent/` | `raw/` (NSTL findings, admission results, egctl status), `scores.csv`, `summary.json`, `environment.json` |
| `scripts/*independent*`, `scripts/fetch_gateway_api.py`, `scripts/kube_admission.py` | building, freezing, running and scoring the independent evaluation |
| `submission/` | cover letter, title page, venue notes, disclosures, checklist, human-only gaps, manuscript PDF and source archive |

## Reproduce

```sh
./reproduce.sh                      # full run, about twenty minutes; needs tectonic and builds paper/paper.pdf
QUICK=1 ./reproduce.sh              # reuse the raw results, recompute statistics, figures and paper
CITATIONS_OFFLINE=1 ./reproduce.sh  # check references against refs/citation_verification.csv, no network
```

The script creates `.venv` (Python 3.10 or newer), installs `requirements.lock`, installs this package into the venv,
runs the tests, the experiments, the pair replay, the statistics, the figures, the citation check, the PDF build and the
repository scan. A full run also downloads kube-apiserver, etcd, kubectl (envtest v1.31.0) and egctl v1.2.1 into
`.tools/` with pinned digests for darwin-arm64 (`scripts/fetch_independent_tools.py`), starts a throwaway API server on
127.0.0.1 for the dry-run admission check and stops it afterwards. A full run fails if `tectonic` is missing (set `TECTONIC` to its path). The scan reads the text and
metadata of every PDF with `pypdf` and fails if it cannot. Every number in the paper comes from
`paper/generated/numbers.tex`, `paper/generated/numbers_independent.tex` or the generated tables, which `scripts/make_report.py` writes from
`results/summary/summary.json`.

Detection results are deterministic. Timings in `results/raw/scaling.csv`, `results/raw/density.csv` and the
`runtime_us` column depend on the machine and will differ.

## Use the verifier

```python
import yaml
from nstl.template import expand
from nstl.verifier import verify, errors

doc = expand(yaml.safe_load(open("data/examples/template-web.nstl.yaml")))
print(errors(verify(doc)))      # [] for the clean example
```

## Licenses

| What | License | File |
| --- | --- | --- |
| Source code (`src/`, `scripts/`, `tests/`, `reproduce.sh`) | Apache-2.0 | `LICENSE` |
| Data (`results/`, `data/`, `DATA_CARD.md`) | CC BY 4.0 | `LICENSE-DATA` |
| Manuscript text and figures (`paper/`, documentation) | CC BY 4.0 | `LICENSE-TEXT` |
| Vendored Gateway API v1.2.1 files (`data/independent/upstream/`) | Apache-2.0, Kubernetes SIGs | `data/independent/upstream/gateway-api-v1.2.1/LICENSE` |

The licenses apply to the files in this repository. If a journal publishes the manuscript, its copyright terms apply to
the published version only, and the CC BY 4.0 grant for these files stays in place.

## AI assistance

Kiro, an AI coding assistant, was used to draft and debug code, tests, analysis scripts and LaTeX, and to suggest edits to the
manuscript text. It is not an author. The experiments, the checking of every reported number and the text are the author's
responsibility.
