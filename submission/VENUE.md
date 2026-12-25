# Venue choice

## Primary: IEEE Access

Why it fits. The paper is a benchmark and gap-analysis study with released code and data. Its value is that the
evaluation is sound and reproducible, which is what IEEE Access reviews for, and it does not need a new algorithm. The
manuscript is already in IEEEtran journal format (10 pages) and Access accepts a long single-column-free journal layout
of that size. Topics in networking, software engineering and cybersecurity are in scope.

Cost and review. Access is open access with an article processing charge and a rapid review. The author should check the
current charge, and the author's eligibility for any waiver, on the journal site before submitting.

## Fallback: IEEE NetSoft (IEEE Conference on Network Softwarization)

Why it fits. Declarative configuration, intent-style verification and service management are in the programme's scope,
and a conference accepts a benchmark with a narrow claim. The paper would need to be cut to the conference page limit
(about six pages): drop the ablation, the scaling-in-routes table and one of the two kind/operator figures.

Check before use. Confirm the call for papers, the page limit and the submission deadline for the next edition. I could
not verify them from this environment.

## Not chosen now: IEEE Transactions on Network and Service Management

The scope matches, and the paper started there. The journal expects results that go beyond the author's own fault
model. Submit there only after the gaps in `HUMAN_ONLY_GAPS.md` (independent mutant authors, a product-validator
comparison, real configurations) are closed.

## Format notes

IEEEtran `[journal]`, built with Tectonic from `paper/paper.tex`. Fonts are embedded (checked by the PDF scan).
Authors: one, independent researcher, ORCID given. Reference list: 38 entries, each checked against Crossref or the
publisher page (`refs/citation_verification.csv`).
