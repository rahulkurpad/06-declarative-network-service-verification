# Venue choice

## Primary: IEEE Access

Why it fits. The paper is a benchmark and gap-analysis study with code and data to be released. Its value is that the
evaluation is sound and reproducible, which is what IEEE Access reviews for, and it does not need a new algorithm. The
manuscript is in IEEEtran journal format (15 pages). Whether Access accepts that layout and length as submitted, and
its current template, abstract-length and file rules, could not be read from this environment (the journal site
returned HTTP 403 on 2026-12-30); see `submission/READINESS_CHECKLIST.md` row 20. Topics in networking, software engineering and cybersecurity are in scope.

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
Authors: one, independent researcher, ORCID given. Reference list: 41 entries, each checked against Crossref or the
publisher page (`refs/citation_verification.csv`). Abstract: 243 words (`submission/abstract.txt`).
