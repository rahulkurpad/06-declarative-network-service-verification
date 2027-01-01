# Submission checklist

Status as built. "Auto" items are checked by `reproduce.sh`; "Manual" items need the author.

| Item | Status |
| --- | --- |
| Manuscript PDF builds from source with Tectonic | Auto (`scripts/build_paper.sh`) |
| IEEEtran journal class, one author, ORCID, contact | Done |
| Abstract in plain text (`abstract.txt`) matches the numbers in the paper | Auto (`scripts/make_submission.py`, test) |
| Keywords (IEEE index terms) | Done, in the manuscript and `TITLE_PAGE.md` |
| Every cited key exists, every entry is cited, every entry verified online | Auto (`scripts/verify_citations.py`, test) |
| Reference entries carry pages, volume, month or URL with access date | Done |
| Figures vector PDF, fonts embedded, readable in grayscale (hatching, distinct markers) | Done |
| Every number in the text comes from generated macros | Auto (test) |
| Tests pass | Auto |
| Independent corpus frozen (R1 and R2 records), rebuild matches, vendored upstream and held-out files unchanged | Auto (`scripts/build_independent_corpus.py --check`, `scripts/fetch_gateway_api.py --check`, `scripts/build_heldout.py --check`, tests) |
| R1 rescoring reproduces its committed scores; R2 freeze precedes both R2 runs | Auto (tests) |
| Tool versions of the independent evaluation recorded | Auto (`results/independent/v1/environment.json`, `results/independent/v2/environment.json`) |
| No local paths, secrets or scope terms in files or PDF text and metadata | Auto (`scripts/scan_repo.py`) |
| AI-use disclosure names the tool and its narrow scope | Done (Acknowledgment, `DECLARATIONS.md`) |
| Data and code availability statement | Done (`DECLARATIONS.md`) |
| Venue fees, deadlines, page limits | Manual (see `VENUE.md`) |
| Author's final read and sign-off | Manual |
| Copyright or open-access form | Manual |
