# Submission package

| File | Content |
| --- | --- |
| `manuscript.pdf` | Compiled paper (copy of `paper/paper.pdf`) |
| `manuscript-source.zip` | `paper.tex`, `references.bib`, figures and generated tables, fixed timestamps |
| `abstract.txt` | Plain-text abstract for submission forms |
| `COVER_LETTER.md`, `TITLE_PAGE.md`, `DECLARATIONS.md` | Text for the submission form |
| `VENUE.md` | Primary and fallback venue with reasons and checks to make |
| `CHECKLIST.md` | What is verified automatically and what is left to the author |
| `HUMAN_ONLY_GAPS.md` | Work only a person can do |
| `READINESS_CHECKLIST.md` | Final 20-item readiness check with status and evidence per row; checked by `scripts/check_readiness.py` |
| `SHA256SUMS` | Checksums of the generated files |

`scripts/make_submission.py` regenerates the three generated files and the checksums. `reproduce.sh` runs it after the PDF
build.
