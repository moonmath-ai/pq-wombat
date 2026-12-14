# AI provenance

The paper carries the IACR designation "Predominantly AI-generated". This file records which AI systems produced the
code of this release, from the history of the development repository (private; it also contains work that is not
part of the paper). Every commit is authored under the paper author's name; the system that produced a commit is
identified by its `Co-Authored-By` trailer where there is one.

## Development history (to the code of the paper, 2026-11-02 to 2026-12-13)

| commits | trailer | system |
|---|---|---|
| 399 | `Claude Opus 5.5` | Anthropic Claude Opus 5.5 through Claude Code |
| 34 | `Claude Fable 5.2` | Anthropic Claude Fable 5.2 through Claude Code (2026-12-07 to 2026-12-08) |
| 13 | none | Google Gemini 4 through Cline (2026-12-06 to 2026-12-07; attribution from the branch name and the paper's statement, git does not record the system) |

Who drafted what, as far as the files of this release are concerned (commits touching the development versions of
`impl/pathwe.c`, `impl/lotlib.c`, `params/params.py`, `params/make_tables.py`, `params/test_params.py` and the Python
known-answer reference):
- Claude Opus 5.5: all but a few commits of each of these files: the C implementation (scheme, LOT, library,
  hardening), the parameter search and estimators, the tests and the benchmark orchestration.
- Gemini 4 (no trailer): one commit each to `pathwe.c`, `lotlib.c`, `params.py` and `make_tables.py`, three to
  `test_params.py`, and two to the known-answer reference (its first independent version; `impl/kat_ref.py` here).
- Claude Fable 5.2: two commits to `pathwe.c`, one each to `lotlib.c`, `params.py`, `make_tables.py` and the
  known-answer reference, and seven to `test_params.py`.

The author chose the research direction, made the protocol, security-level and presentation decisions, and read the
review reports. AI output was checked by AI review passes in fresh contexts (with the exceptions that the paper's AI
statement lists); the review reports are not part of this release.

## This release (2026-12-14)

Prepared by Claude Opus 5.5 through Claude Code at the author's request: the selection of the files, the export
script of the development repository (unifdef of the out-of-scope modes, comment edits, log filters), the
equivalence checks (docs/VERIFICATION.md), the C header `impl/lot.h` and its compile-time check, the tests
`impl/test_api.c`, `impl/test_kat.py`, `impl/test_hardening.py` (ported from the development suites without their
controls on old commits), the Python binding `python/pqwombat_lot.py` and its tests, `tools/paper_numbers.py`,
`params/tab_adm.py`, the Makefiles, the CI workflow and all documentation. A fresh-context review of the release by a
separate Claude instance preceded publication.
