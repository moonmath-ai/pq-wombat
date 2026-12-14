# How this release was derived and checked

This repository was exported from the private development repository of PQ-WOMBAT by an export script of that
repository, from the code of the paper (development commit a59eea0; later commits change no C source). The development
repository also contains modes and applications that are not part of the paper. This file records what the export
kept and removed, and how the released sources were shown to be equivalent to the measured ones.

## Selection

Kept: the scheme and the LOT against semi-honest receivers (`impl/pathwe.c`), the library (`impl/lotlib.c`), the
six benchmark configurations of paper table tab:bench (`pathwe_k2a`, `k4a`, `s30a`, `s50a`, `wc20a`, `wq20a`), the four
library sets `sha10`..`sha20`, the test programs and tools they need, the parameter scripts and outputs behind the
paper's tables, and the logs behind its numbers.

Removed: the proof-free mode for malicious receivers (`-DPROOFFREE`) and the salted mode with receiver privacy
(`-DEQUIV`) and everything specific to them (configurations, parameter scripts, logs, tests); applications built on the
library; the proof-of-knowledge implementation; experiments of other papers; earlier configurations superseded before
the paper's measurements; internal review documents, specifications and bug reports; the paper.

## Mechanical stripping of the C sources

`unifdef -UPROOFFREE -UEQUIV -USIGMA_R -UQFIXED -UCDT_LEGACY -UTEST_EPS128 -UPQW_TEST_ABLATE_C2
-UPQW_TEST_NAIVE_SALT_SUM -USALT_NORM_SLACK -UPQW_SLACK_OVERRIDDEN` on `pathwe.c`, `lotlib.c`, `rngtest.c`,
`cdt_test.c`, `cdt_setup.c`, `harden_dl.c`, `harden_harness.c` (the last also with `-DLOT_ABI_VERSION -DNEWAPI=1`,
removing the branches for the libraries of old commits that the development tests used as controls). Every `#if` of
these files was checked: `SIGMA_R` is set only by salted configurations, `QFIXED` and `CDT_LEGACY` only by a program
of another project, and the test macros listed only by controls of salted tests. After `unifdef`, a patch embedded
in the export script edits **comments only** (references to removed modes and internal documents), removes unused
macro definitions of the removed modes, and simplifies three preprocessor conditionals whose removed operands are
undefined in every kept build. The test drivers (`harden_harness.c`, `mem_allowlist.py`) were trimmed further by hand
(they are not part of the measured code).

Code that `unifdef` cannot remove is kept, inert, so that the compiled code stays identical to the measured build:
the 255-bit sampling tables (`cdtw_*`, used by no configuration of this release), the reason codes `VR_SALT_*` (never
returned), the fields of the parameter string of other modes (fixed to `-` and hashed into `par_id`), the `mode` and
`sigma_s` fields of `lot_info_t` (always 0), the tampering offset of the internal `send_impl` (reachable only through
the test hook of `LOT_TEST` builds), and the entry points `lot_cap_time`, `lot_dec_cap`, `lot_last_tries` and
`lot_last_amb` of the shared ABI (constant results).

## Equivalence checks (docs/equivalence.log)

For each kept configuration, with the flags of the build (`-O3 -std=gnu17 -ffp-contract=off -march=native
-DUSE_BARRETT` and the set's `-D` values; gcc 13.3.0, x86-64):

1. **Preprocessed source**: `cc -E -P` of the development source and of the released source give the same token
   stream (whitespace-normalised). This shows that `unifdef` and the comment patch changed nothing that the compiler
   sees: for the six benchmark binaries, the four libraries, their `LOT_TEST` builds, `rngtest.c`, `cdt_test.c`,
   `cdt_setup.c`, and `lotlib.c` with `-DRNG_CHACHA20` and with `-DPQW_TEST -DPQW_TEST_SHAKE_FAULT -DLOT_TEST`.
2. **Object code**: `cc -c` of both sources gives byte-identical object files (same list).
3. **Behaviour under fixed entropy**: with `getentropy` replaced by a fixed stream (`LD_PRELOAD` shim), the benchmark
   binaries print the same known answers and the same quick-run output (timings masked), and the `sha10` and `sha12`
   libraries give the same digest, openings, eight sender messages, receiver outputs for both bits, `lot_verify`
   results of honest and forged openings and `lot_admissible` values; a control with another entropy stream gives
   different output, so the comparison is not vacuous.
4. **Measured binaries**: the release Makefile, on the machine and compiler of the measurements, builds the six
   benchmark binaries with the sha256 prefixes recorded in the headers of `impl/bench/*.txt` (the binaries that
   produced the paper's timings).

All checks passed (`docs/equivalence.log`, written by the export).

## Derived outputs

The export filters logs and outputs to the in-scope rows and the trimmed scripts regenerate them exactly:

| output | check |
|---|---|
| `params/paper_tables.txt` (rows of the proof-of-knowledge extraction removed) | `make_tables.py --jobs 8` of the release reproduces it byte for byte |
| `params/build_defs_output.txt` (in-scope configurations) | `build_defs.py` of the release reproduces it byte for byte |
| `params/dual_tradeoff_output.txt` (rows of other modes removed) | `dual_tradeoff.py` of the release reproduces it byte for byte |
| `params/lsw25_sampling_output.txt` | unchanged; reproduced byte for byte |
| `params/cdt_memory_output.txt` (in-scope configurations) | `cdt_memory.py` of the release reproduces it from the release Makefile |
| `params/hardening_ab_described_output.txt`, `.json` | recomputed from the shipped runs; identical to the development output except the order-effect line (it pooled the runs of a sixth configuration that is not shipped; not quoted by the paper) |
| `params/crosscheck_r3_output.txt` (lines of the paper_tables rows and the summary) | not re-run (SageMath and the lattice estimator, hours) |
| `impl/kat.txt` (in-scope sections; the label of an application removed) | `kat_ref.py` of the release regenerates it byte for byte, and every binary and library matches it (`make test-kat`) |
| `impl/logs/cdt_setup_measured.txt`, `impl/logs/bench_session.log` | lines of the in-scope sets; host name replaced |
| `params/tab_adm_output.txt` (new) | output of the new `tab_adm.py`; equal to paper table tab:adm |

`make check-numbers` recomputes every number of the paper's tables from these files (`docs/paper_numbers.txt`).

## Tests

The development repository's test suites mixed in-scope and out-of-scope tests and ran each hardening and forgery
test also against the code before its fix (a control that must fail). The release ports the in-scope tests to
`impl/test_kat.py`, `impl/test_hardening.py` and the new `impl/test_api.c` and `python/test_lot.py`, without the
controls, which need the development history. `impl/lot_h_check.c` checks the new header `impl/lot.h` against the
definitions at compile time; a wrong prototype or field width fails the build.

The release was tested in a fresh clone with `make all test asan test-hardening` on Linux x86-64 (gcc 13.3.0). The CI
workflow (`.github/workflows/ci.yml`) is set up to build and test on Ubuntu (gcc, clang) and macOS arm64 (clang); its
results are those shown by the repository's CI page.
