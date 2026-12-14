# Reproducing the numbers of the paper

Every table and number of the paper comes from a committed log or output of this repository. `make check-numbers`
recomputes all of them from these files (`tools/paper_numbers.py`, output `docs/paper_numbers.txt`), and
`make reproduce-params` regenerates the deterministic model outputs and compares them with the committed ones.
Section and table names are the paper's LaTeX labels; `docs/PAPER-LABELS.md` gives their numbers in the ePrint
version.

**Model outputs** (parameter search, hardness estimates, memory model) are deterministic and reproduce exactly.
**Measurements** (timings, noise statistics, memory) were taken on one machine and will differ on another; they are
labelled as such below.

## Model outputs

| paper | command (from `params/`) | committed output | time |
|---|---|---|---|
| tab:main, tab:variants, tab:ablation (sizes, ranks, moduli, operation counts, lambda_comp = lwe_exact - log2 D) | `python3 make_tables.py --jobs 8 --cache mt_cache > paper_tables.txt` | `params/paper_tables.txt` | ~10 min on 8 cores |
| tab:adm (admissibility threshold) | `python3 tab_adm.py > tab_adm_output.txt` | `params/tab_adm_output.txt` | 1 s |
| tab:crosscheck, the quantum figures (0.265/0.2563/0.247) and the estimator comparison of sec:params | `sage crosscheck_r3.sage /path/to/lattice-estimator > crosscheck_r3_output.txt` (estimator commit 67e4e7d) | `params/crosscheck_r3_output.txt` | hours; not re-run for this release (see below) |
| sec:prelims, low-advantage dual attacks ("at most 0.59 bits") | `python3 dual_tradeoff.py > dual_tradeoff_output.txt` | `params/dual_tradeoff_output.txt` | ~1 min |
| app:proofs-prelims, sampling error of the LSW25 reduction | `python3 lsw25_sampling.py > lsw25_sampling_output.txt` | `params/lsw25_sampling_output.txt` | 1 s |
| sec:impl, resident size of the sampling tables (92.1 MB ... 1.90 GB; MiB in the logs) | `python3 cdt_memory.py > cdt_memory_output.txt` | `params/cdt_memory_output.txt` | 1 s |
| `-D` values of every build (impl/Makefile) | `python3 build_defs.py > build_defs_output.txt` | `params/build_defs_output.txt` | ~5 min |
| known answers of sec:impl (reference values) | `python3 ../impl/kat_ref.py > ../impl/kat.txt` | `impl/kat.txt` | 1 s |

The lattice-estimator output is the logged output of the development version of `crosscheck_r3.sage`, which also
estimated instances of modes that are not part of the paper; the committed file keeps the lines of the rows of
`paper_tables.txt` (and its summary lines), and the release script estimates exactly these instances. It has not
been re-run for this release.

## Measurements (Intel Xeon 6776P, KVM guest, one core)

| paper | command (from `impl/`) | committed log |
|---|---|---|
| tab:bench (all columns), tab:compare (our rows), Enc/Dec times of the abstract, introduction and conclusion, first-decryption cost and Gaussian-sampling share (sec:impl) | `make bench` (see conditions below) | `impl/bench/bench_*_r3.txt` |
| sec:impl, measurement conditions (load averages of the benchmark session) | (the session runner) | `impl/logs/bench_session.log` |
| sec:impl, set-up peak RSS and time of the sampling tables (247.6 MB ... 5.06 GB; 0.38 to 8.86 s) | `make build/cdt_setup && sh measure_cdt_setup.sh` (Linux, GNU time) | `impl/logs/cdt_setup_measured.txt` |
| sec:impl, hardening ablation (per-set and pooled differences, diagnostic builds, run-to-run deviation) | `python3 ../params/hardening_ab_described.py` (analysis of the committed runs) | `impl/hardening-ab/runs/`, `runs-diag/`, `params/hardening_ab_described.json`, `params/hardening_ab_described_output.txt` |
| sec:impl, known-answer counts (21 benchmark binaries, 20 library builds) | (development repository) | `impl/logs/kat_development_run.log` |

Benchmark files: `bench_k2_d20_r3` = full tree, k = 2, N = 2^20 (`pathwe_k2a`); `bench_k4_d10_r3` = k = 4
(`pathwe_k4a`); `bench_sparse_k2_d30_r3`, `bench_sparse_k2_d50_r3` = one sparse path at 2^30 and 2^50 (`pathwe_s30a`,
`pathwe_s50a`); `bench_wc_sparse_k2_d20_r3` = worst-case (`pathwe_wc20a`); `bench_wcq128_sparse_k2_d20_r3` = main set
(`pathwe_wq20a`). In each file: `ciphertext` is the sender message (ct); `digest of ...` the digest time; `Enc (both
messages)` and `Dec` the per-operation means over the run; `noise: empirical std ... predicted ...` the noise columns;
`max |noise| ... = q/x` the last column; `wrong-message bit error rate` the unchosen-message BER; `expand pp from
seed` the parameter expansion; `witness NTT (cached)` and `check takes ... per opening` the first-decryption terms;
`worst sigma_max / bound` the worst honest opening relative to beta_sp.

### Measurement conditions

The committed timings come from one benchmark session on the development machine (2026-12-11, 21:46 to 21:52 UTC for
these six runs; `impl/logs/bench_session.log`), with binaries built from the development code at commit 0130c2d,
which compiles to the same object code as this release (`docs/VERIFICATION.md`). Each binary ran pinned to one core
(cpu 2, `taskset`) with its sibling hyper-thread idle, one configuration at a time, after the one-minute load average
had stayed below 0.5 for 15 s (the `GATE` lines). The file headers name the runner script of the development
repository (`bench3_run.sh`), which is not part of this release; an equivalent run is

```sh
cd impl && make build/pathwe_k2a
# wait until the machine is idle (one-minute load average below 0.5)
taskset -c 2 ./build/pathwe_k2a > bench/bench_k2_d20_r3.txt
```

or `make bench BENCH_WRAPPER="taskset -c 2"` for all six. Each figure is the mean over the operations of one run.

Two statements of the paper's measurement paragraph rest on other logs than this session:
- "at most 1.10 during a run": this maximum of the one-minute load average was logged by an earlier benchmark batch of
  the development repository (2026-12-11, 09:35 to 09:58 UTC, code 8a65d8a), whose largest value occurred during a
  configuration that is not part of this release. The session that produced the committed `bench_*_r3.txt` files
  records the load at the start and at the end of each run only: at most 0.38 at the start and at most 0.72 at the
  end (`impl/logs/bench_session.log`).
- The CDT set-up measurements (`impl/logs/cdt_setup_measured.txt`, one-minute load 0.21) ran at the development commit
  8a65d8a; the table of the main set (sigma* = 2^22.34) was measured under the name of a development configuration with
  the same sigma* (`pathwe_wq20s`).

## Tests behind the implementation section

| paper (sec:impl) | command | |
|---|---|---|
| start-up known-answer tests (NTT, ChaCha20 with fast key erasure, SHAKE128) | run by every binary and by `lot_setup`; constants checked by `impl/test_kat.py` | |
| known answers from an independent Python reference | `make -C impl test-kat` | 6 benchmark binaries (30 checks) and 4 libraries (48 checks) in this release; the paper's counts (21 binaries, 201 checks; 20 libraries, 244 checks) were taken in the development repository, which has more configurations (`impl/logs/kat_development_run.log`) |
| library interface: length checks, lot_verify, mutex, wiping | `make -C impl test-api test-hardening` | |

## Not reproducible from this release

- The A/B timing runs of the hardening ablation compare the hardened code with the code before the hardening, which
  exists only in the development history; the release ships the runs and the analysis (`impl/hardening-ab/README.md`).
- The comparison rows of other schemes in tab:compare (FHS, DKLLMR, ZYYS26) are taken from the cited papers.
