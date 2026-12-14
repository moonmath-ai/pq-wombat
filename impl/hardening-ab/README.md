# Hardening ablation (paper sec:impl, "Measurement conditions")

The library's hardening (wiping of secrets, the division-free modular reduction of the samplers, the range checks of
sampling tables and openings) could cost time. This directory holds the runs of an interleaved A/B timing of the
benchmark binaries without and with the hardening, and its analysis.

- `runs/r<round>_<set>_<code>.txt`: benchmark outputs of the five sets k2a, wc20a, wq20a, s50a, k4a; code `old` =
  development commit cb9f958 (before the hardening), `new` = development commit 8a65d8a (hardened). The code of this release differs from 8a65d8a only in
  `spectral_ratio` (its buffers moved from static memory to the stack and wiped, a later hardening step), which runs
  in the admissibility check and not in the timed Enc, Dec and sampling; the binary hashes are in each file's header. Six
  rounds; in each round every set ran once with each code, back to back, the order alternating between rounds, pinned
  to one core of an idle machine (Intel Xeon 6776P, KVM guest), with the load and the busy fraction of the other cpus
  recorded in each file's header.
- `runs-diag/`: diagnostic builds of wc20a, wq20a and k2a: `v1` = the hardened code with the samplers' old modular
  reduction, `v2` = the hardened code with the wiping disabled; with old and new, two rounds.
- `ab_analyze.py`: the analysis, fixed before the data (paired differences per round, t and bootstrap intervals,
  cluster bootstrap over rounds for the pooled figures). `params/hardening_ab_described.py` runs it and writes
  `params/hardening_ab_described.json` and `_output.txt`; `tools/paper_numbers.py` prints the figures the paper quotes.

The runs cannot be repeated from this repository: the `old` code exists only in the development history. The
development analysis also covered a sixth configuration, of a mode that is not part of the paper; its runs are not
shipped, and the only line of the analysis that changes without them is the order effect (36 pairs there, 30 here),
which the paper does not quote.
