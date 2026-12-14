# Parameters and hardness estimates

Everything in this directory is a **model**: parameter search, admissibility thresholds, core-SVP hardness
estimates and memory model. The outputs are committed next to the scripts and reproduce exactly
(`make reproduce-params` from the repository root). Python standard library only, except the lattice-estimator
cross-check (SageMath).

| script | purpose | output | paper |
|---|---|---|---|
| `params.py` | parameter search for one configuration (variant, arity, gadget base, ring degree, error width, proof technique): smallest modulus and rank meeting correctness (failure 2^-80), the security proof's noise conditions and the hardness target; compression widths; sizes and operation counts. Core-SVP estimator (primal uSVP, dual, MSIS) of app:estimation | (library; `python3 params.py --help`) | sec:params |
| `digits_rig.py` | admissibility threshold of honest openings (lem:admissible, lem:digit-vector, lem:slot-mgf) and the norm bound (lem:norm) | (library) | sec:prelims |
| `make_tables.py` | every parameter set quoted in the paper | `paper_tables.txt` | tab:main, tab:variants, tab:ablation |
| `tab_adm.py` | admissibility thresholds of the compact sets | `tab_adm_output.txt` | tab:adm |
| `crosscheck_r3.sage` | every set of `paper_tables.txt` against the lattice estimator (commit 67e4e7d), with quantum exponents | `crosscheck_r3_output.txt` | tab:crosscheck, sec:params |
| `dual_tradeoff.py` | low-advantage dual attacks (time/advantage trade-off) | `dual_tradeoff_output.txt` | sec:prelims |
| `lsw25_sampling.py` | sampling error of the LSW25 reduction for every plain-tree set | `lsw25_sampling_output.txt` | app:proofs-prelims |
| `cdt_memory.py` | memory of the sampling tables per build (exact for the table layout of `impl/pathwe.c`) | `cdt_memory_output.txt` | sec:impl |
| `build_defs.py` | the `-D` values of every build of `impl/Makefile` | `build_defs_output.txt` | |
| `hardening_ab_described.py` | statistics of the hardening ablation (runs in `impl/hardening-ab/`) | `hardening_ab_described_output.txt`, `.json` | sec:impl |
| `test_params.py` | regression tests: each pins a number of the paper | | |

Row names of `paper_tables.txt`: `elwe logN=n` the compact sets (tab:main) and the library sets; `elwe k=4`, `elwe
strong` (= quantum-128 compact), `elwe worstcase`, `elwe worstcase q128` (the main set), `elwe q128`, `none`
(floor), `stat` (flooding at kappa_s = 40), `stat matched` (flooding at kappa_s = 128 + log2(2D)), `ablation ...`,
`rigorous worstcase` (heuristic-free, not implemented), `hinted ...` (sec:hinted). Fields: `k b d sig r logq D`, `p`
(bits kept per body and payload coefficient), `ct` (sender message, KB), `lwe_exact` (core-SVP bits of the MLWE
instance), `target` (129 + log2 h), `adm_bits` (admissibility failure exponent), `sigstar` (payload noise width),
`enc`/`dec` (modular multiplications), `digest` (multiplications for the whole tree), `crs` (bytes, hinted only).

Re-running the lattice-estimator cross-check:

```sh
git clone https://github.com/malb/lattice-estimator && git -C lattice-estimator checkout 67e4e7d
cd params && nice -n 10 sage crosscheck_r3.sage ../lattice-estimator > crosscheck_r3_output.txt   # hours, 8 processes
```

The committed `crosscheck_r3_output.txt` is the output of the development version of this script (it also estimated
instances of modes that are not part of the paper), restricted to the rows of `paper_tables.txt`; see REPRODUCING.md.
