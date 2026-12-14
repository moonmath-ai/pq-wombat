# Changelog

## v1.0.0 (2026-12-14)

First public release, accompanying the paper "PQ-WOMBAT: Post-Quantum Witness Encryption for Merkle Openings and
Laconic OT" (forthcoming on IACR ePrint; number to be added).

- C implementation of the witness encryption for Merkle openings and of the laconic OT against semi-honest
  receivers (`impl/pathwe.c`), with the six benchmarked parameter sets of the paper, among them the main set
  (worst-case admissibility bound, quantum-128; 488 KB per LOT message at 2^20 leaves).
- Shared library with ABI version 2 (`impl/lotlib.c`), C header `impl/lot.h`, and a ctypes Python binding
  (`python/pqwombat_lot.py`).
- Parameter search, admissibility thresholds, core-SVP estimator and lattice-estimator cross-check (`params/`).
- Benchmark logs and every log behind the paper's numbers; `tools/paper_numbers.py` recomputes them.
- Tests: smoke tests of every set, randomness and fork safety, sampling tables against an independent decimal
  computation, known answers from an independent Python reference, C API test, Python binding tests, parameter
  regression tests, hardening tests (wiping, locking, length checks, opening forgeries, exported symbols), ASan/UBSan.
- Known issues, planned for 1.1: the library terminates the process (exit status 1) on a failed randomness
  self-test, a `getentropy` failure or a failed allocation; these should become error codes on the library path.
  The reserved ABI fields and functions (docs/API.md) are deprecated.
- Derived from the development repository by `unifdef` of the modes that are not part of the paper (proof-free and
  salted modes); the released sources compile to the same object code as the measured ones (docs/VERIFICATION.md).
