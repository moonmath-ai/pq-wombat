# Third-party notices

This repository contains no vendored third-party source files. Every file is original to this project and is
released under the MIT license (LICENSE). The following parts implement published standards, or follow the structure
of well-known public implementations, and are written for this project:

| part | file | basis | notes |
|---|---|---|---|
| Keccak-f[1600] permutation and SHAKE128 | `impl/pathwe.c` | FIPS 202 (NIST); round constants, rotation offsets and lane permutation from the specification | The compact loop structure of `keccakf` (theta, rho-pi with a rotation table, chi, iota) is the textbook form also used by the public-domain "readable" Keccak code of the Keccak team and by tiny_sha3 (M.-J. O. Saarinen, MIT license). No code was copied; should a reader regard the structure as derived from tiny_sha3, its MIT license is compatible with this release. |
| ChaCha20 block function | `impl/pathwe.c` | RFC 8439 (IETF); test vector of its section 2.3.2 | Fast key erasure after D. J. Bernstein, "Fast-key-erasure random-number generators" (2017). |
| NTT | `impl/pathwe.c` | negacyclic NTT with the twiddle ordering of the CRYSTALS-Dilithium reference implementation (comment in `invntt`) | Twiddle factors are computed at start-up; no tables or code are copied. |
| Stack burn and non-elidable wipe | `impl/pathwe.c` | the pattern of libgcrypt's `_gcry_burn_stack` and of BoringSSL's `OPENSSL_cleanse` (comments) | Re-implemented in a few lines; no code is copied. |
| Discrete Gaussian sampling tables | `impl/pathwe.c` | cumulative distribution tables computed at start-up in fixed point | |

Tools used but not distributed:
- The lattice estimator (https://github.com/malb/lattice-estimator, LGPL-3.0-or-later) is called by
  `params/crosscheck_r3.sage` as an external program; it is not part of this repository.
- SageMath (GPL) runs `params/crosscheck_r3.sage`; it is not part of this repository.
- The Python scripts use the standard library only (`params/hardening_ab_described.py` uses SciPy if it is
  installed, BSD-3-Clause, and falls back to its own Student-t quantile otherwise).
