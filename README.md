# PQ-WOMBAT

Post-quantum witness encryption for Merkle openings and laconic oblivious transfer (LOT), from Module-LWE.

This repository is the code release of the paper

> Tomer Solberg. *PQ-WOMBAT: Post-Quantum Witness Encryption for Merkle Openings and Laconic OT.*
> IACR Forthcoming on the IACR Cryptology ePrint Archive (number to be added).

It contains the C implementation of the scheme and of the LOT against semi-honest receivers, a shared library with a
C header and a Python binding, the parameter search and hardness estimators, and the logs behind every number of the
paper. The paper itself is published on ePrint and is not part of this repository.

**Status: research code.** It has not been audited, it is not constant time, and it is secure only against
semi-honest receivers. Read [Security status and limitations](#security-status-and-limitations) before any use.

## What it does

A receiver commits to a database `D` of `N = k^D` bits with a lattice (Module-SIS) Merkle tree and publishes the
digest (`root`). A sender who knows only `root` encrypts two 32-byte messages `m0, m1` for a position `i`; the
receiver, who holds the opening of position `i`, decrypts `m_{D[i]}` and learns nothing about the other message
(sender privacy against semi-honest receivers). The digest is a few KB, a sender message a few hundred KB, and
neither depends on `N` beyond the depth of the tree.

```
receiver:  root, openings = hash(D, indices)          (digest of D; opening of each index)
sender:    wire = send(root, i, m0, m1)                (one message, both payloads share one body)
receiver:  m = recv(root, prepare(opening_i), D[i], wire)   ->  m == m_{D[i]}
```

## Parameter sets

All sets use ring degree d = 256 and gadget base b = 2^8, and every Module-LWE instance meets 129 + log2 h bits of
classical core-SVP hardness for the loss h of its theorem (sec:params of the paper). Sizes and hardness figures are
**model outputs** of `params/`; timings are **measurements** on one core of an Intel Xeon 6776P KVM guest (single
thread, sibling hyper-thread idle; `impl/bench/`, conditions in [REPRODUCING.md](REPRODUCING.md)).

| set (build name) | N | k | r | log q | sender message | Enc | Dec | security |
|---|---|---|---|---|---|---|---|---|
| **main: worst-case, quantum-128** (`pathwe_wq20a`) | 2^20 | 2 | 5 | 28 | 487.9 KB | 14.75 ms | 1.29 ms | 128 bits classical and at the quantum core-SVP exponent; no heuristic in the security bound |
| worst-case spectral bound (`pathwe_wc20a`) | 2^20 | 2 | 5 | 29 | 463.4 KB | 10.65 ms | 1.30 ms | 128 bits classical (126 quantum core-SVP bits per instance) |
| compact (`pathwe_k2a`, library `sha20`) | 2^20 | 2 | 4 | 24 | 292.9 KB | 6.28 ms | 0.74 ms | 128 bits classical, under a digest heuristic, for databases fixed independently of the public parameters |
| compact, arity 4 (`pathwe_k4a`) | 2^20 | 4 | 4 | 26 | 370.8 KB | 11.26 ms | 1.01 ms | as compact |
| compact (`pathwe_s30a`, one sparse path) | 2^30 | 2 | 4 | 24 | 487.2 KB | 9.31 ms | 1.14 ms | as compact |
| compact (`pathwe_s50a`, one sparse path) | 2^50 | 2 | 4 | 26 | 990.2 KB | 28.74 ms | 2.65 ms | as compact |

Enc covers both payloads including Gaussian sampling; Dec uses a prepared opening (the first decryption with a new
opening adds its NTT conversion and the admissibility check, 1.7 ms at depth 20). The digest of a 2^20-bit database
takes 59.8 s (k = 2) and 46.1 s (k = 4). Each set keeps a sampling table of the payload noise in memory: 92 MiB for
the compact 2^20 set, 185 MiB at 2^50, 972 MiB (worst case) and 1.9 GiB (main set), built once per process in 0.4
to 8.9 s with a set-up peak of up to 5.1 GB. The library builds `sha10`, `sha12`, `sha16`, `sha20` are the compact
set at 2^10, 2^12, 2^16 and 2^20 leaves. The configurations are listed with their `-D` values in `impl/Makefile`.

## Security status and limitations

From the limitations of the paper; see its sections on security, parameters and implementation for details.

- **Threat model.** Sender privacy holds against *semi-honest* receivers only. There is no extractability, no
  security against malicious receivers, no simulation-based security against malicious senders, and no receiver
  privacy: the digest is a deterministic function of the database and reveals information about it.
- **Heuristics.** Correctness rests on two stated heuristics (compression error and digit distribution). Security of
  the compact sets rests on the digit heuristic and is claimed only for databases fixed independently of the public
  parameters; the worst-case sets (including the main set) need neither heuristic in the security bound.
- **Concrete security.** Hardness figures are core-SVP estimates of constant-advantage attacks (our estimator and the
  lattice estimator, `params/crosscheck_r3_output.txt`); the cost model assumes without proof that the reductions'
  extra work at most doubles the running time. 128 bits are claimed classically, per message; at the quantum
  exponent only for the quantum-128 sets (the main set). That the reduction holds against quantum adversaries is the
  paper's own argument.
- **Setup.** The proofs treat the public parameters as uniform; the implementation expands them from a seed by
  SHAKE128 (the heuristic step of ML-KEM). The seed is a fixed hash of the parameter set and a public deployment
  label (`lot_setup`), and adversaries are assumed to hold no advice about it. Labels chosen by an adversary, for
  instance after choosing the database, are not covered.
- **Implementation.** Not constant time. The sampling table of the payload noise is accessed at sample-dependent
  addresses (a cache-timing channel to co-resident processes: run senders on dedicated hosts); the samplers branch on
  a table tie with probability at most n 2^-63 per sample; the receiver's admissibility check and NTT have
  data-dependent timing (on the receiver's own opening). A library image serialises its calls. The code has not
  been audited.
- **No integrity.** A receiver always gets a 32-byte value; a wrong beta or a message for another digest gives an
  unrelated value. Use the output as the key of an authenticated encryption if this must be detected.
- **Openings** are an in-process format (no canonical serialisation; 8-byte aligned buffers).
- **Fail-closed set-up.** `lot_setup` terminates the process on a failed randomness self-test, a `getentropy`
  failure or a failed allocation, instead of returning an error (docs/API.md, "Failure behaviour").

## Build and test

Requirements: a C11 compiler (gcc or clang; the build pins `-std=gnu17`), GNU make, Python 3 (standard library only; tested
with 3.12, 3.8 or later expected). The CI workflow builds and tests on Linux x86-64 (gcc, clang) and macOS arm64 (clang); local runs used Linux x86-64 with gcc 13.3; the code needs a little-endian host and
`getentropy`. The hardening tests need Linux with GNU binutils (`nm`, `objdump`). Re-running the lattice-estimator
cross-check needs SageMath and the lattice estimator (`params/README.md`).

```sh
make                  # impl/build/: pathwe_* benchmark binaries, liblot_*.so libraries, test programs
make test             # C tests, known answers, Python binding, parameter tests, paper numbers (a few minutes)
make test SKIP_LARGE=1   # the same without the two sets that need 2.5 / 5.1 GB of memory at set-up
make test-hardening   # wiping, locking, length checks, lot_verify forgeries, exported symbols (Linux)
make asan             # C tests under AddressSanitizer and UBSan
make bench            # benchmarks of paper table tab:bench into impl/bench/ (pin to an idle core)
make clean
```

## Quick start

C: `examples/quickstart.c` (built and run by `make test`) is a complete program with return-code checks:

```sh
make -C impl build/lotlib_sha10.o
cc -std=gnu17 -I impl examples/quickstart.c impl/build/lotlib_sha10.o -lm -lpthread -o quickstart && ./quickstart
```

It sets up the library with a deployment label, hashes a database, verifies and prepares the opening of one index,
sends two messages for it and recovers the one selected by the database bit. A program can also load
`impl/build/liblot_<set>.so` dynamically (as the Python binding does).

Python (standard library only):

```python
import sys; sys.path.insert(0, "python")
from pqwombat_lot import Lot
lot = Lot("sha10", label=b"my-deployment/v1")
bits = bytes(lot.info.leaves // 8)               # database: bit i is bit i%8 of byte i/8
root, (opening,) = lot.hash(bits, [5])
wire = lot.send(root, 5, b"\x01" * 32, b"\x02" * 32)
assert lot.recv(root, lot.prepare(opening), 0, wire) == b"\x01" * 32
```

The complete interface (return codes, buffer sizes, threading, wire formats) is in [docs/API.md](docs/API.md).
`impl/test_api.c` and `python/test_lot.py` are worked examples.

## Threading and randomness

One mutex per library image serialises every call, so threads may share an image; throughput scales with processes
(not measured). Each call wipes the library's secret buffers with a write the compiler cannot remove and burns the
stack to the depth the call can reach; a calling thread needs at least 2 MiB of stack (set it explicitly for
secondary threads on macOS, whose default is 512 KiB). Randomness comes from ChaCha20 with fast key erasure keyed by
`getentropy` (AES-256-CTR, without key erasure, is a build option on macOS: `-DRNG_AES_CTR`); a forked child erases
the parent's key and buffered output and rekeys before its first draw. At start-up the library checks the NTT,
ChaCha20, fast key erasure and SHAKE128 against known answers and refuses to set up on a mismatch.

## Repository layout

```
impl/        pathwe.c (scheme, LOT, benchmark program), lotlib.c + lot.h (library), Makefile, tests
  bench/     benchmark logs of paper table tab:bench
  logs/      other logs behind the paper's numbers (benchmark session, sampling-table set-up, known answers)
  hardening-ab/  runs and analysis of the hardening ablation (sec:impl)
python/      pqwombat_lot.py (ctypes binding) and its tests
params/      parameter search, hardness estimators, lattice-estimator cross-check, their outputs; see params/README.md
tools/       paper_numbers.py: every number of the paper's tables from the logs (output docs/paper_numbers.txt)
docs/        API.md, VERIFICATION.md (how this release was derived and checked), AI-PROVENANCE.md, PAPER-LABELS.md
```

## Reproducing the paper

[REPRODUCING.md](REPRODUCING.md) maps every table and number of the paper to the command that produces it and the
committed log or output. `make check-numbers` recomputes them from the logs (`docs/paper_numbers.txt`).

## How this release was made

The code was developed in a private repository that also contains modes and applications outside the paper. This
release keeps only what the paper needs; the out-of-scope compile-time modes were removed mechanically with `unifdef`
and the stripped sources were shown to compile to the same object code as the measured sources for every
configuration (see [docs/VERIFICATION.md](docs/VERIFICATION.md) and `docs/equivalence.log`).

## Use of generative AI

The paper carries the IACR designation "Predominantly AI-generated". Anthropic's Claude (Opus 5.5 and Fable 5.2,
through Claude Code) wrote most of the code, tests, scripts and documentation, and Google's Gemini 4 (through Cline)
part of the parameter and protocol code; the author directed the work and made the protocol, security-level and
presentation decisions. This release (its selection, the stripping, the new tests, the binding and the documentation)
was prepared by Claude Opus 5.5. See [docs/AI-PROVENANCE.md](docs/AI-PROVENANCE.md).

## License and citation

MIT, see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Report vulnerabilities as described
in [SECURITY.md](SECURITY.md); contributions: [CONTRIBUTING.md](CONTRIBUTING.md).

```bibtex
@misc{solberg2026pqwombat,
  author       = {Tomer Solberg},
  title        = {{PQ-WOMBAT}: Post-Quantum Witness Encryption for Merkle Openings and Laconic {OT}},
  howpublished = {Cryptology {ePrint} Archive, forthcoming},
  year         = {2026},
  note         = {ePrint number to be added}
}
```
