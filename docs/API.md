# Library interface (ABI version 2)

The library `liblot_<set>.so` is built from `impl/lotlib.c` (which includes `impl/pathwe.c`) for one parameter set;
`impl/Makefile` lists the sets (`LOTLIB`, `DEFS_lot_*`). The declarations are in `impl/lot.h`, which is checked
against the definitions at compile time (`impl/lot_h_check.c`). The Python binding `python/pqwombat_lot.py` wraps
the same calls. All sizes are in `lot_info_t` after `lot_info`.

## Data

| object | size | format |
|---|---|---|
| database | `leaves / 8` bytes | bit `i` is bit `i % 8` of byte `i / 8` |
| digest (`root`) | `r * 256` `uint32_t` words | coefficient form, each below `q`; `lot_root_pack` gives the wire form of `root_bytes` bytes (r ring elements, `logq` bits per coefficient, LSB first) |
| opening | `opening_bytes` | in-process struct (no canonical encoding; do not send it over a network or store it across library versions); buffer 8-byte aligned |
| prepared opening (`wit`) | `wit_bytes` | in-process, from `lot_prepare`; buffer 8-byte aligned |
| sender message (`wire`) | `wire_bytes` | index (8 bytes, little-endian), then the body coefficients (`pc` bits each, LSB first, level by level, the on-path leaf column of the bottom level omitted), then the two payloads (`pstar` bits per coefficient) |
| messages | 32 bytes | `m0`, `m1`, `m_out` |

## Functions

Return codes: `-1` before `lot_setup` (or a wrong opening length for `lot_verify` and `lot_admissible`), `-2` an
index or `beta` out of range, `-3` a context or label not allowed, `-4` a buffer length that does not match the set,
`-6` not available in this mode.

| function | purpose | returns |
|---|---|---|
| `int lot_abi_version(void)` | ABI version; check it first | 2 |
| `void lot_info(lot_info_t *)` | parameters and sizes; `par_id`, `seed_crs` set by `lot_setup`; `q` is 0 until `lot_setup` or `lot_params` | |
| `int lot_params(char *buf, size_t cap)` | canonical parameter string `P` (`par_id = SHAKE128(tag || P)`); works before `lot_setup` | `strlen(P)` |
| `int lot_setup(const uint8_t *label, size_t len)` | deployment set-up: `seed_crs = SHAKE128(tag || par_id || len || label)`, public matrices expanded from it; start-up known-answer tests | 0; -1 NTT or SHAKE128 self-test failure (or sampling tables too wide for q); -2 already set up with another label; -3 label longer than 65535. **Terminates the process** (exit status 1) on a ChaCha20 or fast-key-erasure self-test failure, a `getentropy` failure or a failed allocation (fail-closed) |
| `int lot_hash(bits, bits_len, idx, n, root_out, openings, openings_len)` | receiver: digest of the database and the openings of `n` indices (`openings_len = n * opening_bytes`) | 0, -1, -2, -4 |
| `int lot_verify(root, opening, opening_len, beta)` | the path relation of the paper (def:relation): linear equations of every level, canonical coefficients, `||x||_inf <= b/2 + 1`, index below `leaves`, and the admissibility (spectral) bound | 1 in the relation, 0 not, -1 |
| `double lot_admissible(opening, opening_len)` | worst ratio `sigma_max / beta_sp` over the levels (admissible iff <= 1) | ratio, -1 |
| `uint64_t lot_opening_index(opening, opening_len)` | index recorded in an opening | index, `UINT64_MAX` |
| `int lot_prepare(opening, opening_len, wit, wit_len)` | receiver: NTT form of an opening, once per opening | 0, -1, -4 |
| `int64_t lot_send(root, index, m0, m1, ctx, wire, wire_cap)` | sender: message for `index` transferring `m0` if `D[index] = 0` and `m1` if `D[index] = 1`; `ctx` must be `NULL` | `wire_bytes`, -1, -2, -3, -4 |
| `int lot_recv(root, wit, wit_len, beta, wire, wire_len, ctx, m_out, tries_out, amb_out)` | receiver: `m_beta`; `ctx` must be `NULL`; `tries_out`, `amb_out` may be `NULL` (set to 0) | 1; -1 before set-up or a message for another index; -2; -3; -4 |
| `int lot_root_pack(root, out, out_cap)` / `int lot_root_unpack(in, in_len, root)` | digest wire format | 0 / -4; 1 / 0 (wrong length, coefficient not below `q`, or `q` not yet known: before `lot_setup` or `lot_params`) |
| `lot_cap_time`, `lot_dec_cap`, `lot_last_tries`, `lot_last_amb` | reserved, deprecated (see below) | -6, 0, 0, 0 |

### Reserved ABI fields and functions

The library ABI (version 2) is shared with modes of the development code that are not part of this release. To
keep the compiled library identical to the measured build, the following are kept but inert and deprecated:
`lot_info_t.mode` (always 0), `lot_info_t.sigma_s` (always 0), `lot_ctx_t` (only `NULL` is accepted), the
`tries_out`/`amb_out` arguments of `lot_recv` (set to 0), and `lot_cap_time`, `lot_dec_cap`, `lot_last_tries`,
`lot_last_amb`. A future ABI version may remove them.

### Parameter string

`P` is a `;`-separated list of `KEY=VALUE` fields, for example
`ver=PQ-WOMBAT/B2;mode=sh;K=2;DEPTH=10;R=4;LOGQ=24;Q=16770049;LOGB=8;LOGBT=-;MR=-;RT=-;PC=19;PSTAR=5;NK=-;PADB=-;SIGMA_E=8.0;LOG_SIGMA_STAR=17.94;ADM_C=11.6919;SIGMA_R=-;PTG_BITS=-;EPS_GRID=-;EPS1=-;EPSS=-;CDT_SALT=-`.
The fields with value `-` belong to modes that are not in this release; they are part of the hashed string, so
they must stay as they are. `impl/kat_ref.py` builds `P`, `par_id` and `seed_crs` independently.

### Failure behaviour

The library is fail-closed: a ChaCha20 or fast-key-erasure self-test failure, a `getentropy` failure or a failed
allocation terminates the process with exit status 1 (also in later calls that allocate, such as the first
`lot_send`). Only the NTT and SHAKE128 self-tests report failure through `lot_setup`'s return value -1.

### Receiver obligations

- `lot_recv` does **not** check that the opening belongs to `root`: call `lot_verify(root, opening, ..., beta)` once
  for each opening before using it (an honest `lot_hash` output always verifies).
- There is **no integrity tag**: a wrong `beta`, or a message for another digest, still returns 1 with an unrelated
  `m_out`. Applications that must detect this should use `m_out` as the key of an authenticated encryption.
- The scheme is secure only against semi-honest receivers; see the README.

## Deployment label and public parameters

`lot_setup` derives the public seed from the parameter set and a public label chosen by the deployment, and expands
the public matrices from it by SHAKE128 rejection sampling (as in ML-KEM). Senders and receivers must use the same
label and library set; the label is bound into `seed_crs` (and hence into every public matrix), the set into
`par_id`. The security analysis assumes the label is fixed before any database is chosen and that adversaries hold no
advice about the seed; do not let an adversary choose the label. A library image keeps one set-up; to use two labels
in one process, load two copies of the library file (the Python binding does this automatically).

## Threading, fork and memory

- One mutex per library image serialises all calls; threads may share an image. A `fork()` waits for an in-flight
  call; the child's generator erases the parent's key and buffered output and rekeys from the OS before its first
  draw.
- Each call wipes the library's secret buffers (static and heap) with a write the compiler cannot remove, and burns
  the stack below its frame to the depth the call can reach (at most about 360 KiB for the 2^20 set). A calling thread
  needs at least 2 MiB of stack; macOS gives secondary threads 512 KiB by default (`pthread_attr_setstacksize`).
  Buffers owned by the caller (messages, openings, prepared openings, Python objects) are not wiped by the library.
- Memory: each image keeps the sampling table of its payload noise (92 MiB for the compact sets), built in
  `lot_setup`.

## Randomness

ChaCha20 (RFC 8439 block function) with fast key erasure, keyed with 32 bytes from `getentropy` and rekeyed in a
forked child. On macOS, `-DRNG_AES_CTR` selects AES-256-CTR from CommonCrypto instead, which has no key erasure.
Secrets are uniform modulo q by rejection; errors use cumulative distribution tables with 191-bit entries, cut at 16
standard deviations (per-sample statistical distance at most `n 2^-192 + 2^-184.7`; see the paper, sec:impl).

## Side channels

Not constant time. The Gaussian samplers scan tables of up to 2,048 entries in full and use a branch-free binary
search on larger tables (the payload noise), whose memory addresses depend on the secret sample: a cache-timing
channel to co-resident processes (run senders on dedicated hosts). The samplers branch on a sample only when its high
word equals a table entry (probability at most `n 2^-63`). Rejection samplers, the admissibility check and the NTT
of openings (receiver side, on the receiver's own data) have data-dependent timing.

## Python binding

`python/pqwombat_lot.py` (standard library only): `Lot(cfg="sha10", label=b"", lib_dir=None, path=None)` loads
`liblot_<cfg>.so` from `lib_dir`, `$PQWOMBAT_LIB_DIR` or `impl/build`, checks the ABI version, refuses `LOT_TEST`
builds and runs `lot_setup(label)`. Digests are `bytes` of `r * 256` little-endian `uint32` coefficients (checked to
be below `q`); openings, prepared openings and messages are `bytes`. Methods: `params()`, `hash(bits, indices)`
-> `(root, [openings])`, `verify(root, opening, beta)` -> bool, `admissible(opening)`, `opening_index(opening)`,
`prepare(opening)`, `send(root, index, m0, m1)`, `recv(root, wit, beta, wire)`, `wire_index(wire)`,
`root_pack(root)`, `root_unpack(data)`. Errors raise `ValueError`/`TypeError` (arguments) or `LotError` (a negative
return code).

## Test builds

`-DLOT_TEST` adds test hooks (`lot_setup_test_seed`, `lot_test_*`) used by `impl/test_kat.py` and
`impl/test_hardening.py`; such a library carries the marker string `PQW_TEST_BUILD` and must not be deployed (the
Python binding refuses it; `make test-hardening` checks that production libraries export no hook).
