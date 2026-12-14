/*
 * lotlib.c -- shared-library interface to pathwe.c: laconic OT against semi-honest receivers over a database
 * supplied by the caller, with a wire format for sender messages and digests. The C declarations are in lot.h,
 * the reference documentation in docs/API.md. SPDX-License-Identifier: MIT
 *
 * One parameter set per build (compile-time macros, exactly as for pathwe.c; the Makefile target `lotlib` builds the
 * LOTLIB sets). ABI version 2 (lot_abi_version): every caller buffer comes with its length; root arrays are
 * R * 256 u32 words (lot_info.root_bytes describes the packed form).
 *
 * Threading model: one library image is thread-safe and serialises its calls with one mutex, so
 * throughput scales with processes, not threads. A fork() in any thread waits until an in-flight library call
 * returns (a lot_hash of a 2^20-leaf database takes about a minute); the child's generator wipes the parent's key and
 * buffer and rekeys from the OS before its first draw. Two images of one set in one process (copies under other names) have
 * independent state. Every call ends with a stack burn of a fixed per-entry depth (PQW_BURN_*), so a thread needs at
 * least twice that much stack (under 2 MiB for every LOTLIB set; the Linux default for threads is 8 MiB, CPython's
 * threads on macOS get 16 MiB, but plain pthreads on macOS default to 512 KiB, below the 2^20 sets' need: callers
 * there must set the stack size, e.g. pthread_attr_setstacksize(&a, 2 << 20)).
 * Memory hygiene: secrets in static memory and on the stack are wiped before a call returns; Python objects
 * (keys, messages) held by callers are not.
 *
 *   lot_setup(label, len)      derive seed_crs from (par_id, label), expand the public parameters (once per image)
 *   lot_hash(bits, bits_len, idx, n, root, openings, openings_len)
 *                              digest of a K^DEPTH-bit database; records the openings of n indices
 *   lot_verify(root, op, op_len, beta)
 *                              1 iff the opening is in the path relation of def:relation, including the spectral
 *                              (admissibility) bound
 *   lot_prepare(op, op_len, wit, wit_len)   receiver: NTT of an opening, once per opening
 *   lot_send(root, i, m0, m1, ctx, wire, wire_cap)
 *                              sender message for index i, packed to the wire format; ctx must be NULL (the
 *                              semi-honest payload binds no context). No tampering parameter: the test-only offset
 *                              exists only in LOT_TEST builds (lot_test_send_delta).
 *   lot_recv(root, wit, wit_len, beta, wire, wire_len, ctx, m_out, tries_out, amb_out)
 *                              receiver: recover m_beta. The semi-honest mode has no integrity tag and always reports
 *                              success, so callers must detect a wrong m_beta themselves (for instance by using it as
 *                              the key of an authenticated encryption). tries_out/amb_out (nullable) are always 0.
 *   lot_cap_time, lot_dec_cap, lot_last_tries, lot_last_amb
 *                              part of the ABI shared with modes of the development code that are not in this
 *                              release; here they return -6, 0, 0 and 0.
 *
 * Openings (opening_t) are an in-process format: the raw struct, padding zeroed by lot_hash, field nb used by tests
 * only. An opening that leaves the process needs a canonical encoding, which is not implemented.
 *
 * Not constant-time (see docs/API.md, "Side channels").
 *
 * Mode: semi-honest (elLWE, the paper's scheme figure fig:scheme). Messages are 32 bytes (256 bits).
 *
 * Wire format of a sender message: index (8 bytes, little-endian), then every transmitted body
 * coefficient as a PC-bit value, LSB first (level, child, column, coefficient; the on-path leaf
 * column of the bottom level is omitted), then the two payloads c*_beta (PSTAR bits per coefficient). Its length is
 * 8 + ceil(ct_bits / 8) bytes, ct_bits as in pathwe.c. A digest is R ring elements, LOGQ bits per
 * coefficient.
 */
#define PATHWE_NO_MAIN
#define LOT_LIB
#include "pathwe.c"

#define API __attribute__((visibility("default")))

#define LOT_ABI_VERSION 2

/* One mutex per image: a default (normal) mutex, taken by every exported function. At fork the
 * forking thread takes it (prepare) and releases it in parent and child, so the child never inherits a mutex held by
 * another thread; the generator's child handler (registered after it) then wipes the parent's key and buffer. */
static pthread_mutex_t pqw_lock = PTHREAD_MUTEX_INITIALIZER;
static void pqw_lock_acquire(void) { pthread_mutex_lock(&pqw_lock); }
static void pqw_lock_release(void) { pthread_mutex_unlock(&pqw_lock); }
__attribute__((constructor)) static void pqw_lib_init(void) {
  if (pthread_atfork(pqw_lock_acquire, pqw_lock_release, pqw_lock_release)) { fprintf(stderr, "pthread_atfork failed\n"); abort(); }
  rng_register_fork(); /* registered here, outside the lock (glibc 2.28-2.35 hold atfork_lock during handlers) */
}
/* Stack burn depths: the deepest call chain of each entry point plus a margin. The deep entry points (lot_hash
 * recursing through subtree, lot_verify) are bounded by the model below, which test SU of impl/test_hardening.py
 * checks by measuring the stack high-water mark of each entry point. */
#define PQW_FRAME_SUBTREE ((2 * R + 2) * sizeof(poly) + 1024)
#define PQW_BURN_DEEP ((size_t)(DEPTH + 2) * PQW_FRAME_SUBTREE + (2 * R + 2 * W + 8) * sizeof(poly) + sizeof(acc_t) * 4 + 65536)
#define PQW_BURN_SHALLOW ((size_t)(2 * R + 2 * W + 8) * sizeof(poly) + sizeof(acc_t) * 4 + 65536)
#define LOCKED(depth, expr) do { pqw_lock_acquire(); expr; pqw_burn_stack(depth); pqw_lock_release(); } while (0)
/* The implementations stay out of line: the burn then starts below the frames they used, whatever the optimiser
 * would inline; test TI of impl/test_hardening.py checks the symbols and calls in every library. */
#define PQW_IMPL __attribute__((noinline))

/* Statistics of the shared ABI (always 0 in the semi-honest mode, which has no soft decoder). */
static uint64_t last_tries = 0;
static unsigned last_amb = 0;

typedef struct {
  wit_t wt;
  double window; /* always 0 here (a field of the shared ABI layout) */
} lwit_t;

#define LOT_FLAG_NONCANONICAL 1u

typedef struct {
  int32_t k, depth, r, logq, logb, pc, pstar, mode; /* mode: always 0 (semi-honest) in this release */
  uint32_t q;
  uint32_t flags; /* bit 0: LOT_FLAG_NONCANONICAL (lot_setup_test_seed of a LOT_TEST build was used) */
  uint64_t leaves, wire_bytes, root_bytes, opening_bytes, wit_bytes;
  double sigma_s; /* always 0 here (a field of the shared ABI layout) */
  uint8_t par_id[32];
  uint8_t seed_crs[32];
} lot_info_t;

static int ready = 0;
static uint32_t setup_flags = 0;
static uint8_t setup_seed[32];

/* ------------------------------------------------------------------ bit packing */

typedef struct { uint8_t *p; uint64_t bit; } bw_t;
static void put_bits(bw_t *w, uint32_t v, int nb) {
  for (int i = 0; i < nb; i++, w->bit++) {
    if (!(w->bit & 7)) w->p[w->bit >> 3] = 0;
    w->p[w->bit >> 3] |= (uint8_t)(((v >> i) & 1) << (w->bit & 7));
  }
}
typedef struct { const uint8_t *p; uint64_t bit; } br_t;
static uint32_t get_bits(br_t *r, int nb) {
  uint32_t v = 0;
  for (int i = 0; i < nb; i++, r->bit++) v |= (uint32_t)((r->p[r->bit >> 3] >> (r->bit & 7)) & 1) << i;
  return v;
}

static uint64_t wire_bytes(void) { return 8 + (ct_bits() + 7) / 8; }

static void ct_pack(uint8_t *out, const ct_t *ct) {
  memcpy(out, &ct->index, 8);
  bw_t w = {out + 8, 0};
  for (unsigned L = 0; L < DEPTH; L++) {
    unsigned iL = digit(ct->index, L);
    for (unsigned j = 0; j < K; j++) {
      if (SKIP_BLOCK(L, j, iL)) continue;
      for (unsigned u = 0; u < W; u++)
        for (unsigned n = 0; n < N; n++) put_bits(&w, ct->c[L][j][u][n], PC);
    }
  }
  for (int b = 0; b < 2; b++)
    for (unsigned n = 0; n < N; n++) put_bits(&w, ct->cstar[b][n], PSTAR);
  while (w.bit & 7) put_bits(&w, 0, 1);
}

/* Returns 0 if the index is out of range. */
static int ct_unpack(ct_t *ct, const uint8_t *in) {
  memcpy(&ct->index, in, 8);
  uint64_t leaves = 1;
  for (int i = 0; i < DEPTH; i++) leaves *= K;
  if (ct->index >= leaves) return 0;
  br_t r = {in + 8, 0};
  for (unsigned L = 0; L < DEPTH; L++) {
    unsigned iL = digit(ct->index, L);
    for (unsigned j = 0; j < K; j++) {
      if (SKIP_BLOCK(L, j, iL)) continue;
      for (unsigned u = 0; u < W; u++)
        for (unsigned n = 0; n < N; n++) ct->c[L][j][u][n] = get_bits(&r, PC);
    }
  }
  for (int b = 0; b < 2; b++)
    for (unsigned n = 0; n < N; n++) ct->cstar[b][n] = get_bits(&r, PSTAR);
  return 1;
}

/* ------------------------------------------------------------------ API */

static uint64_t n_leaves(void) {
  uint64_t leaves = 1;
  for (int i = 0; i < DEPTH; i++) leaves *= K;
  return leaves;
}

API int lot_abi_version(void) { return LOT_ABI_VERSION; }

PQW_IMPL static void lot_info_impl(lot_info_t *info) {
  memset(info, 0, sizeof *info);
  info->k = K; info->depth = DEPTH; info->r = R; info->logq = LOGQ; info->logb = LOGB; info->pc = PC;
  info->pstar = PSTAR;
  info->mode = 0;
  info->q = Q;
  info->flags = setup_flags;
  info->leaves = n_leaves();
  info->wire_bytes = wire_bytes();
  info->root_bytes = ((uint64_t)R * N * LOGQ + 7) / 8;
  info->opening_bytes = sizeof(opening_t);
  info->wit_bytes = sizeof(lwit_t);
  memcpy(info->par_id, pqw_par_id, 32);
  memcpy(info->seed_crs, pqw_seed_crs, 32);
}
API void lot_info(lot_info_t *info) { LOCKED(4096, lot_info_impl(info)); }

/* Write the canonical parameter string P into buf. Returns strlen(P) (P is truncated if cap <= strlen(P)). */
API int lot_params(char *buf, size_t cap) {
  int r;
  LOCKED(4096, { if (!Q) ntt_init(); r = (int)pqw_param_string(buf, cap); });
  return r;
}

/* SHAKE128("") known answer, run at library set-up. */
static int shake_selftest(void) {
  static const uint8_t kat[8] = {0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d};
  shake_t sh;
  shake128_init(&sh, NULL, 0);
  for (int i = 0; i < 8; i++)
    if (shake128_byte(&sh) != kat[i]) return 0;
  return 1;
}

static int lot_setup_common(const uint8_t pseed[32], uint32_t flags) {
  if (ready) return (memcmp(pseed, setup_seed, 32) || flags != setup_flags) ? -2 : 0;
  if (!shake_selftest()) { fprintf(stderr, "SHAKE128 self-test failed\n"); return -1; }
  memcpy(setup_seed, pseed, 32);
  memcpy(pqw_seed_crs, pseed, 32);
  setup_flags = flags;
  rng_init();
  ntt_init();
  if (!ntt_selftest()) return -1;
  pqw_compute_par_id(pqw_par_id);
  cdt_init(&cdt_e, SIGMA_E);
  cdt_init(&cdt_star, exp2(LOG_SIGMA_STAR));
  /* enc(): e* = e'' + e' is reduced by modq_small, which needs |e'' + e'| < q (no-wrap condition) */
  if ((uint64_t)cdt_star.n + cdt_e.n >= Q) { fprintf(stderr, "FATAL: CDT tables too wide for q\n"); return -1; }
  pqw_expand_crs(pseed);
  scratch = xcalloc(DEPTH, sizeof *scratch);
  scratch_ntt = xcalloc(DEPTH, sizeof *scratch_ntt);
  /* functions of the benchmark program in pathwe.c, unused by the library: referenced to silence -Wunused */
  (void)quick; (void)db_seed; (void)now; (void)round_var; (void)witness_norm2;
  ready = 1;
  return 0;
}

/* Canonical deployment setup: derives seed_crs from (par_id, label) and expands the public parameters. */
PQW_IMPL static int lot_setup_impl(const uint8_t *label, size_t label_len) {
  if (label_len > 65535 || (label_len > 0 && !label)) return -3;
  if (!Q) ntt_init();
  uint8_t pid[32], sc[32];
  pqw_compute_par_id(pid);
  pqw_compute_seed_crs(sc, pid, label, (uint16_t)label_len);
  return lot_setup_common(sc, 0);
}
API int lot_setup(const uint8_t *label, size_t label_len) {
  int r;
  LOCKED(PQW_BURN_SHALLOW, r = lot_setup_impl(label, label_len));
  return r;
}

#ifdef LOT_TEST
/* Test-only setup with an explicit 32-byte seed; sets LOT_FLAG_NONCANONICAL. Only in LOT_TEST builds: no test entry
 * point in the production ABI. */
API int lot_setup_test_seed(const uint8_t pseed[32]) {
  if (!pseed) return -3;
  int r;
  LOCKED(PQW_BURN_SHALLOW, r = lot_setup_common(pseed, LOT_FLAG_NONCANONICAL));
  return r;
}
#endif

/* Secrets of the digest computation in static and heap memory. */
static void wipe_issuance(void) {
  if (scratch) pqw_wipe(scratch, (size_t)DEPTH * sizeof *scratch);
  if (scratch_ntt) pqw_wipe(scratch_ntt, (size_t)DEPTH * sizeof *scratch_ntt);
}

/* Digest of the database `bits` (K^DEPTH bits, packed LSB first, bits_len = K^DEPTH / 8 bytes). For each of the n
 * indices idx[t], the opening is written to openings + t * opening_bytes (openings_len = n * opening_bytes; n may be 0
 * with openings NULL). Every length is checked before any buffer is read (-4); lengths are compared in uint64, where
 * n * opening_bytes < 2^32 * 2^32 cannot wrap (n is 32-bit, opening_bytes < 2^22 for every set). */
PQW_IMPL static int lot_hash_impl(const uint8_t *bits, size_t bits_len, const uint64_t *idx, unsigned n, uint32_t *root_out,
                                  void *openings, size_t openings_len) {
  if (!ready) return -1;
  uint64_t leaves = n_leaves();
  if (!bits || (uint64_t)bits_len != leaves / 8 || !root_out) return -4;
  /* n < 2^32 and sizeof(opening_t) < 2^32, so the uint64 product cannot wrap */
  if ((uint64_t)openings_len != (uint64_t)n * (uint64_t)sizeof(opening_t) || (n && (!openings || !idx))) return -4;
  for (unsigned t = 0; t < n; t++)
    if (idx[t] >= leaves) return -2;
  db_ext = bits;
  targets = (opening_t *)openings;
  n_targets = n;
  for (unsigned t = 0; t < n; t++) {
    memset(&targets[t], 0, sizeof targets[t]);
    targets[t].index = idx[t];
  }
  poly root[R];
  subtree(root, 0, 0);
  memcpy(root_out, root, sizeof root);
  db_ext = NULL;
  targets = NULL;
  n_targets = 0;
  wipe_issuance();
  return 0;
}
API int lot_hash(const uint8_t *bits, size_t bits_len, const uint64_t *idx, unsigned n, uint32_t *root_out,
                 void *openings, size_t openings_len) {
  int r;
  LOCKED(PQW_BURN_DEEP, r = lot_hash_impl(bits, bits_len, idx, n, root_out, openings, openings_len));
  return r;
}

/* 1 iff the opening is in the relation of def:relation, including its spectral (admissibility) bound; 0 if not; -1
 * on a wrong length or before set-up. */
PQW_IMPL static int verify_full(const uint32_t *root, const opening_t *op, int beta) {
  poly rt[R];
  memcpy(rt, root, sizeof rt);
  int rc = verify_reason(rt, op, beta);
  if (rc == VR_OK && !(spectral_ratio(op) <= 1)) rc = VR_SPECTRAL;
  return rc;
}
API int lot_verify(const uint32_t *root, const void *opening, size_t opening_len, int beta) {
  if (!opening || !root || opening_len != sizeof(opening_t)) return -1;
  int r;
  LOCKED(PQW_BURN_DEEP, r = ready ? verify_full(root, (const opening_t *)opening, beta) == VR_OK : -1);
  return r;
}

/* Worst spectral ratio of the opening's levels (admissible iff <= 1); -1 on a wrong length or before set-up. */
API double lot_admissible(const void *opening, size_t opening_len) {
  if (!opening || opening_len != sizeof(opening_t)) return -1;
  double r;
  LOCKED(PQW_BURN_SHALLOW, r = ready ? spectral_ratio((const opening_t *)opening) : -1);
  return r;
}

API uint64_t lot_opening_index(const void *opening, size_t opening_len) {
  if (!opening || opening_len != sizeof(opening_t)) return UINT64_MAX;
  return ((const opening_t *)opening)->index;
}

/* Receiver precomputation for one opening (NTT form). 0, -1 before set-up, or -4 on a wrong length or an index out of
 * range. */
PQW_IMPL static int lot_prepare_impl(const void *opening, size_t opening_len, void *wit, size_t wit_len) {
  if (!ready) return -1;
  if (!opening || !wit || opening_len != sizeof(opening_t) || wit_len != sizeof(lwit_t)) return -4;
  const opening_t *op = (const opening_t *)opening;
  if (op->index >= n_leaves()) return -4;
  lwit_t *lw = (lwit_t *)wit;
  wit_prepare(&lw->wt, op);
  lw->window = 0;
  return 0;
}
API int lot_prepare(const void *opening, size_t opening_len, void *wit, size_t wit_len) {
  int r;
  LOCKED(PQW_BURN_DEEP, r = lot_prepare_impl(opening, opening_len, wit, wit_len));
  return r;
}

static ct_t *ctbuf; /* ciphertext scratch, used only under the lock */
static uint8_t pqw_sec_mu[2][N]; /* the sender's message bits (sh), wiped after each send */

/* Context argument: the semi-honest mode requires NULL. */
static int ctx_ok(const lot_ctx_t *ctx) {
  return ctx == NULL;
}

/* Sender message transferring m0 (if D[index] = 0) or m1 (if 1); `delta` != 0 (LOT_TEST builds only, through
 * lot_test_send_delta) tampers with the message as a malicious sender could: it adds delta to coefficient 0 of the
 * first body column multiplying the neighbouring leaf (a selective-failure attack; this release claims no security
 * against malicious senders). Returns the wire length, -3 on a ctx not allowed in this
 * mode, -2 on an index out of range, -4 if wire_cap < wire_bytes. */
PQW_IMPL static int64_t send_impl(const uint32_t *root, uint64_t index, const uint8_t m0[32], const uint8_t m1[32], int64_t delta,
                         const lot_ctx_t *ctx, uint8_t *wire, size_t wire_cap) {
  if (!ready) return -1;
  if (!ctx_ok(ctx)) return -3;
  if (index >= n_leaves()) return -2;
  if (!wire || (uint64_t)wire_cap < wire_bytes() || !root || !m0 || !m1) return -4;
  if (!ctbuf) ctbuf = xmalloc(sizeof *ctbuf);
  memset(ctbuf, 0, sizeof *ctbuf);
  poly rt[R];
  memcpy(rt, root, sizeof rt);
  (void)ctx;
  for (unsigned n = 0; n < N; n++) {
    pqw_sec_mu[0][n] = (m0[n >> 3] >> (n & 7)) & 1;
    pqw_sec_mu[1][n] = (m1[n >> 3] >> (n & 7)) & 1;
  }
  enc(ctbuf, rt, index, (const uint8_t(*)[N])pqw_sec_mu);
  pqw_wipe(pqw_sec_mu, sizeof pqw_sec_mu);
  if (delta) {
    unsigned sib = (digit(index, DEPTH - 1) + 1) % K;
    uint32_t *c0 = &ctbuf->c[DEPTH - 1][sib][0][0];
    *c0 = compress(modq((int64_t)decompress(*c0, PC) + delta), PC);
  }
  ct_pack(wire, ctbuf);
  return (int64_t)wire_bytes();
}
API int64_t lot_send(const uint32_t *root, uint64_t index, const uint8_t m0[32], const uint8_t m1[32],
                     const lot_ctx_t *ctx, uint8_t *wire, size_t wire_cap) {
  int64_t r;
  LOCKED(PQW_BURN_SHALLOW, r = send_impl(root, index, m0, m1, 0, ctx, wire, wire_cap));
  return r;
}

/* Receiver: recover m_beta from a sender message with a prepared opening of (root, index, beta). The root is not
 * checked against the opening (call lot_verify once per opening). Returns 1 (there is no integrity tag: a message
 * for another root or a wrong beta yields an unrelated m_out), -1 if the message is for another index (or before set-up), -2 if beta is not
 * 0 or 1, -3 on a ctx not allowed in this mode, -4 on a wrong buffer length. */
PQW_IMPL static int recv_impl(const uint32_t *root, const void *wit, size_t wit_len, int beta, const uint8_t *wire,
                     size_t wire_len, const lot_ctx_t *ctx, uint8_t m_out[32], uint64_t *tries_out, unsigned *amb_out) {
  last_tries = 0;
  last_amb = 0;
  if (tries_out) *tries_out = 0;
  if (amb_out) *amb_out = 0;
  if (!ready) return -1;
  if (!ctx_ok(ctx)) return -3;
  if (beta != 0 && beta != 1) return -2;
  if (!wit || wit_len != sizeof(lwit_t) || !wire || (uint64_t)wire_len != wire_bytes() || !m_out || !root) return -4;
  const lwit_t *lw = (const lwit_t *)wit;
  if (!ctbuf) ctbuf = xmalloc(sizeof *ctbuf);
  if (!ct_unpack(ctbuf, wire) || ctbuf->index != lw->wt.index) return -1;
  poly rt[R];
  memcpy(rt, root, sizeof rt);
  (void)ctx;
  poly ph;
  uint8_t bits[N];
  dec_phase(&ph, ctbuf, &lw->wt, beta);
  decode(bits, &ph);
  memset(m_out, 0, 32);
  for (unsigned n = 0; n < N; n++) m_out[n >> 3] |= (uint8_t)(bits[n] << (n & 7));
  pqw_wipe(&ph, sizeof ph);
  pqw_wipe(bits, sizeof bits);
  return 1;
}
API int lot_recv(const uint32_t *root, const void *wit, size_t wit_len, int beta, const uint8_t *wire, size_t wire_len,
                 const lot_ctx_t *ctx, uint8_t m_out[32], uint64_t *tries_out, unsigned *amb_out) {
  int r;
  LOCKED(PQW_BURN_SHALLOW, r = recv_impl(root, wit, wit_len, beta, wire, wire_len, ctx, m_out, tries_out, amb_out));
  return r;
}

API int lot_cap_time(const uint32_t *root, const void *wit, size_t wit_len, double *seconds, uint64_t *tries_out,
                     unsigned *amb_out) {
  (void)root; (void)wit; (void)wit_len; (void)seconds; (void)tries_out; (void)amb_out;
  return -6; /* semi-honest: nothing to calibrate (ABI shared with other modes) */
}

#ifdef LOT_TEST
/* Test-only hooks (compiled only with -DLOT_TEST; impl/test_kat.py and impl/test_hardening.py). */
API void lot_test_override(const uint8_t *par_id_ov, const uint8_t *seed_crs_ov) {
  pqw_lock_acquire();
  if (par_id_ov) { memcpy(pqw_test_par_id, par_id_ov, 32); pqw_test_ov_par = 1; }
  else pqw_test_ov_par = 0;
  if (seed_crs_ov) { memcpy(pqw_test_seed_crs, seed_crs_ov, 32); pqw_test_ov_crs = 1; }
  else pqw_test_ov_crs = 0;
  pqw_lock_release();
}
/* Tampering hook (see send_impl), only in LOT_TEST builds. */
API int64_t lot_test_send_delta(const uint32_t *root, uint64_t index, const uint8_t m0[32], const uint8_t m1[32],
                                int64_t delta, const lot_ctx_t *ctx, uint8_t *wire, size_t wire_cap) {
  int64_t r;
  LOCKED(PQW_BURN_SHALLOW, r = send_impl(root, index, m0, m1, delta, ctx, wire, wire_cap));
  return r;
}
/* Test TR: n words of the generator, drawn under the library lock. */
API void lot_test_rnd(uint64_t *out, size_t n) {
  pqw_lock_acquire();
  for (size_t i = 0; i < n; i++) out[i] = rnd();
  pqw_lock_release();
}
/* Test VF: the reason code of verify (VR_*; with_spectral adds the spectral bound). */
API int lot_test_verify_reason(const uint32_t *root, const void *opening, size_t opening_len, int beta, int with_spectral) {
  if (!opening || opening_len != sizeof(opening_t)) return -1;
  int r;
  pqw_lock_acquire();
  if (with_spectral) r = verify_full(root, (const opening_t *)opening, beta);
  else { poly rt[R]; memcpy(rt, root, sizeof rt); r = verify_reason(rt, (const opening_t *)opening, beta); }
  pqw_lock_release();
  return r;
}
/* Forgery helper of the VF tests: hash an opening's path bottom-up and return the root it opens for beta under the
 * current public matrices. Writes the recomputed on-path decompositions into the opening (levels 0..D-2). */
API int lot_test_rehash_path(void *opening, size_t opening_len, int beta, uint32_t *root_out) {
  if (!opening || opening_len != sizeof(opening_t) || (beta != 0 && beta != 1)) return -1;
  pqw_lock_acquire();
  opening_t *op = (opening_t *)opening;
  static poly xs[K][W];
  poly h[R];
  for (int L = DEPTH - 1; L >= 0; L--) {
    unsigned iL = digit(op->index, L);
    if (L < DEPTH - 1) decompose(op->x[L][iL], h);
    memcpy(xs, op->x[L], sizeof xs);
    if (L == DEPTH - 1) leaf_enc(xs[iL], beta);
    for (unsigned j = 0; j < K; j++)
      for (unsigned u = 0; u < W; u++) ntt(&xs[j][u]);
    hash_node(h, xs);
  }
  memcpy(root_out, h, sizeof h);
  pqw_lock_release();
  return 0;
}
/* Profiling: seconds spent in each part of one send and one receive through the library, on a prepared opening.
 * out[0] enc (body, payloads, randomness), out[1] packing to the wire format, out[2] unpacking, out[3] unused (0),
 * out[4] body inner product (NTT of the received columns and accumulation), out[5] the whole decryption on the
 * unpacked message (phase and rounding), out[6] the whole lot_send, out[7] the whole lot_recv. Returns the lot_recv
 * result. */
API int lot_test_profile(const uint32_t *root, uint64_t index, const void *wit, int beta, const lot_ctx_t *ctx,
                         double out[8]) {
  if (!ready || !ctx_ok(ctx)) return -3;
  pqw_lock_acquire();
  const lwit_t *lw = (const lwit_t *)wit;
  static uint8_t *wire;
  if (!wire) wire = xmalloc(wire_bytes());
  if (!ctbuf) ctbuf = xmalloc(sizeof *ctbuf);
  uint8_t m0[32] = {0}, m1[32], mo[32];
  for (int i = 0; i < 32; i++) m1[i] = (uint8_t)rnd();
  double t = now();
  send_impl(root, index, m0, m1, 0, ctx, wire, wire_bytes());
  out[6] = now() - t;
  t = now();
  int rc = recv_impl(root, wit, sizeof(lwit_t), beta, wire, wire_bytes(), ctx, mo, NULL, NULL);
  out[7] = now() - t;
  poly rt[R];
  memcpy(rt, root, sizeof rt);
  t = now();
  static uint8_t mu[2][N];
  for (unsigned n = 0; n < N; n++) { mu[0][n] = 0; mu[1][n] = (m1[n >> 3] >> (n & 7)) & 1; }
  enc(ctbuf, rt, index, mu);
  out[0] = now() - t;
  t = now();
  ct_pack(wire, ctbuf);
  out[1] = now() - t;
  t = now();
  ct_unpack(ctbuf, wire);
  out[2] = now() - t;
  uint8_t rootd[32], ch[32];
  t = now();
  (void)ch; (void)rootd; /* the semi-honest payload hashes neither */
  out[3] = now() - t;
  poly v;
  t = now();
  body_inner(&v, ctbuf, &lw->wt);
  out[4] = now() - t;
  t = now();
  poly ph;
  uint8_t bits[N];
  dec_phase(&ph, ctbuf, &lw->wt, beta);
  decode(bits, &ph);
  out[5] = now() - t;
  pqw_burn_stack(PQW_BURN_SHALLOW);
  pqw_lock_release();
  return rc;
}
/* Test hook of the context binding of other modes; no effect in the semi-honest mode. */
API void lot_test_override_index(uint64_t mask) { pqw_lock_acquire(); pqw_test_index_xor = mask; pqw_lock_release(); }
API void lot_test_pp_sample(uint32_t a0[8], uint32_t ar0[8], uint32_t t0[8]) {
  for (int i = 0; i < 8; i++) a0[i] = A[0][0][0].c[i];
  (void)ar0; (void)t0;
}
#endif

/* Shared-ABI statistics of the last lot_recv call: always 0 in the semi-honest mode. */
API uint64_t lot_last_tries(void) { uint64_t r; pqw_lock_acquire(); r = last_tries; pqw_lock_release(); return r; }
/* Shared-ABI statistics: always 0 in the semi-honest mode. */
API unsigned lot_last_amb(void) { unsigned r; pqw_lock_acquire(); r = last_amb; pqw_lock_release(); return r; }
API uint64_t lot_dec_cap(void) {
  return 0;
}

/* Digest wire format: R ring elements, LOGQ bits per coefficient, LSB first. Returns 0, or -4 if out_cap is too
 * small. */
#define ROOT_BYTES (((uint64_t)R * N * LOGQ + 7) / 8)
API int lot_root_pack(const uint32_t *root, uint8_t *out, size_t out_cap) {
  if (!root || !out || (uint64_t)out_cap < ROOT_BYTES) return -4;
  bw_t w = {out, 0};
  for (unsigned i = 0; i < R * N; i++) put_bits(&w, root[i], LOGQ);
  while (w.bit & 7) put_bits(&w, 0, 1);
  return 0;
}
/* Returns 0 if in_len is not the packed digest length or a coefficient is not in [0, q), else 1. */
API int lot_root_unpack(const uint8_t *in, size_t in_len, uint32_t *root) {
  if (!in || !root || (uint64_t)in_len != ROOT_BYTES) return 0;
  pqw_lock_acquire(); /* reads Q, which set-up writes */
  int ok = Q != 0;
  br_t r = {in, 0};
  for (unsigned i = 0; i < R * N && ok; i++) {
    root[i] = get_bits(&r, LOGQ);
    if (root[i] >= Q) ok = 0;
  }
  pqw_lock_release();
  return ok;
}
