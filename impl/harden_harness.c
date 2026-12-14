/* harden_harness.c -- C harness of impl/test_hardening.py. It includes lotlib.c, so it reaches the library's
 * internal state (secret buffers, test hooks). getentropy is replaced by a fixed SplitMix64 stream from
 * $PQW_FIXED_ENTROPY, so every run is reproducible. Usage: harden_harness <mode> [args]; prints key=value lines.
 * SPDX-License-Identifier: MIT
 *   tr T n       generator race: T threads draw n words each through lot_test_rnd (needs -DLOT_TEST)
 *   th T n       concurrent lot_send from T threads, n each; then single-threaded decryption of every message
 *   vf           opening forgeries (verify / verify_reason; needs -DLOT_TEST)
 *   mhdbg        named secret buffers after a send (must be zero)
 *   mhscan F     after lot_send/lot_hash: scan data+bss for mu, read scratch, and every region listed in file F
 *   stackdump F op   run `op` (send|recv|hash|verify) on a thread with a 4 MiB 0xA5 stack, dump the stack to F
 *   stackref F op    the same calls under the same entropy, writing the reference secrets of `op` to F
 *   su           stack high-water mark of the impl of each entry point vs its burn depth; then SS (minimal stacks)
 *   burn         the stack-burn depths of the build
 *   setup        lot_setup's return value
 *   ln           length checks at every entry point (compile with -fsanitize=address)
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "lotlib.c"

int getentropy(void *buf, size_t len) {
  static uint64_t st;
  static int init;
  if (!init) { const char *e = getenv("PQW_FIXED_ENTROPY"); st = e ? strtoull(e, NULL, 0) : 1; init = 1; }
  for (size_t i = 0; i < len; i++) {
    uint64_t z = (st += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull; z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    ((uint8_t *)buf)[i] = (uint8_t)((z ^ (z >> 31)) >> 24);
  }
  return 0;
}

int harness_anchor_data[4] = {1, 2, 3, 4}; /* a global data object: anchor for nm offsets of local statics */


static lot_info_t INF;
static uint8_t *BITS;
static uint32_t ROOT[R * N];
static opening_t *OP;
static lwit_t *WIT;
static lot_ctx_t CTX;
static const uint8_t SID[] = "harden-sid", SND[] = "harden-snd";
static uint64_t IDX = 5;

static int h_bit(uint64_t i) { return (BITS[i >> 3] >> (i & 7)) & 1; }

static void h_setup(int last_ones) {
  static const uint8_t lbl[] = "harden/v1";
  if (lot_setup(lbl, sizeof lbl - 1) != 0) { printf("setup=FAIL\n"); exit(2); }
  lot_info(&INF);
  BITS = calloc(INF.leaves / 8, 1);
  for (uint64_t i = 0; i < INF.leaves / 8; i++) BITS[i] = (uint8_t)(37 * i + 11);
  if (last_ones) BITS[INF.leaves / 8 - 1] = 0xff;
  BITS[IDX >> 3] |= (uint8_t)(1u << (IDX & 7)); /* D[IDX] = 1 (VF-beta needs an opening for 1) */
  OP = calloc(1, sizeof *OP);
  WIT = calloc(1, sizeof *WIT);
  if (lot_hash(BITS, INF.leaves / 8, &IDX, 1, ROOT, OP, sizeof *OP)) { printf("hash=FAIL\n"); exit(2); }
  lot_prepare(OP, sizeof *OP, WIT, sizeof *WIT);
  CTX.sid = SID; CTX.sid_len = sizeof SID - 1; CTX.snd = SND; CTX.snd_len = sizeof SND - 1;
  for (int i = 0; i < 32; i++) CTX.ssid[i] = (uint8_t)i;
}
static const lot_ctx_t *h_ctx(void) {
  return NULL; /* the semi-honest library refuses a context */
}
static int64_t h_send(uint64_t idx, const uint8_t *m0, const uint8_t *m1, uint8_t *wire) {
  return lot_send(ROOT, idx, m0, m1, h_ctx(), wire, INF.wire_bytes);
}
static int h_recv(const lwit_t *wit, int beta, const uint8_t *wire, uint8_t *out, uint64_t *tries) {
  return lot_recv(ROOT, wit, sizeof *wit, beta, wire, INF.wire_bytes, h_ctx(), out, tries, NULL);
}

/* ------------------------------------------------------------------ tr */
typedef struct { uint64_t *out; size_t n; } tr_arg;
static void *tr_thread(void *p) {
  tr_arg *a = p;
  for (size_t done = 0; done < a->n;) {
    size_t k = a->n - done < (1u << 16) ? a->n - done : (1u << 16);
#ifdef LOT_TEST
    lot_test_rnd(a->out + done, k); /* the generator under the library lock */
#else
    (void)k;
    fprintf(stderr, "mode tr needs a -DLOT_TEST build\n");
    exit(2);
#endif
    done += k;
  }
  return NULL;
}
static int cmp_u64(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : x > y;
}
static int mode_tr(int T, size_t n) {
  h_setup(0);
  uint64_t *all = calloc((size_t)T * n, 8);
  pthread_t th[64];
  tr_arg args[64];
  for (int t = 0; t < T; t++) { args[t].out = all + (size_t)t * n; args[t].n = n; pthread_create(&th[t], NULL, tr_thread, &args[t]); }
  for (int t = 0; t < T; t++) pthread_join(th[t], NULL);
  size_t tot = (size_t)T * n, zeros = 0, dups = 0;
  qsort(all, tot, 8, cmp_u64);
  uint64_t h = 1469598103934665603ull;
  for (size_t i = 0; i < tot; i++) {
    zeros += all[i] == 0;
    if (i && all[i] == all[i - 1]) dups++;
    h = (h ^ all[i]) * 1099511628211ull;
  }
  printf("words=%zu zeros=%zu dups=%zu multiset=%016llx\n", tot, zeros, dups, (unsigned long long)h);
  return 0;
}

/* ------------------------------------------------------------------ th */
typedef struct { int t, n; uint8_t *wires; uint8_t (*m)[2][32]; } th_arg;
static void *th_thread(void *p) {
  th_arg *a = p;
  for (int k = 0; k < a->n; k++) {
    int id = a->t * a->n + k;
    for (int i = 0; i < 32; i++) { a->m[id][0][i] = (uint8_t)(id * 7 + i + 1); a->m[id][1][i] = (uint8_t)(id * 13 + i + 2); }
    if (h_send(IDX, a->m[id][0], a->m[id][1], a->wires + (size_t)id * INF.wire_bytes) != (int64_t)INF.wire_bytes)
      memset(a->wires + (size_t)id * INF.wire_bytes, 0, INF.wire_bytes);
  }
  return NULL;
}
static int mode_th(int T, int n) {
  h_setup(0);
  int tot = T * n;
  uint8_t *wires = calloc((size_t)tot, INF.wire_bytes);
  uint8_t (*m)[2][32] = calloc((size_t)tot, sizeof *m);
  pthread_t th[64];
  th_arg args[64];
  for (int t = 0; t < T; t++) { args[t] = (th_arg){t, n, wires, m}; pthread_create(&th[t], NULL, th_thread, &args[t]); }
  for (int t = 0; t < T; t++) pthread_join(th[t], NULL);
  int b = h_bit(IDX), ok = 0;
  uint8_t out[32];
  for (int id = 0; id < tot; id++) ok += h_recv(WIT, b, wires + (size_t)id * INF.wire_bytes, out, NULL) == 1 && !memcmp(out, m[id][b], 32);
  printf("messages=%d decrypted=%d\n", tot, ok);
  return 0;
}

/* ------------------------------------------------------------------ vf */
static int vf_check(const opening_t *op, const uint32_t *root, int beta) {
  poly rt[R];
  memcpy(rt, root, sizeof rt);
  return verify_full(root, op, beta); /* 0 = in the relation, else the VR_* reason */
}
/* Hash an opening's path bottom-up into a root (the forger acting as the authority), recomputing on-path blocks. */
static void vf_rehash(opening_t *op, int beta, uint32_t *root_out) {
  static poly xs[K][W];
  poly h[R];
  for (int L = DEPTH - 1; L >= 0; L--) {
    unsigned iL = digit(op->index % INF.leaves, L);
    if (L < DEPTH - 1) decompose(op->x[L][iL], h);
    memcpy(xs, op->x[L], sizeof xs);
    if (L == DEPTH - 1) leaf_enc(xs[iL], beta);
    for (unsigned j = 0; j < K; j++)
      for (unsigned u = 0; u < W; u++) ntt(&xs[j][u]);
    hash_node(h, xs);
  }
  memcpy(root_out, h, sizeof h);
}
static uint32_t inv_q(uint32_t a) { return powmod(a, Q - 2); }
/* delta (W polys, coefficient form) with A_j delta = rhs (rhs: R polys in the NTT domain), solved per NTT slot on the
 * first R columns of A_j (Gaussian elimination mod q); returns 0 if a slot is singular. */
static int solve_sibling(unsigned j, const poly rhs[R], poly delta[W]) {
  memset(delta, 0, sizeof(poly) * W);
  for (unsigned n = 0; n < N; n++) {
    uint64_t M[16][17];
    for (unsigned r = 0; r < R; r++) {
      for (unsigned c = 0; c < R; c++) M[r][c] = A[j][r][c].c[n];
      M[r][R] = rhs[r].c[n];
    }
    for (unsigned c = 0; c < R; c++) {
      unsigned p = c;
      while (p < R && M[p][c] == 0) p++;
      if (p == R) return 0;
      for (unsigned k = 0; k <= R; k++) { uint64_t t = M[c][k]; M[c][k] = M[p][k]; M[p][k] = t; }
      uint64_t iv = inv_q((uint32_t)M[c][c]);
      for (unsigned k = 0; k <= R; k++) M[c][k] = M[c][k] * iv % Q;
      for (unsigned r = 0; r < R; r++)
        if (r != c && M[r][c]) {
          uint64_t f = M[r][c];
          for (unsigned k = 0; k <= R; k++) M[r][k] = (M[r][k] + (Q - f) * M[c][k]) % Q;
        }
    }
    for (unsigned c = 0; c < R; c++) delta[c].c[n] = (uint32_t)M[c][R];
  }
  for (unsigned u = 0; u < W; u++) invntt(&delta[u]);
  return 1;
}
static int mode_vf(void) {
  h_setup(0);
  int b = h_bit(IDX);
  unsigned iL = digit(IDX, DEPTH - 1), sib = (iL + 1) % K;
  opening_t *f = malloc(sizeof *f);
  printf("honest=%d\n", vf_check(OP, ROOT, b));
  /* VF-sib: flip the bit with a non-short sibling at the bottom level */
  {
    memcpy(f, OP, sizeof *f);
    poly oldb[W], newb[W], d[W], rhs[R];
    leaf_enc(oldb, b);
    leaf_enc(newb, 1 - b);
    for (unsigned u = 0; u < W; u++) { for (unsigned n = 0; n < N; n++) d[u].c[n] = modq((int64_t)oldb[u].c[n] - newb[u].c[n]); ntt(&d[u]); }
    for (unsigned r = 0; r < R; r++) { acc_t acc = {{0}}; for (unsigned u = 0; u < W; u++) acc_fma(&acc, &A[iL][r][u], &d[u]); acc_out(&rhs[r], &acc); }
    poly delta[W];
    int solved = solve_sibling(sib, rhs, delta);
    for (unsigned u = 0; u < W; u++)
      for (unsigned n = 0; n < N; n++) f->x[DEPTH - 1][sib][u].c[n] = modq((int64_t)f->x[DEPTH - 1][sib][u].c[n] + delta[u].c[n]);
    printf("vf_sib=%d solved=%d\n", vf_check(f, ROOT, 1 - b), solved);
  }
  /* VF-canon: + q on a small sibling coefficient of level 0 */
  {
    memcpy(f, OP, sizeof *f);
    unsigned j0 = (digit(IDX, 0) + 1) % K;
    int done = 0;
    for (unsigned u = 0; u < W && !done; u++)
      for (unsigned n = 0; n < N && !done; n++)
        if ((uint64_t)f->x[0][j0][u].c[n] + Q <= 0xffffffffull) { f->x[0][j0][u].c[n] += Q; done = 1; }
    printf("vf_canon=%d found=%d\n", vf_check(f, ROOT, b), done);
  }
  /* VF-index */
  memcpy(f, OP, sizeof *f);
  f->index += INF.leaves;
  printf("vf_index=%d\n", vf_check(f, ROOT, b));
  /* VF-spec: a level-0 sibling block of all +b/2 (infinity-short), path and root recomputed */
  {
    memcpy(f, OP, sizeof *f);
    unsigned j0 = (digit(IDX, 0) + 1) % K;
    for (unsigned u = 0; u < W; u++)
      for (unsigned n = 0; n < N; n++) f->x[0][j0][u].c[n] = (uint32_t)((1 << LOGB) / 2);
    uint32_t r2[R * N];
    vf_rehash(f, b, r2);
    printf("vf_spec=%d\n", vf_check(f, r2, b));
  }
  return 0;
}


/* ------------------------------------------------------------------ mhdbg */
static int mode_mhdbg(void) {
  h_setup(0);
  uint8_t m0[32], m1[32], *wire = malloc(INF.wire_bytes);
  for (int i = 0; i < 32; i++) { m0[i] = (uint8_t)(0x40 + i); m1[i] = (uint8_t)(0x80 + i); }
  h_send(IDX, m0, m1, wire);
  int nz = 0;
  for (size_t i = 0; i < sizeof pqw_sec_s; i++) nz += ((uint8_t *)pqw_sec_s)[i] != 0;
  for (size_t i = 0; i < sizeof pqw_sec_s_ntt; i++) nz += ((uint8_t *)pqw_sec_s_ntt)[i] != 0;
  printf("named_secret_nonzero=%d\n", nz);
  return 0;
}

/* ------------------------------------------------------------------ mhscan */
extern char __data_start[], _end[];
static long count_find(const uint8_t *hay, size_t hn, const uint8_t *needle, size_t nn) {
  long c = 0;
  for (size_t i = 0; i + nn <= hn; i++) c += !memcmp(hay + i, needle, nn);
  return c;
}
static int mode_mhscan(const char *regions) {
  h_setup(1); /* the last K leaves are 1 */
  /* (b) subtree scratch after lot_hash (heap) */
  long nzs = 0;
  for (size_t i = 0; i < sizeof(poly) * K * W; i++) nzs += ((uint8_t *)scratch[DEPTH - 1])[i] != 0;
  printf("scratch_last_level_nonzero=%ld\n", nzs);
  /* (a) send with random non-zero messages; scan data+bss for mu (sh) */
  uint8_t m0[32], m1[32], *wire = malloc(INF.wire_bytes);
  for (int i = 0; i < 32; i++) { m0[i] = (uint8_t)(0x5a ^ (i * 29 + 1)); m1[i] = (uint8_t)(0xa5 ^ (i * 31 + 7)); }
  h_send(IDX, m0, m1, wire);
  uint8_t mu[2][N];
  for (unsigned n = 0; n < N; n++) { mu[0][n] = (m0[n >> 3] >> (n & 7)) & 1; mu[1][n] = (m1[n >> 3] >> (n & 7)) & 1; }
  printf("mu_found=%ld\n", count_find((uint8_t *)__data_start, (size_t)(_end - __data_start), (uint8_t *)mu, sizeof mu));
  poly rt[R];
  memcpy(rt, ROOT, sizeof rt);
  lot_verify(ROOT, OP, sizeof *OP, h_bit(IDX));
  /* (c) named regions (nm offsets relative to harness_anchor_data) */
  FILE *fr = fopen(regions, "r");
  char name[256];
  long off, size;
  while (fr && fscanf(fr, "%255s %ld %ld", name, &off, &size) == 3) {
    const uint8_t *p = (const uint8_t *)harness_anchor_data + off;
    long nz = 0;
    for (long i = 0; i < size; i++) nz += p[i] != 0;
    printf("region %s size=%ld nonzero=%ld\n", name, size, nz);
  }
  if (fr) fclose(fr);
  return 0;
}

/* ------------------------------------------------------------------ stack dump / reference */
#define STK (4u << 20)
static const char *OPNAME;
static uint8_t *SK_WIRE; /* recv: the message, sent from the main thread before the scanned thread starts */
static uint8_t *SK_LAST; /* send: the message the scanned thread produced (written to $HH_ID_OUT for test MS) */
static void *stack_op(void *p) {
  (void)p;
  uint8_t *m0 = malloc(32), *m1 = malloc(32), *out = malloc(32), *wire = malloc(INF.wire_bytes);
  for (int i = 0; i < 32; i++) { m0[i] = (uint8_t)(0x11 * i + 3); m1[i] = (uint8_t)(0x37 * i + 9); }
  if (!strcmp(OPNAME, "send")) { h_send(IDX, m0, m1, wire); SK_LAST = wire; }
  if (!strcmp(OPNAME, "recv")) h_recv(WIT, h_bit(IDX), SK_WIRE, out, NULL);
  if (!strcmp(OPNAME, "verify")) {
    lot_verify(ROOT, OP, sizeof *OP, h_bit(IDX));
  }
  if (!strcmp(OPNAME, "hash")) {
    uint32_t *r2 = malloc(sizeof(uint32_t) * R * N);
    opening_t *o2 = malloc(sizeof *o2);
    lot_hash(BITS, INF.leaves / 8, &IDX, 1, r2, o2, sizeof *o2);
  }
  return NULL;
}
static void sk_main_send(void) { /* recv: the message comes from a send in the main thread (not on the scanned stack) */
  uint8_t m0[32], m1[32];
  for (int i = 0; i < 32; i++) { m0[i] = (uint8_t)(0x11 * i + 3); m1[i] = (uint8_t)(0x37 * i + 9); }
  SK_WIRE = malloc(INF.wire_bytes);
  h_send(IDX, m0, m1, SK_WIRE);
}
static int mode_stackdump(const char *file, const char *op) {
  h_setup(1);
  OPNAME = op;
  if (!strcmp(op, "recv")) sk_main_send();
  uint8_t *stk = aligned_alloc(4096, STK);
  memset(stk, 0xA5, STK);
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setstack(&at, stk, STK);
  pthread_t th;
  pthread_create(&th, &at, stack_op, NULL);
  pthread_join(th, NULL);
  FILE *fo = fopen(file, "wb");
  fwrite(stk, 1, STK, fo);
  fclose(fo);
  const char *idf = getenv("HH_ID_OUT"); /* test MS: the root and the wire of this run */
  if (idf) {
    FILE *fi = fopen(idf, "wb");
    fwrite(ROOT, 4, (size_t)R * N, fi);
    if (SK_LAST) fwrite(SK_LAST, 1, INF.wire_bytes, fi);
    if (SK_WIRE) fwrite(SK_WIRE, 1, INF.wire_bytes, fi);
    fclose(fi);
  }
  size_t used = 0;
  while (used < STK && stk[used] == 0xA5) used++;
  printf("stack_untouched_bytes=%zu\n", used);
  return 0;
}
/* Reference secrets under the same entropy, as records (char tag, u32 length, bytes): 'k' payload key (16-byte
 * windows), 'v' a polynomial (8-coefficient windows), 'b' a bit expansion (64-byte windows), 'm' a message. */
static void rec(FILE *f, char tag, const void *p, uint32_t n) { fputc(tag, f); fwrite(&n, 4, 1, f); fwrite(p, 1, n, f); }
static int mode_stackref(const char *file, const char *op) {
  h_setup(1);
  FILE *fo = fopen(file, "wb");
  int b = h_bit(IDX);
  if (!strcmp(op, "send")) {
    uint8_t m[2][32];
    for (int i = 0; i < 32; i++) { m[0][i] = (uint8_t)(0x11 * i + 3); m[1][i] = (uint8_t)(0x37 * i + 9); }
    rec(fo, 'm', m[1], 32);
    ct_t *ct = malloc(sizeof *ct);
    memset(ct, 0, sizeof *ct);
    poly rt[R], vv[2], sr, st;
    memcpy(rt, ROOT, sizeof rt);
    enc_body(ct, rt, IDX, &sr, &st); /* the same draws as the send under test: v_b = sr - b st */
    for (int x = 0; x < 2; x++) {
      for (unsigned n = 0; n < N; n++) vv[x].c[n] = modq((int64_t)sr.c[n] - x * (int64_t)st.c[n]);
      poly vn = vv[x];
      ntt(&vn);
      rec(fo, 'v', vv[x].c, 4 * N);
      rec(fo, 'v', vn.c, 4 * N);
    }
  }
  if (!strcmp(op, "recv")) {
    sk_main_send();
    ct_t *ct = malloc(sizeof *ct);
    ct_unpack(ct, SK_WIRE);
    poly v;
    body_inner(&v, ct, &WIT->wt); /* the receiver's own v (v_b plus noise) */
    rec(fo, 'v', v.c, 4 * N);
    poly ph;
    uint8_t bits[N];
    dec_phase(&ph, ct, &WIT->wt, b);
    decode(bits, &ph);
    rec(fo, 'v', ph.c, 4 * N);
    rec(fo, 'b', bits, N);
  }
  if (!strcmp(op, "hash") || !strcmp(op, "verify")) {
    poly h[R];
    static poly xs[K][W];
    for (unsigned j = 0; j < K; j++) { leaf_enc(xs[j], 1); for (unsigned u = 0; u < W; u++) ntt(&xs[j][u]); }
    hash_node(h, xs);
    for (unsigned t = 0; t < R; t++) rec(fo, 'v', h[t].c, 4 * N);
  }
  fclose(fo);
  return 0;
}

/* ------------------------------------------------------------------ su / ss (new code) */
typedef struct { int which; } su_arg;
static void *su_thread(void *p) {
  su_arg *a = p;
  uint8_t m0[32] = {1}, m1[32] = {2}, out[32];
  static uint8_t *wire;
  if (!wire) wire = malloc(INF.wire_bytes);
  static uint32_t r2[R * N];
  static opening_t o2;
  switch (a->which) {
    case 0: lot_hash_impl(BITS, INF.leaves / 8, &IDX, 1, r2, &o2, sizeof o2); break;
    case 1: verify_full(ROOT, OP, h_bit(IDX)); break;
    case 2: send_impl(ROOT, IDX, m0, m1, 0, h_ctx(), wire, INF.wire_bytes); break;
    case 3: send_impl(ROOT, IDX, m0, m1, 0, h_ctx(), wire, INF.wire_bytes);
            recv_impl(ROOT, WIT, sizeof *WIT, h_bit(IDX), wire, INF.wire_bytes, h_ctx(), out, NULL, NULL); break;
    case 4: lot_send(ROOT, IDX, m0, m1, h_ctx(), wire, INF.wire_bytes); break;           /* SS: full wrappers */
    case 5: lot_verify(ROOT, OP, sizeof *OP, h_bit(IDX)); break;
    case 6: lot_hash(BITS, INF.leaves / 8, &IDX, 1, r2, &o2, sizeof o2); break;
  }
  return NULL;
}
static size_t run_on_stack(int which, size_t stk_size) {
  uint8_t *stk = aligned_alloc(4096, stk_size);
  memset(stk, 0xA5, stk_size);
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setstack(&at, stk, stk_size);
  pthread_t th;
  su_arg a = {which};
  pthread_create(&th, &at, su_thread, &a);
  pthread_join(th, NULL);
  size_t untouched = 0;
  while (untouched < stk_size && stk[untouched] == 0xA5) untouched++;
  free(stk);
  return stk_size - untouched;
}
static int mode_su(void) {
  h_setup(0);
  const char *nm[4] = {"hash", "verify", "send", "recv"};
  size_t burn[4] = {PQW_BURN_DEEP, PQW_BURN_DEEP, PQW_BURN_SHALLOW, PQW_BURN_SHALLOW};
  size_t maxchain = 0;
  for (int w = 0; w < 4; w++) {
    size_t used = run_on_stack(w, 8u << 20);
    if (used > maxchain) maxchain = used;
    printf("su %s used=%zu burn=%zu ok=%d\n", nm[w], used, burn[w], used + 16384 <= burn[w]);
  }
  /* SS: the full wrappers on a stack of burn depth + chain + 64 KiB */
  size_t ss = PQW_BURN_DEEP + maxchain + 65536;
  ss = (ss + 4095) & ~(size_t)4095;
  for (int w = 4; w < 7; w++) printf("ss wrapper %d stack=%zu used=%zu\n", w, ss, run_on_stack(w, ss));
  printf("ss done\n");
  return 0;
}

/* ------------------------------------------------------------------ ln */
static int mode_ln(void) {
  h_setup(0);
  uint8_t m0[32] = {0}, m1[32] = {1}, out[32];
  uint8_t *wire = malloc(INF.wire_bytes);
  h_send(IDX, m0, m1, wire);
  uint8_t *shortw = malloc(INF.wire_bytes - 1), *longw = malloc(INF.wire_bytes + 1);
  memcpy(shortw, wire, INF.wire_bytes - 1);
  memcpy(longw, wire, INF.wire_bytes);
  uint8_t *rp = malloc(INF.root_bytes + 1);
  uint32_t r2[R * N];
  static opening_t o2;
  int c = 0, t = 0;
#define LN(cond) do { t++; c += (cond); if (!(cond)) printf("ln_fail line %d\n", __LINE__); } while (0)
  LN(lot_recv(ROOT, WIT, sizeof *WIT, h_bit(IDX), shortw, INF.wire_bytes - 1, h_ctx(), out, NULL, NULL) == -4);
  LN(lot_recv(ROOT, WIT, sizeof *WIT, h_bit(IDX), longw, INF.wire_bytes + 1, h_ctx(), out, NULL, NULL) == -4);
  LN(lot_recv(ROOT, WIT, sizeof *WIT - 1, h_bit(IDX), wire, INF.wire_bytes, h_ctx(), out, NULL, NULL) == -4);
  LN(lot_send(ROOT, IDX, m0, m1, h_ctx(), shortw, INF.wire_bytes - 1) == -4);
  LN(lot_hash(BITS, INF.leaves / 8 - 1, &IDX, 1, r2, &o2, sizeof o2) == -4);
  LN(lot_hash(BITS, INF.leaves / 8, &IDX, 1, r2, &o2, sizeof o2 - 1) == -4);
  LN(lot_hash(BITS, INF.leaves / 8, &IDX, 2, r2, &o2, sizeof o2) == -4);
  /* a 32-bit product n * opening_bytes would wrap to openings_len for this n: refused in uint64 */
  { unsigned n = (unsigned)(((1ull << 32) / sizeof o2) + 1);
    uint32_t wrapped = (uint32_t)((uint64_t)n * sizeof o2);
    LN(lot_hash(BITS, INF.leaves / 8, &IDX, n, r2, &o2, wrapped) == -4); }
  LN(lot_verify(ROOT, OP, sizeof *OP - 1, h_bit(IDX)) == -1);
  LN(lot_verify(ROOT, OP, sizeof *OP + 1, h_bit(IDX)) == -1);
  LN(lot_prepare(OP, sizeof *OP - 1, WIT, sizeof *WIT) == -4);
  LN(lot_prepare(OP, sizeof *OP, WIT, sizeof *WIT - 1) == -4);
  LN(lot_admissible(OP, sizeof *OP - 1) == -1);
  LN(lot_opening_index(OP, sizeof *OP + 1) == UINT64_MAX);
  LN(lot_root_pack(ROOT, rp, INF.root_bytes - 1) == -4);
  lot_root_pack(ROOT, rp, INF.root_bytes);
  LN(lot_root_unpack(rp, INF.root_bytes - 1, r2) == 0);
  LN(lot_root_unpack(rp, INF.root_bytes + 1, r2) == 0);
  printf("ln_checks=%d ln_ok=%d\n", t, c);
  return 0;
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  const char *m = argv[1];
  setvbuf(stdout, NULL, _IONBF, 0);
  if (!strcmp(m, "tr")) return mode_tr(atoi(argv[2]), (size_t)atol(argv[3]));
  if (!strcmp(m, "th")) return mode_th(atoi(argv[2]), atoi(argv[3]));
  if (!strcmp(m, "vf")) return mode_vf();
  if (!strcmp(m, "mhdbg")) return mode_mhdbg();
  if (!strcmp(m, "mhscan")) return mode_mhscan(argv[2]);
  if (!strcmp(m, "stackdump")) return mode_stackdump(argv[2], argv[3]);
  if (!strcmp(m, "stackref")) return mode_stackref(argv[2], argv[3]);
  if (!strcmp(m, "su")) return mode_su();
  if (!strcmp(m, "burn")) { printf("burn_deep=%zu burn_shallow=%zu\n", (size_t)PQW_BURN_DEEP, (size_t)PQW_BURN_SHALLOW); return 0; }
  if (!strcmp(m, "setup")) { static const uint8_t l[] = "harden/v1"; printf("setup=%d\n", lot_setup(l, sizeof l - 1)); return 0; }
  if (!strcmp(m, "ln")) return mode_ln();
  printf("unknown mode\n");
  return 2;
}
