/* test_api.c -- test of the library interface through lot.h, linked with the library object build/lotlib_sha10.o
 * (`make test-api`; the shared libraries are tested through Python and test_hardening.py).
 * Covers the return codes before and after set-up, the digest and openings, lot_verify on honest and forged
 * openings, encryption and decryption of both payloads, the refusal of contexts, wrong lengths and indices, the
 * digest wire format, concurrent use from four threads, and fresh randomness in a forked child.
 * Prints one "ok" line per check; exit status 0 iff every check passed. SPDX-License-Identifier: MIT */
#include "lot.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (c) { printf("ok: "); printf(__VA_ARGS__); printf("\n"); } \
  else { fails++; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } } while (0)

static lot_info_t I;
static uint8_t *DB;
static uint32_t *ROOT;
static uint8_t *OPS, *WITS;
static const uint64_t IDX[3] = {0, 5, 1023};
static uint64_t rng_state = 0x1234567;

static uint8_t rnd8(void) { /* test data only (xorshift); the library has its own generator */
  rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
  return (uint8_t)rng_state;
}
static int bit(uint64_t i) { return (DB[i >> 3] >> (i & 7)) & 1; }
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = rnd8(); }

/* one send and the receive of the transferred payload; 1 iff m_{D[i]} came back */
static int roundtrip(int t, uint8_t *wire) {
  uint8_t m[2][32], out[32];
  fill(m[0], 32); fill(m[1], 32);
  if (lot_send(ROOT, IDX[t], m[0], m[1], NULL, wire, I.wire_bytes) != (int64_t)I.wire_bytes) return 0;
  int b = bit(IDX[t]);
  if (lot_recv(ROOT, WITS + t * I.wit_bytes, I.wit_bytes, b, wire, I.wire_bytes, NULL, out, NULL, NULL) != 1) return 0;
  return !memcmp(out, m[b], 32);
}

static void *worker(void *arg) {
  uint8_t *wire = malloc(I.wire_bytes);
  long ok = 0;
  for (int r = 0; r < 10; r++) ok += roundtrip((int)(((long)arg + r) % 3), wire);
  free(wire);
  return (void *)ok;
}

int main(void) {
  CHECK(lot_abi_version() == LOT_ABI_VERSION, "ABI version %d", lot_abi_version());
  lot_info(&I);
  uint8_t tmp[64] = {0};
  CHECK(lot_admissible(tmp, 1) == -1, "lot_admissible refuses a wrong length");
  /* before set-up */
  {
    void *op = calloc(1, I.opening_bytes), *wit = calloc(1, I.wit_bytes);
    uint32_t *r = calloc((size_t)I.r * 256, 4);
    uint8_t *db = calloc(I.leaves / 8, 1), w[16], *pk = calloc(I.root_bytes, 1);
    CHECK(lot_prepare(op, I.opening_bytes, wit, I.wit_bytes) == -1, "lot_prepare before set-up: -1");
    CHECK(lot_admissible(op, I.opening_bytes) == -1, "lot_admissible before set-up: -1");
    CHECK(lot_verify(r, op, I.opening_bytes, 0) == -1, "lot_verify before set-up: -1");
    CHECK(lot_hash(db, I.leaves / 8, NULL, 0, r, NULL, 0) == -1, "lot_hash before set-up: -1");
    CHECK(lot_send(r, 0, tmp, tmp, NULL, w, sizeof w) == -1, "lot_send before set-up: -1");
    CHECK(lot_root_unpack(pk, I.root_bytes, r) == 0, "lot_root_unpack before set-up (q not yet known): 0");
    free(op); free(wit); free(r); free(db); free(pk);
  }
  static const uint8_t label[] = "pq-wombat/test-api/v1";
  CHECK(lot_setup(label, 65536) == -3, "lot_setup refuses a label of 65536 bytes");
  CHECK(lot_setup(label, sizeof label - 1) == 0, "lot_setup");
  CHECK(lot_setup(label, sizeof label - 1) == 0, "lot_setup again with the same label: 0");
  CHECK(lot_setup((const uint8_t *)"other", 5) == -2, "lot_setup with another label: -2");
  lot_info(&I);
  CHECK(I.k == 2 && I.depth == 10 && I.r == 4 && I.leaves == 1024 && I.mode == 0 && I.q == 16770049 && I.flags == 0,
        "lot_info: k %d depth %d r %d leaves %llu q %u", I.k, I.depth, I.r, (unsigned long long)I.leaves, I.q);
  {
    char p[600];
    int n = lot_params(p, sizeof p);
    CHECK(n > 0 && (size_t)n == strlen(p) && !strncmp(p, "ver=PQ-WOMBAT/B2;mode=sh;K=2;DEPTH=10;", 37), "lot_params: %s", p);
    int zero = 1;
    for (int i = 0; i < 32; i++) zero &= I.par_id[i] == 0 && I.seed_crs[i] == 0;
    CHECK(!zero, "par_id and seed_crs set");
  }
  /* digest and openings */
  DB = malloc(I.leaves / 8);
  fill(DB, I.leaves / 8);
  ROOT = malloc((size_t)I.r * 256 * 4);
  OPS = malloc(3 * I.opening_bytes);
  WITS = malloc(3 * I.wit_bytes);
  CHECK(lot_hash(DB, I.leaves / 8 - 1, IDX, 3, ROOT, OPS, 3 * I.opening_bytes) == -4, "lot_hash: short database -4");
  CHECK(lot_hash(DB, I.leaves / 8, IDX, 3, ROOT, OPS, 3 * I.opening_bytes - 1) == -4, "lot_hash: short openings -4");
  {
    uint64_t bad[1] = {I.leaves};
    CHECK(lot_hash(DB, I.leaves / 8, bad, 1, ROOT, OPS, I.opening_bytes) == -2, "lot_hash: index out of range -2");
  }
  CHECK(lot_hash(DB, I.leaves / 8, IDX, 3, ROOT, OPS, 3 * I.opening_bytes) == 0, "lot_hash");
  for (int t = 0; t < 3; t++) {
    const uint8_t *o = OPS + t * I.opening_bytes;
    CHECK(lot_opening_index(o, I.opening_bytes) == IDX[t], "opening %d records index %llu", t, (unsigned long long)IDX[t]);
    CHECK(lot_verify(ROOT, o, I.opening_bytes, bit(IDX[t])) == 1, "lot_verify accepts the honest opening of %llu",
          (unsigned long long)IDX[t]);
    CHECK(lot_verify(ROOT, o, I.opening_bytes, 1 - bit(IDX[t])) == 0, "lot_verify refuses the other bit at %llu",
          (unsigned long long)IDX[t]);
    double a = lot_admissible(o, I.opening_bytes);
    CHECK(a > 0 && a <= 1, "honest opening admissible (ratio %.3f)", a);
    CHECK(lot_prepare(o, I.opening_bytes, WITS + t * I.wit_bytes, I.wit_bytes) == 0, "lot_prepare %d", t);
  }
  CHECK(lot_verify(ROOT, OPS, I.opening_bytes + 1, 0) == -1, "lot_verify: wrong length -1");
  {
    uint8_t *f = malloc(I.opening_bytes);
    int rej = 0;
    for (size_t off = 64; off < I.opening_bytes; off += I.opening_bytes / 7) {
      memcpy(f, OPS + I.opening_bytes, I.opening_bytes);
      f[off] ^= 1;
      rej += lot_verify(ROOT, f, I.opening_bytes, bit(IDX[1])) == 0;
    }
    CHECK(rej == 7, "lot_verify refuses 7 of 7 openings with one flipped bit (%d)", rej);
    uint32_t *r2 = malloc((size_t)I.r * 256 * 4);
    memcpy(r2, ROOT, (size_t)I.r * 256 * 4);
    r2[17] = (r2[17] + 1) % I.q;
    CHECK(lot_verify(r2, OPS + I.opening_bytes, I.opening_bytes, bit(IDX[1])) == 0, "lot_verify refuses another root");
    free(r2);
    free(f);
  }
  /* encryption and decryption */
  uint8_t *wire = malloc(I.wire_bytes + 1);
  int good = 0;
  for (int r = 0; r < 12; r++) good += roundtrip(r % 3, wire);
  CHECK(good == 12, "12 of 12 messages decrypt to m_{D[i]} (%d)", good);
  {
    uint8_t m0[32], m1[32], out[32];
    fill(m0, 32); fill(m1, 32);
    int b = bit(IDX[1]);
    CHECK(lot_send(ROOT, IDX[1], m0, m1, NULL, wire, I.wire_bytes) == (int64_t)I.wire_bytes, "lot_send");
    CHECK(lot_recv(ROOT, WITS + I.wit_bytes, I.wit_bytes, 1 - b, wire, I.wire_bytes, NULL, out, NULL, NULL) == 1
          && memcmp(out, b ? m0 : m1, 32), "the other payload does not decrypt with the opening");
    lot_ctx_t ctx = {(const uint8_t *)"sid", 3, (const uint8_t *)"snd", 3, {0}};
    CHECK(lot_send(ROOT, IDX[1], m0, m1, &ctx, wire, I.wire_bytes) == -3, "lot_send refuses a context");
    CHECK(lot_recv(ROOT, WITS + I.wit_bytes, I.wit_bytes, b, wire, I.wire_bytes, &ctx, out, NULL, NULL) == -3,
          "lot_recv refuses a context");
    CHECK(lot_send(ROOT, I.leaves, m0, m1, NULL, wire, I.wire_bytes) == -2, "lot_send: index out of range -2");
    CHECK(lot_send(ROOT, IDX[1], m0, m1, NULL, wire, I.wire_bytes - 1) == -4, "lot_send: short wire -4");
    CHECK(lot_recv(ROOT, WITS + I.wit_bytes, I.wit_bytes, 2, wire, I.wire_bytes, NULL, out, NULL, NULL) == -2,
          "lot_recv: beta 2 refused");
    CHECK(lot_recv(ROOT, WITS + I.wit_bytes, I.wit_bytes, b, wire, I.wire_bytes + 1, NULL, out, NULL, NULL) == -4,
          "lot_recv: long wire -4");
    CHECK(lot_recv(ROOT, WITS, I.wit_bytes, b, wire, I.wire_bytes, NULL, out, NULL, NULL) == -1,
          "lot_recv: message for another index -1");
    uint64_t tr = 7; unsigned am = 7;
    lot_recv(ROOT, WITS + I.wit_bytes, I.wit_bytes, b, wire, I.wire_bytes, NULL, out, &tr, &am);
    CHECK(tr == 0 && am == 0 && lot_last_tries() == 0 && lot_last_amb() == 0 && lot_dec_cap() == 0,
          "shared-ABI statistics are 0");
    double s;
    CHECK(lot_cap_time(ROOT, WITS, I.wit_bytes, &s, &tr, &am) == -6, "lot_cap_time: -6");
  }
  /* digest wire format */
  {
    uint8_t *pk = malloc(I.root_bytes);
    uint32_t *r2 = malloc((size_t)I.r * 256 * 4);
    CHECK(lot_root_pack(ROOT, pk, I.root_bytes - 1) == -4, "lot_root_pack: short buffer -4");
    CHECK(lot_root_pack(ROOT, pk, I.root_bytes) == 0 && lot_root_unpack(pk, I.root_bytes, r2) == 1
          && !memcmp(r2, ROOT, (size_t)I.r * 256 * 4), "digest pack/unpack round trip (%llu bytes)",
          (unsigned long long)I.root_bytes);
    memset(pk, 0xff, 3); /* coefficient 0 = 2^24 - 1 >= q */
    CHECK(lot_root_unpack(pk, I.root_bytes, r2) == 0, "lot_root_unpack refuses a coefficient >= q");
    free(pk); free(r2);
  }
  /* four threads share the image (2 MiB stacks, as documented) */
  {
    pthread_t th[4];
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 2u << 20);
    for (long i = 0; i < 4; i++) pthread_create(&th[i], &at, worker, (void *)i);
    long tot = 0;
    for (int i = 0; i < 4; i++) { void *r; pthread_join(th[i], &r); tot += (long)r; }
    CHECK(tot == 40, "4 threads x 10 concurrent messages: %ld of 40 decrypt", tot);
  }
  /* fork: the child's sender randomness differs from the parent's */
  {
    uint8_t m0[32] = {1}, m1[32] = {2};
    int pfd[2];
    if (pipe(pfd)) { perror("pipe"); return 1; }
    pid_t pid = fork();
    if (pid == 0) {
      lot_send(ROOT, IDX[1], m0, m1, NULL, wire, I.wire_bytes);
      ssize_t n = write(pfd[1], wire, I.wire_bytes);
      _exit(n == (ssize_t)I.wire_bytes ? 0 : 1);
    }
    lot_send(ROOT, IDX[1], m0, m1, NULL, wire, I.wire_bytes);
    uint8_t *cw = malloc(I.wire_bytes);
    size_t got = 0;
    while (got < I.wire_bytes) {
      ssize_t n = read(pfd[0], cw + got, I.wire_bytes - got);
      if (n <= 0) break;
      got += (size_t)n;
    }
    int st = 0;
    waitpid(pid, &st, 0);
    CHECK(got == I.wire_bytes && WIFEXITED(st) && WEXITSTATUS(st) == 0 && memcmp(cw, wire, I.wire_bytes),
          "a forked child's message differs from the parent's for the same inputs");
    free(cw);
  }
  free(wire);
  printf("%d checks, %d failed\n", checks, fails);
  return fails != 0;
}
