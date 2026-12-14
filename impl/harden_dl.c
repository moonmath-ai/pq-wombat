/* harden_dl.c -- stack scan through dlopen of a shipped library (test MS of impl/test_hardening.py).
 * SPDX-License-Identifier: MIT. Repeats the call sequence of harden_harness.c `stackdump` (h_setup with the last K leaves 1,
 * then `op` on a thread whose 4 MiB stack is a caller buffer filled with 0xA5) against build/liblot_<cfg>.so loaded
 * with dlopen, so the -O3 production build and its stack burn are what is scanned. Randomness: run it under the
 * LD_PRELOAD getentropy shim with the same PQW_FIXED_ENTROPY as the harness's `stackref`; the root and the wire it
 * produced are written to ID_FILE so the test can check that the run is the one the references describe.
 * The library must export lot_abi_version (ABI 2); the code for older libraries is kept but not used here.
 *   harden_dl LIB.so DUMP_FILE ID_FILE op        op: send | recv | hash | verify
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  int32_t k, depth, r, logq, logb, pc, pstar, mode;
  uint32_t q, flags;
  uint64_t leaves, wire_bytes, root_bytes, opening_bytes, wit_bytes;
  double sigma_s;
  uint8_t par_id[32], seed_crs[32];
} info_t;
typedef struct {
  const uint8_t *sid;
  uint16_t sid_len;
  const uint8_t *snd;
  uint16_t snd_len;
  uint8_t ssid[32];
} ctx_t;

static void *L;
static int abi2;
static info_t INF;
static uint8_t *BITS, *OP, *WIT, *SK_WIRE, *LAST_WIRE;
static uint32_t *ROOT;
static ctx_t CTX;
static uint64_t IDX = 5;
static const char *OPNAME;

static void *sym(const char *n) {
  void *p = dlsym(L, n);
  if (!p) { fprintf(stderr, "missing %s\n", n); exit(2); }
  return p;
}
static int h_bit(uint64_t i) { return (BITS[i >> 3] >> (i & 7)) & 1; }
static const ctx_t *h_ctx(void) { return (abi2 && INF.mode == 0) ? NULL : &CTX; }

static void h_send(uint64_t idx, const uint8_t *m0, const uint8_t *m1, uint8_t *wire) {
  int64_t n;
  if (abi2)
    n = ((int64_t(*)(const uint32_t *, uint64_t, const uint8_t *, const uint8_t *, const ctx_t *, uint8_t *, size_t))sym("lot_send"))(
        ROOT, idx, m0, m1, h_ctx(), wire, INF.wire_bytes);
  else
    n = ((int64_t(*)(const uint32_t *, uint64_t, const uint8_t *, const uint8_t *, int64_t, const ctx_t *, uint8_t *))sym("lot_send"))(
        ROOT, idx, m0, m1, 0, h_ctx(), wire);
  if (n != (int64_t)INF.wire_bytes) { fprintf(stderr, "send failed %lld\n", (long long)n); exit(2); }
}

static void h_setup(void) {
  static const uint8_t lbl[] = "harden/v1";
  if (((int (*)(const uint8_t *, size_t))sym("lot_setup"))(lbl, sizeof lbl - 1) != 0) { printf("setup=FAIL\n"); exit(2); }
  ((void (*)(info_t *))sym("lot_info"))(&INF);
  BITS = calloc(INF.leaves / 8, 1);
  for (uint64_t i = 0; i < INF.leaves / 8; i++) BITS[i] = (uint8_t)(37 * i + 11);
  BITS[INF.leaves / 8 - 1] = 0xff;
  BITS[IDX >> 3] |= (uint8_t)(1u << (IDX & 7));
  OP = calloc(1, INF.opening_bytes);
  WIT = calloc(1, INF.wit_bytes);
  ROOT = calloc((size_t)INF.r * 256, 4);
  if (abi2) {
    if (((int (*)(const uint8_t *, size_t, const uint64_t *, unsigned, uint32_t *, void *, size_t))sym("lot_hash"))(
            BITS, INF.leaves / 8, &IDX, 1, ROOT, OP, INF.opening_bytes)) { printf("hash=FAIL\n"); exit(2); }
    ((int (*)(const void *, size_t, void *, size_t))sym("lot_prepare"))(OP, INF.opening_bytes, WIT, INF.wit_bytes);
  } else {
    if (((int (*)(const uint8_t *, const uint64_t *, unsigned, uint32_t *, void *))sym("lot_hash"))(BITS, &IDX, 1, ROOT, OP)) {
      printf("hash=FAIL\n"); exit(2); }
    ((void (*)(const void *, void *))sym("lot_prepare"))(OP, WIT);
  }
  static const uint8_t SID[] = "harden-sid", SND[] = "harden-snd";
  CTX.sid = SID; CTX.sid_len = sizeof SID - 1; CTX.snd = SND; CTX.snd_len = sizeof SND - 1;
  for (int i = 0; i < 32; i++) CTX.ssid[i] = (uint8_t)i;
}

static void *stack_op(void *p) {
  (void)p;
  uint8_t *m0 = malloc(32), *m1 = malloc(32), *out = malloc(32), *wire = malloc(INF.wire_bytes);
  for (int i = 0; i < 32; i++) { m0[i] = (uint8_t)(0x11 * i + 3); m1[i] = (uint8_t)(0x37 * i + 9); }
  if (!strcmp(OPNAME, "send")) { h_send(IDX, m0, m1, wire); LAST_WIRE = wire; }
  if (!strcmp(OPNAME, "recv")) {
    if (abi2)
      ((int (*)(const uint32_t *, const void *, size_t, int, const uint8_t *, size_t, const ctx_t *, uint8_t *, uint64_t *, unsigned *))
           sym("lot_recv"))(ROOT, WIT, INF.wit_bytes, h_bit(IDX), SK_WIRE, INF.wire_bytes, h_ctx(), out, NULL, NULL);
    else
      ((int (*)(const uint32_t *, const void *, int, const uint8_t *, const ctx_t *, uint8_t *))sym("lot_recv"))(
          ROOT, WIT, h_bit(IDX), SK_WIRE, h_ctx(), out);
  }
  if (!strcmp(OPNAME, "verify")) {
    if (abi2)
      ((int (*)(const uint32_t *, const void *, size_t, int))sym("lot_verify"))(ROOT, OP, INF.opening_bytes, h_bit(IDX));
    else
      ((int (*)(const uint32_t *, const void *, int))sym("lot_verify"))(ROOT, OP, h_bit(IDX));
  }
  if (!strcmp(OPNAME, "hash")) {
    uint32_t *r2 = malloc((size_t)INF.r * 256 * 4);
    uint8_t *o2 = malloc(INF.opening_bytes);
    if (abi2)
      ((int (*)(const uint8_t *, size_t, const uint64_t *, unsigned, uint32_t *, void *, size_t))sym("lot_hash"))(
          BITS, INF.leaves / 8, &IDX, 1, r2, o2, INF.opening_bytes);
    else
      ((int (*)(const uint8_t *, const uint64_t *, unsigned, uint32_t *, void *))sym("lot_hash"))(BITS, &IDX, 1, r2, o2);
  }
  return NULL;
}

#define STK (4u << 20)
int main(int argc, char **argv) {
  if (argc != 5) { fprintf(stderr, "usage: harden_dl LIB DUMP ID op\n"); return 2; }
  L = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!L) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
  abi2 = dlsym(L, "lot_abi_version") != NULL;
  OPNAME = argv[4];
  h_setup();
  if (!strcmp(OPNAME, "recv")) { /* the message comes from a send in the main thread (not on the scanned stack) */
    uint8_t m0[32], m1[32];
    for (int i = 0; i < 32; i++) { m0[i] = (uint8_t)(0x11 * i + 3); m1[i] = (uint8_t)(0x37 * i + 9); }
    SK_WIRE = malloc(INF.wire_bytes);
    h_send(IDX, m0, m1, SK_WIRE);
  }
  uint8_t *stk = aligned_alloc(4096, STK);
  memset(stk, 0xA5, STK);
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setstack(&at, stk, STK);
  pthread_t th;
  pthread_create(&th, &at, stack_op, NULL);
  pthread_join(th, NULL);
  FILE *fo = fopen(argv[2], "wb");
  fwrite(stk, 1, STK, fo);
  fclose(fo);
  FILE *fi = fopen(argv[3], "wb");
  fwrite(ROOT, 4, (size_t)INF.r * 256, fi);
  if (LAST_WIRE) fwrite(LAST_WIRE, 1, INF.wire_bytes, fi);
  if (SK_WIRE) fwrite(SK_WIRE, 1, INF.wire_bytes, fi);
  fclose(fi);
  size_t used = 0;
  while (used < STK && stk[used] == 0xA5) used++;
  printf("abi=%d stack_untouched_bytes=%zu\n", abi2 ? 2 : 1, used);
  return 0;
}
