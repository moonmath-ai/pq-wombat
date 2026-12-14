/* quickstart.c -- minimal use of the PQ-WOMBAT laconic OT library through lot.h (built and run by `make test`).
 * Build by hand: cc -std=gnu17 -I impl examples/quickstart.c impl/build/lotlib_sha10.o -lm -lpthread
 * SPDX-License-Identifier: MIT */
#include "lot.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRY(cond, what) do { if (!(cond)) { fprintf(stderr, "quickstart: %s failed\n", what); return 1; } } while (0)

int main(void) {
  TRY(lot_abi_version() == LOT_ABI_VERSION, "ABI version check");
  static const uint8_t label[] = "quickstart/v1"; /* public deployment label, the same for sender and receiver */
  TRY(lot_setup(label, sizeof label - 1) == 0, "lot_setup");
  lot_info_t I;
  lot_info(&I);

  /* receiver: a database of I.leaves bits, its digest and the opening of index i */
  uint8_t *db = calloc(I.leaves / 8, 1);
  uint32_t *root = malloc((size_t)I.r * 256 * sizeof(uint32_t));
  void *op = malloc(I.opening_bytes), *wit = malloc(I.wit_bytes); /* malloc: 8-byte aligned */
  TRY(db && root && op && wit, "allocation");
  const uint64_t i = 5;
  db[i / 8] |= 1u << (i % 8); /* D[5] = 1 */
  const int beta = (db[i / 8] >> (i % 8)) & 1;
  TRY(lot_hash(db, I.leaves / 8, &i, 1, root, op, I.opening_bytes) == 0, "lot_hash");
  TRY(lot_verify(root, op, I.opening_bytes, beta) == 1, "lot_verify");
  TRY(lot_prepare(op, I.opening_bytes, wit, I.wit_bytes) == 0, "lot_prepare");

  /* sender: knows only root; transfers m0 if D[i] = 0 and m1 if D[i] = 1 */
  uint8_t m0[32], m1[32], m[32];
  memset(m0, 0xAA, sizeof m0);
  memset(m1, 0xBB, sizeof m1);
  uint8_t *wire = malloc(I.wire_bytes);
  TRY(wire != NULL, "allocation");
  TRY(lot_send(root, i, m0, m1, NULL, wire, I.wire_bytes) == (int64_t)I.wire_bytes, "lot_send");

  /* receiver: recovers m_{D[i]} */
  TRY(lot_recv(root, wit, I.wit_bytes, beta, wire, I.wire_bytes, NULL, m, NULL, NULL) == 1, "lot_recv");
  TRY(memcmp(m, beta ? m1 : m0, 32) == 0, "decryption");
  printf("quickstart: %llu-bit database, %llu-byte sender message, m_%d recovered\n",
         (unsigned long long)I.leaves, (unsigned long long)I.wire_bytes, beta);
  free(db); free(root); free(op); free(wit); free(wire);
  return 0;
}
