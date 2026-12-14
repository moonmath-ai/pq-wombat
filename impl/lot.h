/*
 * lot.h -- C interface of liblot_<set>.so, the laconic OT of PQ-WOMBAT against semi-honest receivers (lotlib.c).
 * SPDX-License-Identifier: MIT
 *
 * One parameter set per library build (see impl/Makefile, LOTLIB). Reference documentation: docs/API.md.
 * Return conventions: 0 or a positive count on success; -1 before lot_setup (or a wrong opening length for
 * lot_verify / lot_admissible); -2 an index or beta out of range; -3 a context or label argument not allowed;
 * -4 a buffer length that does not match; -6 not available in this mode.
 *
 * Every function takes one mutex per library image, so threads may share an image; calls are serialised.
 * Each call wipes the library's secret buffers and burns the stack to the depth the call can reach before it
 * returns; a calling thread needs a stack of at least 2 MiB (pthread_attr_setstacksize on macOS, whose default for
 * secondary threads is 512 KiB).
 *
 * Fail-closed: lot_setup terminates the process (exit status 1) if the ChaCha20 or fast-key-erasure self-test fails,
 * if getentropy fails, or if an allocation fails (also in later calls that allocate); it returns -1 only for a failed
 * NTT or SHAKE128 self-test or sampling tables too wide for q.
 * Alignment: openings and prepared openings are in-process structs; their buffers must be 8-byte aligned (malloc
 * and the Python binding's buffers are).
 *
 * The test macros LOT_H_TYPES_ONLY and LOT_H_NO_TYPES are used by impl/lot_h_check.c (which checks this header
 * against the definitions in lotlib.c); applications do not define them.
 */
#include <stddef.h>
#include <stdint.h>

#if !defined(LOT_H_TYPES) && !defined(LOT_H_NO_TYPES)
#define LOT_H_TYPES

#define LOT_ABI_VERSION 2
#define LOT_FLAG_NONCANONICAL 1u

/* Parameters and sizes of the library's set (lot_info). */
typedef struct {
  int32_t k, depth, r, logq, logb, pc, pstar; /* arity, depth, module rank, log2 q bound, log2 gadget base, bits kept
                                                * per body / payload coefficient */
  int32_t mode;                                /* reserved (deprecated): always 0 (semi-honest) */
  uint32_t q;                                  /* the prime modulus (0 before lot_setup or lot_params) */
  uint32_t flags;                              /* LOT_FLAG_NONCANONICAL: test set-up of a LOT_TEST build */
  uint64_t leaves;                             /* k^depth database bits */
  uint64_t wire_bytes;                         /* length of a sender message */
  uint64_t root_bytes;                         /* length of a packed digest (lot_root_pack) */
  uint64_t opening_bytes;                      /* length of one opening (in-process format) */
  uint64_t wit_bytes;                          /* length of one prepared opening (lot_prepare) */
  double sigma_s;                              /* reserved (deprecated): always 0 */
  uint8_t par_id[32];                          /* hash of the canonical parameter string (lot_params) */
  uint8_t seed_crs[32];                        /* public seed of the deployment (from par_id and the label) */
} lot_info_t;

/* Sender context. The semi-honest mode binds no context: pass NULL to lot_send and lot_recv. */
typedef struct {
  const uint8_t *sid;
  uint16_t sid_len;
  const uint8_t *snd;
  uint16_t snd_len;
  uint8_t ssid[32];
} lot_ctx_t;
#endif

#if !defined(LOT_H_PROTOS) && !defined(LOT_H_TYPES_ONLY)
#define LOT_H_PROTOS
#ifdef __cplusplus
extern "C" {
#endif

/* ABI version of the library (LOT_ABI_VERSION). Check it before any other call. */
int lot_abi_version(void);

/* Parameters and sizes; par_id and seed_crs are set by lot_setup. */
void lot_info(lot_info_t *info);

/* Writes the canonical parameter string P into buf (NUL-terminated, truncated if cap <= its length); returns its
 * length. Works before lot_setup. P is ';'-separated KEY=VALUE fields; fields of modes not in this release are "-".
 * par_id = SHAKE128("PQ-WOMBAT/par/v1\0" || P). */
int lot_params(char *buf, size_t cap);

/* Deployment set-up: seed_crs = H(par_id, label), public matrices expanded from it by SHAKE128. Runs the start-up
 * known-answer tests. Once per library image; a second call with the same label returns 0, with another label -2.
 * label_len <= 65535. Returns 0, -1 (NTT or SHAKE128 self-test failed), -2 or -3; terminates the process on the
 * failures listed at the top of this file. */
int lot_setup(const uint8_t *label, size_t label_len);

/* Digest of the database bits[0 .. leaves/8) (bit i = bit i%8 of byte i/8; bits_len = leaves / 8) into root_out
 * (r * 256 uint32 words), and the openings of the n indices idx[0..n) into openings (openings_len = n *
 * opening_bytes; n may be 0 with openings NULL). Returns 0, -1, -2 (an index >= leaves) or -4. */
int lot_hash(const uint8_t *bits, size_t bits_len, const uint64_t *idx, unsigned n, uint32_t *root_out,
             void *openings, size_t openings_len);

/* 1 iff the opening is in the path relation for (root, its index, beta), including the admissibility (spectral)
 * bound; 0 if not; -1 on a wrong length or before set-up. A receiver should verify each opening it uses once. */
int lot_verify(const uint32_t *root, const void *opening, size_t opening_len, int beta);

/* Worst ratio sigma_max / beta_sp over the levels of the opening (admissible iff <= 1); -1 on a wrong length or
 * before set-up. */
double lot_admissible(const void *opening, size_t opening_len);

/* Index recorded in an opening; UINT64_MAX on a wrong length. */
uint64_t lot_opening_index(const void *opening, size_t opening_len);

/* Receiver precomputation (NTT form of the opening) into wit (wit_len = wit_bytes). Returns 0, -1 or -4. */
int lot_prepare(const void *opening, size_t opening_len, void *wit, size_t wit_len);

/* Sender: message transferring m0 if D[index] = 0 and m1 if D[index] = 1, for the digest root, into wire
 * (wire_cap >= wire_bytes). ctx must be NULL. Returns wire_bytes, -1, -2 (index >= leaves), -3 (ctx not NULL) or -4. */
int64_t lot_send(const uint32_t *root, uint64_t index, const uint8_t m0[32], const uint8_t m1[32],
                 const lot_ctx_t *ctx, uint8_t *wire, size_t wire_cap);

/* Receiver: m_beta from a sender message (wire_len = wire_bytes) with a prepared opening of the message's index.
 * ctx must be NULL. Returns 1, -1 (before set-up, or the message is for another index), -2 (beta not 0 or 1), -3
 * (ctx not NULL) or -4. There is no integrity check: a message for another digest, or a wrong beta, yields an
 * unrelated m_out with return value 1. tries_out and amb_out may be NULL; they are set to 0. */
int lot_recv(const uint32_t *root, const void *wit, size_t wit_len, int beta, const uint8_t *wire, size_t wire_len,
             const lot_ctx_t *ctx, uint8_t m_out[32], uint64_t *tries_out, unsigned *amb_out);

/* Digest wire format: r ring elements, logq bits per coefficient, LSB first. lot_root_pack returns 0 or -4;
 * lot_root_unpack returns 1, or 0 if in_len is not root_bytes, a coefficient is not below q, or q is not yet known
 * (before lot_setup or lot_params). */
int lot_root_pack(const uint32_t *root, uint8_t *out, size_t out_cap);
int lot_root_unpack(const uint8_t *in, size_t in_len, uint32_t *root);

/* Reserved (deprecated): part of the ABI shared with modes of the development code that are not in this release,
 * kept so that the library is unchanged; lot_cap_time returns -6, the others 0. */
int lot_cap_time(const uint32_t *root, const void *wit, size_t wit_len, double *seconds, uint64_t *tries_out,
                 unsigned *amb_out);
uint64_t lot_last_tries(void);
unsigned lot_last_amb(void);
uint64_t lot_dec_cap(void);

#ifdef __cplusplus
}
#endif
#endif
