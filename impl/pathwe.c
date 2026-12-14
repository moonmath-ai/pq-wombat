/*
 * pathwe.c -- implementation of the lattice Merkle-path witness encryption scheme of PQ-WOMBAT and the
 * laconic OT (LOT) built on it, against semi-honest receivers (paper sections "The Scheme" (sec:scheme),
 * "Security" (sec:security), "Laconic OT" (sec:lot), "Parameters" (sec:params) and "Implementation"
 * (sec:impl); comments cite the paper by LaTeX label, docs/PAPER-LABELS.md gives the numbers).
 * Research code: not audited, not constant-time (see below). SPDX-License-Identifier: MIT
 *
 * Built as a benchmark program (this file, main() at the end) or, included by lotlib.c, as a shared library.
 *
 *   - Module-SIS Merkle tree of arity K and depth DEPTH over R_q = Z_q[X]/(X^256+1)
 *   - Witness encryption to (root, index, beta), both OT messages sharing one body
 *   - Decryption with the opening, plus empirical noise statistics and the admissibility
 *     (spectral) check of the opening
 *   - -DSPARSE: depths where the full tree is out of reach (30, 50): each target gets one real
 *     root-to-leaf path over uniformly random sibling digests (same opening relation, timing and
 *     noise as a real tree)
 *
 * Randomness: secrets, errors, messages, the database and the public seed come from a
 * stream cipher keyed with 32 bytes from the OS (getentropy) at start-up; there is no fixed seed,
 * so every run differs. On every OS the stream is ChaCha20 with fast key erasure (RFC 8439 block
 * function, checked against its test vector and the construction's known answers at start-up);
 * -DRNG_AES_CTR (macOS only) selects AES-256-CTR via CommonCrypto instead, which has NO fast key
 * erasure: the key stays in the cryptor for the life of the process.
 * A forked child wipes the parent's key and buffer and rekeys from the OS before its first draw. The public matrices are expanded from
 * the 32-byte public seed with SHAKE128 (rejection sampling, directly in the NTT domain). The only
 * fixed-seed values are the inputs of the NTT/FFT self-tests (splitmix of the index).
 * Errors are discrete Gaussians from cumulative-distribution tables (CDT) with 191-bit entries (statistical
 * distance at most n 2^-192 + 2^-184.7 per sample for a table of n entries, 2^-168 up to n = 2^24; paper sec:impl).
 *
 * Side channels: the CDT sampler scans tables of up to 2048 entries in full (above, a branch-free binary search whose
 * memory addresses still depend on the secret) and branches on the sample only in the rare `if (eq)` case, when its
 * high word equals a table entry (probability at most n 2^-63 per sample), to compare the low words. Everything else
 * (rejection samplers, the admissibility check, the NTT on openings, % reduction) is NOT constant-time.
 * Modular reduction uses the hardware divider (-DUSE_BARRETT selects Barrett, which measured
 * slower on Apple M1 and 1.4-2.5x faster on x86; the Makefile selects it on x86). No SIMD.
 *
 * Quick mode: WE_QUICK=1 in the environment (or -DQUICK) runs a reduced number of targets and
 * trials, and for full-tree builds hashes a 256-leaf subtree whose path is extended to the root
 * over random sibling digests, so that every check still runs in a few seconds. Default output
 * (without WE_QUICK) is unchanged. The exit status is 0 iff every correctness check passed.
 *
 * Build:  see the Makefile (make; make test; make bench) and README.md, or directly
 *         cc -O3 -o pathwe pathwe.c -lm    (parameters are compile-time: -DK=4 -DDEPTH=10 -DR=6 ...)
 *         Builds also need -DADM_C (admissibility threshold, params/digits_rig.py c_ratio) and the
 *         LOG_SIGMA_STAR, PC, PSTAR of the same set (impl/Makefile lists every set used in the paper)
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE /* glibc: M_PI and getentropy also under -std=c11 */
#endif
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <complex.h>
#include <pthread.h>
#include <signal.h>
#if defined(__APPLE__) || defined(__linux__)
#include <sys/random.h> /* getentropy (glibc >= 2.25; on the BSDs it is in unistd.h) */
#endif
#if defined(RNG_AES_CTR) /* opt-in, macOS only; no fast key erasure */
#ifndef __APPLE__
#error "RNG_AES_CTR needs CommonCrypto (macOS)"
#endif
#include <CommonCrypto/CommonCryptor.h>
#elif !defined(RNG_CHACHA20)
#define RNG_CHACHA20 /* the default on every OS */
#endif

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "little-endian hosts only (SHAKE lanes, hash inputs and the export format are read/written in host order)"
#endif

#ifndef K
#define K 4          /* tree arity */
#endif
#ifndef DEPTH
#define DEPTH 10     /* N = K^DEPTH leaves */
#endif
#ifndef R
#define R 4          /* module rank */
#endif
#ifndef LOGQ
#define LOGQ 24      /* q is the largest prime < 2^LOGQ with q = 1 mod 512 */
#endif
#ifndef LOGB
#define LOGB 8       /* gadget base b = 2^LOGB */
#endif
#ifndef SIGMA_E
#define SIGMA_E 8.0  /* std of the errors in the c components */
#endif
#ifndef LOG_SIGMA_STAR
#define LOG_SIGMA_STAR 17.36 /* log2 std of the c* error (elLWE leakage noise, params.py) */
#endif
#ifndef PC
#define PC 19        /* bits kept per coefficient of the c components */
#endif
#ifndef PSTAR
#define PSTAR 5      /* bits kept per coefficient of c* */
#endif

#define N 256
#define ELL ((LOGQ + LOGB - 1) / LOGB)
#define W (R * ELL)  /* ring elements in a decomposed digest */

#if !defined(PATHWE_NO_MAIN) || defined(LOT_LIB)
#define PQW_B2 /* the protocol code: domain-separated SHAKE128, par_id, seed_crs (not in the test programs that include
                  * this file for its primitives) */
#endif
/* Test macros (no configuration of impl/Makefile defines one). PQW_TEST marks a test build; its marker string lets
 * the tests check that no production binary carries it. lotlib's LOT_TEST implies it. PQW_TEST_SHAKE_FAULT (a faulty
 * Keccak round constant, which the start-up known-answer test must catch) and PQW_PBUF (another size of the
 * parameter-string buffer) are refused outside a test build. */
#if defined(LOT_TEST) && !defined(PQW_TEST)
#define PQW_TEST
#endif
#if defined(PQW_PBUF) && !defined(PQW_TEST)
#error "PQW_PBUF is test-only: it needs -DPQW_TEST (or -DLOT_TEST for lotlib)"
#endif
#if defined(PQW_TEST_SHAKE_FAULT) && !defined(PQW_TEST)
#error "PQW_TEST_SHAKE_FAULT is test-only: it needs -DPQW_TEST (or -DLOT_TEST for lotlib)"
#endif
#if defined(PQW_TEST) && !defined(PQW_B2)
#error "PQW_TEST applies to pathwe/lotlib builds only"
#endif
#ifdef PQW_TEST
__attribute__((used)) static const char pqw_test_marker[] = "PQW_TEST_BUILD: not a production binary";
#endif
#ifndef PQW_PBUF
#define PQW_PBUF 512 /* buffer for the canonical parameter string P (at most 360 bytes for the sets of impl/Makefile) */
#endif
#define PQW_STR1(x) #x
#define PQW_STR(x) PQW_STR1(x)

/* Blocks of the bottom level: the on-path leaf is the statement, not part of the opening. */
#define SKIP_BLOCK(L, j, iL) ((L) == DEPTH - 1 && (j) == (iL))

typedef struct { uint32_t c[N]; } poly;

/* Functions of the WE/LOT itself, unused when a test program (cdt_test.c, rngtest.c, cdt_setup.c) includes this
 * file for its primitives. */
#ifdef PATHWE_NO_MAIN
#define WE_ONLY __attribute__((unused))
#else
#define WE_ONLY
#endif

static uint32_t Q;
static uint32_t zetas[N], ninv;

/* ------------------------------------------------------------------ utils */

static void *xmalloc(size_t n) {
  void *p = malloc(n);
  if (!p) { perror("malloc"); exit(1); }
  return p;
}
__attribute__((unused)) static void *xcalloc(size_t n, size_t sz) {
  void *p = calloc(n, sz);
  if (!p) { perror("calloc"); exit(1); }
  return p;
}

/* Non-elidable wipe: memset, then a compiler barrier that makes the zeroed memory observable, the
 * pattern of BoringSSL's OPENSSL_cleanse. */
__attribute__((unused)) static void pqw_wipe(void *p, size_t n) {
  if (!n) return;
  memset(p, 0, n);
  __asm__ __volatile__("" : : "r"(p) : "memory");
}
/* Stack burn: zero `n` bytes of stack below the caller's frame, as libgcrypt's _gcry_burn_stack.
 * Recursive in 4 KiB steps so that no single frame is large; noinline so that it runs in fresh frames. */
__attribute__((unused, noinline)) static void pqw_burn_stack(size_t n) {
  volatile unsigned char buf[4096];
  memset((void *)buf, 0, sizeof buf);
  __asm__ __volatile__("" : : "r"(buf) : "memory");
  if (n > sizeof buf) pqw_burn_stack(n - sizeof buf);
}

/* Quick mode (smoke tests): WE_QUICK set to anything but "" or "0", or -DQUICK at build time. */
static int quick(void) {
#ifdef QUICK
  return 1;
#else
  static int q = -1;
  if (q < 0) {
    const char *e = getenv("WE_QUICK");
    q = e && *e && strcmp(e, "0") != 0;
  }
  return q;
#endif
}

/* Randomness for secrets, errors, messages: a stream cipher keyed from the OS (getentropy).
 * Fork safety: a fork handler (pthread_atfork) marks the child's copy of the state stale and
 * discards its buffered output; the child's next draw rekeys from the OS, so parent and children
 * never share output. The handler only sets two variables (async-signal-safe); the rekey runs in
 * the child's normal context. Consumed buffer words are zeroed as they are handed out. */
static uint64_t rbuf[8192];
static unsigned rpos = 8192;
static volatile sig_atomic_t rng_stale;
static void rng_wipe(void *p, size_t n) {
  volatile unsigned char *v = p;
  while (n--) *v++ = 0;
}
#ifdef RNG_CHACHA20
static uint32_t cc_key[8]; /* the current ChaCha20 key (defined with the generator below) */
#endif
/* Fork child: the parent's next key and its unconsumed output must not stay in the child's memory. Only volatile
 * stores: async-signal-safe. The AES-CTR path cannot release its cryptor here;
 * the child's first draw rekeys and releases it. */
static void rng_atfork_child(void) {
  rng_stale = 1;
  rpos = 8192;
  rng_wipe(rbuf, sizeof rbuf);
#ifdef RNG_CHACHA20
  rng_wipe(cc_key, sizeof cc_key);
#endif
}
__attribute__((unused)) static void rng_register_fork(void) {
  static int done;
  if (done) return;
  if (pthread_atfork(NULL, NULL, rng_atfork_child)) { fprintf(stderr, "pthread_atfork failed\n"); exit(1); }
  done = 1;
}
#ifdef RNG_AES_CTR
/* AES-256-CTR keystream (CommonCrypto, hardware AES). */
static CCCryptorRef aes;
static void rng_rekey(void) {
  uint8_t key[32], iv[16] = {0};
  if (getentropy(key, sizeof key)) { perror("getentropy"); exit(1); }
  if (aes) CCCryptorRelease(aes);
  if (CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, iv, key, sizeof key, NULL, 0, 0,
                              kCCModeOptionCTR_BE, &aes) != kCCSuccess) { fprintf(stderr, "AES init failed\n"); exit(1); }
  rng_wipe(key, sizeof key);
}
static void rng_init(void) {
  rng_rekey();
  rng_register_fork();
}
static void rng_refill(void) {
  static uint64_t zero[8192];
  size_t moved;
  if (CCCryptorUpdate(aes, zero, sizeof zero, rbuf, sizeof rbuf, &moved) != kCCSuccess || moved != sizeof rbuf) {
    fprintf(stderr, "RNG failure\n");
    abort();
  }
}
#else
/* ChaCha20 (RFC 8439 block function) with fast key erasure (Bernstein, "Fast-key-erasure random-
 * number generators", 2017). Each refill runs ChaCha20 under the current key with a zero nonce:
 * block 0 gives the next key, blocks 1..1024 give the 64 KiB of output, and the current key is
 * then overwritten. The key left in memory cannot regenerate output already handed out, and the
 * block counter never exceeds 1024 under any key, so the stream has no length limit (a single
 * 32-bit counter would run out after 2^38 bytes). Portable C, any OS with getentropy. */
#define CC_ROTL(x, k) (((x) << (k)) | ((x) >> (32 - (k))))
#define CC_QR(a, b, c, d) \
  (a += b, d ^= a, d = CC_ROTL(d, 16), c += d, b ^= c, b = CC_ROTL(b, 12), \
   a += b, d ^= a, d = CC_ROTL(d, 8), c += d, b ^= c, b = CC_ROTL(b, 7))
static void chacha20_block(uint32_t out[16], const uint32_t key[8], uint32_t ctr, const uint32_t nonce[3]) {
  uint32_t in[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, key[0], key[1], key[2], key[3],
                     key[4], key[5], key[6], key[7], ctr, nonce[0], nonce[1], nonce[2]};
  uint32_t x[16];
  memcpy(x, in, sizeof x);
  for (int i = 0; i < 10; i++) {
    CC_QR(x[0], x[4], x[8], x[12]); CC_QR(x[1], x[5], x[9], x[13]);
    CC_QR(x[2], x[6], x[10], x[14]); CC_QR(x[3], x[7], x[11], x[15]);
    CC_QR(x[0], x[5], x[10], x[15]); CC_QR(x[1], x[6], x[11], x[12]);
    CC_QR(x[2], x[7], x[8], x[13]); CC_QR(x[3], x[4], x[9], x[14]);
  }
  for (int i = 0; i < 16; i++) out[i] = x[i] + in[i];
}
/* One fast-key-erasure step: fill out[] and replace key[] by the next key. */
static void cc_fke(uint32_t key[8], uint64_t out[8192]) {
  static const uint32_t nonce[3] = {0, 0, 0};
  uint32_t o[16], next[8];
  chacha20_block(o, key, 0, nonce);
  memcpy(next, o, sizeof next);
  for (unsigned i = 0; i < 8192; i += 8) {
    chacha20_block(o, key, i / 8 + 1, nonce);
    for (unsigned w = 0; w < 8; w++) out[i + w] = (uint64_t)o[2 * w] | (uint64_t)o[2 * w + 1] << 32;
  }
  memcpy(key, next, sizeof next);
  rng_wipe(o, sizeof o);
  rng_wipe(next, sizeof next);
}
static void rng_rekey(void) {
  uint8_t key[32];
  if (getentropy(key, sizeof key)) { perror("getentropy"); exit(1); }
  for (int i = 0; i < 8; i++)
    cc_key[i] = (uint32_t)key[4 * i] | (uint32_t)key[4 * i + 1] << 8 | (uint32_t)key[4 * i + 2] << 16 | (uint32_t)key[4 * i + 3] << 24;
  rng_wipe(key, sizeof key);
}
static void rng_init(void) {
  uint32_t k[8];
  for (int i = 0; i < 8; i++)
    k[i] = (uint32_t)(4 * i) | (uint32_t)(4 * i + 1) << 8 | (uint32_t)(4 * i + 2) << 16 | (uint32_t)(4 * i + 3) << 24;
  { /* RFC 8439 Sec. 2.3.2 test vector */
    static const uint32_t expect[4] = {0xe4e7f110, 0x15593bd1, 0x1fdd0f50, 0xc47120a3};
    uint32_t o[16], nonce[3] = {0x09000000, 0x4a000000, 0};
    chacha20_block(o, k, 1, nonce);
    if (memcmp(o, expect, sizeof expect)) { fprintf(stderr, "ChaCha20 self-test failed\n"); exit(1); }
  }
  { /* Fast-key-erasure known answers: two refills from the RFC key, values from an independent
     * Python implementation (checked again by impl/test_kat.py). */
    static uint64_t t[8192];
    cc_fke(k, t);
    int ok = t[0] == 0xd1a6e6ad3142b818ULL && t[8191] == 0x1b2a7844579c364eULL;
    cc_fke(k, t);
    ok = ok && t[0] == 0x5ee5308921013dbaULL && k[0] == 0xb156b70aU && k[7] == 0x8de36792U;
    rng_wipe(t, sizeof t);
    if (!ok) { fprintf(stderr, "ChaCha20 fast-key-erasure self-test failed\n"); exit(1); }
  }
  rng_rekey();
  rng_register_fork();
}
static void rng_refill(void) { cc_fke(cc_key, rbuf); }
#endif
static uint64_t rnd(void) {
  if (rpos == 8192) {
    if (rng_stale) {
      rng_stale = 0;
      rng_rekey();
    }
    rng_refill();
    rpos = 0;
  }
  uint64_t v = rbuf[rpos];
  rbuf[rpos++] = 0;
  return v;
}

/* ------------------------------------------------------- Keccak / SHAKE128 */

static const uint64_t keccak_rc[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
  0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
  0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
  0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
  0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
  0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL,
#ifdef PQW_TEST_SHAKE_FAULT
  0x8000000080008008ULL ^ 1}; /* test build: a faulty permutation that the start-up KAT must catch */
#else
  0x8000000080008008ULL};
#endif
static const unsigned keccak_rot[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const unsigned keccak_pi[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
static inline uint64_t rotl64(uint64_t x, unsigned k) { return (x << k) | (x >> ((64 - k) & 63)); }

static void keccakf(uint64_t st[25]) {
  uint64_t bc[5], t;
  for (int r = 0; r < 24; r++) {
    for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (int i = 0; i < 5; i++) {
      t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    t = st[1];
    for (int i = 0; i < 24; i++) {
      unsigned j = keccak_pi[i];
      bc[0] = st[j];
      st[j] = rotl64(t, keccak_rot[i]);
      t = bc[0];
    }
    for (int j = 0; j < 25; j += 5) {
      for (int i = 0; i < 5; i++) bc[i] = st[j + i];
      for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
    }
    st[0] ^= keccak_rc[r];
  }
}

/* SHAKE128 with a single absorb call (inputs here are short); squeeze in 168-byte blocks.
 * Lanes are read as little-endian bytes, which matches the host (arm64/x86-64). */
typedef struct { uint64_t st[25]; unsigned pos; } shake_t;
#define SHAKE_RATE 168
static void shake128_init(shake_t *s, const uint8_t *in, size_t len) {
  memset(s, 0, sizeof *s);
  uint8_t *b = (uint8_t *)s->st;
  while (len >= SHAKE_RATE) {
    for (unsigned i = 0; i < SHAKE_RATE; i++) b[i] ^= in[i];
    keccakf(s->st);
    in += SHAKE_RATE; len -= SHAKE_RATE;
  }
  for (size_t i = 0; i < len; i++) b[i] ^= in[i];
  b[len] ^= 0x1F;
  b[SHAKE_RATE - 1] ^= 0x80;
  keccakf(s->st);
  s->pos = 0;
}
static uint8_t shake128_byte(shake_t *s) {
  if (s->pos == SHAKE_RATE) { keccakf(s->st); s->pos = 0; }
  return ((uint8_t *)s->st)[s->pos++];
}
static uint64_t splitmix(uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}
static double now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + 1e-9 * ts.tv_nsec;
}

static uint32_t powmod(uint64_t a, uint64_t e) {
  uint64_t r = 1;
  a %= Q;
  while (e) {
    if (e & 1) r = r * a % Q;
    a = a * a % Q;
    e >>= 1;
  }
  return (uint32_t)r;
}
static int is_prime(uint32_t x) {
  if (x < 2) return 0;
  for (uint32_t d = 2; (uint64_t)d * d <= x; d++)
    if (x % d == 0) return 0;
  return 1;
}
static inline int64_t centre(uint32_t x) { return x > Q / 2 ? (int64_t)x - Q : (int64_t)x; }
static inline uint32_t modq(int64_t x) { x %= Q; return (uint32_t)(x < 0 ? x + Q : x); }
/* x mod q for |x| < q, without division and without a branch on the sign (sampler outputs).
 * Same value as modq(x) on that range. */
static void pqw_check_cdt(uint32_t n);
static inline uint32_t modq_small(int64_t x) { return (uint32_t)(x + (int64_t)((uint64_t)Q & (uint64_t)(-(int64_t)(x < 0)))); }

/* Barrett reduction of any x < 2^64: m = floor(2^64 / q) underestimates x/q by < 2. */
static uint64_t BARRETT_M;
static inline uint32_t red(uint64_t x) {
#ifndef USE_BARRETT /* on Apple M1 the hardware divider beats this Barrett variant (measured) */
  return (uint32_t)(x % Q);
#endif
  uint64_t qt = (uint64_t)(((__uint128_t)x * BARRETT_M) >> 64);
  uint64_t r = x - qt * Q;
  if (r >= Q) r -= Q;
  if (r >= Q) r -= Q;
  return (uint32_t)r;
}

/* -------------------------------------------------------------------- NTT */

static unsigned brv8(unsigned x) {
  unsigned r = 0;
  for (int i = 0; i < 8; i++) r |= ((x >> i) & 1) << (7 - i);
  return r;
}

static void ntt_init(void) {
  for (Q = (uint32_t)((1ull << LOGQ) - 1); Q > 0; Q--)
    if (Q % 512 == 1 && is_prime(Q)) break;
  /* psi: primitive 512th root of unity, i.e. psi^256 = -1 */
  uint32_t psi = 0;
  for (uint32_t g = 2; g < Q; g++) {
    psi = powmod(g, (Q - 1) / 512);
    if (powmod(psi, 256) == Q - 1) break;
  }
  for (unsigned i = 0; i < N; i++) {
    zetas[i] = powmod(psi, brv8(i));
  }
  ninv = powmod(N, Q - 2);
  BARRETT_M = (uint64_t)(((__uint128_t)1 << 64) / Q);
}

static void ntt(poly *a) {
  unsigned k = 0;
  for (unsigned len = 128; len > 0; len >>= 1)
    for (unsigned start = 0; start < N; start += 2 * len) {
      uint64_t z = zetas[++k];
      for (unsigned j = start; j < start + len; j++) {
        uint32_t t = red(z * a->c[j + len]);
        uint64_t s0 = a->c[j], sum = s0 + t; /* 64-bit: q may be up to 2^32 */
        a->c[j + len] = (uint32_t)(s0 >= t ? s0 - t : s0 + Q - t);
        a->c[j] = (uint32_t)(sum >= Q ? sum - Q : sum);
      }
    }
}

static void invntt(poly *a) {
  unsigned k = N;
  for (unsigned len = 1; len < N; len <<= 1)
    for (unsigned start = 0; start < N; start += 2 * len) {
      uint64_t z = Q - zetas[--k]; /* Dilithium ordering: -zetas[k] inverts the matching forward block */
      for (unsigned j = start; j < start + len; j++) {
        uint64_t t = a->c[j], u = a->c[j + len], sum = t + u;
        a->c[j] = (uint32_t)(sum >= Q ? sum - Q : sum);
        uint64_t d = t >= u ? t - u : t + Q - u;
        a->c[j + len] = red(z * d);
      }
    }
  for (unsigned j = 0; j < N; j++) a->c[j] = red((uint64_t)a->c[j] * ninv);
}

/* NTT self-test: invntt(ntt(a)) == a, and pointwise product == negacyclic schoolbook product. */
static int ntt_selftest(void) {
  poly a, b, c, ref;
  for (unsigned j = 0; j < N; j++) { a.c[j] = (uint32_t)(splitmix(j) % Q); b.c[j] = (uint32_t)(splitmix(j + N) % Q); }
  for (unsigned i = 0; i < N; i++) {
    int64_t acc = 0;
    for (unsigned j = 0; j < N; j++) {
      unsigned k = (i + N - j) % N;
      int64_t p = (int64_t)((uint64_t)a.c[j] * b.c[k] % Q);
      acc += j <= i ? p : -p;
    }
    ref.c[i] = modq(acc);
  }
  poly x = a, y = b;
  ntt(&x); ntt(&y);
  for (unsigned j = 0; j < N; j++) c.c[j] = (uint32_t)((uint64_t)x.c[j] * y.c[j] % Q);
  invntt(&c);
  invntt(&x);
  return !memcmp(&c, &ref, sizeof c) && !memcmp(&x, &a, sizeof a);
}

/* Lazy accumulation of pointwise products: products are < 2^(2 LOGQ), so a
 * uint64 accumulator absorbs 2^(64 - 2 LOGQ) of them before it must be reduced.
 * For LOGQ >= 31 the headroom is below R products, so every product is reduced. */
typedef struct { uint64_t c[N]; } acc_t;
#if 2 * LOGQ >= 61 /* fewer than 8 products of headroom: some loops add R of them unchecked */
#define ACC_MAX 0 /* never reached: acc_fma keeps the accumulator reduced */
static inline void acc_fma(acc_t *acc, const poly *a, const poly *b) {
  for (unsigned j = 0; j < N; j++) acc->c[j] = red(acc->c[j] + red((uint64_t)a->c[j] * b->c[j]));
}
#else
#define ACC_MAX ((1ull << (64 - 2 * LOGQ)) - 1)
static inline void acc_fma(acc_t *acc, const poly *a, const poly *b) {
  for (unsigned j = 0; j < N; j++) acc->c[j] += (uint64_t)a->c[j] * b->c[j];
}
#endif
static inline void acc_reduce(acc_t *acc) { for (unsigned j = 0; j < N; j++) acc->c[j] = red(acc->c[j]); }
static inline void acc_out(poly *out, acc_t *acc) { for (unsigned j = 0; j < N; j++) out->c[j] = red(acc->c[j]); }

/* --------------------------------------------------------------- sampling */

/* Discrete Gaussian D_{Z,s} with standard deviation ~sigma (s = sqrt(2 pi) sigma), by CDT with 191-bit entries
 * (paper sec:impl, "Randomness and sampling"). T_i = round(2^191 Pr[|X| <= i]) for i < n, the support cut at
 * 16 sigma (tail mass e^-128 = 2^-184.7), computed in 320-bit fixed point (64 integer + 256 fractional bits):
 * rho_{i+1} = rho_i a_i, a_{i+1} = a_i c with a_0 = exp(-1/(2 sigma^2)), c = exp(-1/sigma^2) by Taylor series,
 * exact cumulative sums and normaliser, one 256-bit reciprocal. Per-sample statistical distance from D_{Z,sigma}
 * is at most n 2^-192 + 2^-184.7 (2^-168 up to n = 2^24; paper sec:impl). impl/cdt_ref.py checks the tables against
 * an independent decimal computation. Each entry is stored as a 63-bit high word and two 64-bit low words. */
typedef struct { uint64_t w[5]; } fx_t; /* little-endian limbs: w[0..3] fraction, w[4] integer part */
static fx_t fx_mul(const fx_t *a, const fx_t *b) { /* (a b) truncated to 256 fractional bits */
  uint64_t p[10] = {0};
  for (int i = 0; i < 5; i++) {
    unsigned __int128 carry = 0;
    for (int j = 0; j < 5; j++) {
      unsigned __int128 cur = (unsigned __int128)a->w[i] * b->w[j] + p[i + j] + carry;
      p[i + j] = (uint64_t)cur;
      carry = cur >> 64;
    }
    p[i + 5] = (uint64_t)carry;
  }
  fx_t r;
  for (int i = 0; i < 5; i++) r.w[i] = p[i + 4];
  return r; /* the integer part must fit 64 bits: callers stay below 2^64 */
}
static fx_t fx_add(fx_t a, const fx_t *b) {
  unsigned __int128 c = 0;
  for (int i = 0; i < 5; i++) { c += (unsigned __int128)a.w[i] + b->w[i]; a.w[i] = (uint64_t)c; c >>= 64; }
  return a;
}
static fx_t fx_sub(fx_t a, const fx_t *b) { /* a >= b */
  uint64_t br = 0;
  for (int i = 0; i < 5; i++) {
    uint64_t x = a.w[i], y = b->w[i];
    uint64_t d = x - y - br;
    br = (x < y) || (x == y && br);
    a.w[i] = d;
  }
  return a;
}
static fx_t fx_div_u64(fx_t a, uint64_t k) {
  unsigned __int128 rem = 0;
  for (int i = 4; i >= 0; i--) { unsigned __int128 cur = (rem << 64) | a.w[i]; a.w[i] = (uint64_t)(cur / k); rem = cur % k; }
  return a;
}
static int fx_iszero(const fx_t *a) { return !(a->w[0] | a->w[1] | a->w[2] | a->w[3] | a->w[4]); }
static fx_t fx_from_double(double x) { /* exact for 2^-190 <= x < 2^64 */
  fx_t r = {{0}};
  int e;
  double m = frexp(x, &e);                 /* x = m 2^e, 0.5 <= m < 1 */
  uint64_t mant = (uint64_t)ldexp(m, 53);  /* 53-bit integer, x = mant 2^(e-53) */
  int sh = e - 53 + 256;                   /* bit position of mant's lowest bit in the 320-bit word */
  for (int bit = 0; bit < 53; bit++)
    if (mant >> bit & 1) {
      int pos = sh + bit;
      if (pos >= 0 && pos < 320) r.w[pos / 64] |= 1ull << (pos % 64);
    }
  return r;
}
static fx_t fx_exp_neg(const fx_t *x) { /* exp(-x) for 0 <= x <= 16 (checked in development against an exact decimal computation): sum of positive minus negative terms */
  fx_t pos = {{0}}, neg = {{0}}, term = {{0}};
  term.w[4] = 1; /* x^0 / 0! */
  for (uint64_t k = 0; !fx_iszero(&term); k++) {
    if (k & 1) neg = fx_add(neg, &term);
    else pos = fx_add(pos, &term);
    term = fx_mul(&term, x);
    term = fx_div_u64(term, k + 1);
  }
  return fx_sub(pos, &neg);
}
static fx_t fx_recip(const fx_t *a) { /* 1/a for 1/16 <= a < 2^63 (checked in development against an exact decimal computation), Newton from a double guess */
  fx_t y = fx_from_double(1.0 / ((double)a->w[4] + ldexp((double)a->w[3], -64)));
  fx_t two = {{0}};
  two.w[4] = 2;
  for (int it = 0; it < 8; it++) { /* quadratic convergence: 53 -> 106 -> 212 -> 256 bits */
    fx_t ay = fx_mul(a, &y);
    fx_t t = fx_sub(two, &ay);
    y = fx_mul(&y, &t);
  }
  return y;
}
typedef struct { uint64_t *hi, *mid, *lo; uint32_t n; } cdt_t; /* T_i = hi 2^128 + mid 2^64 + lo, hi < 2^63 */
static void cdt_init(cdt_t *c, double sigma) {
  c->n = (uint32_t)ceil(16 * sigma) + 1;
  pqw_check_cdt(c->n);
  fx_t sg = fx_from_double(sigma);
  fx_t s1 = fx_mul(&sg, &sg), s2 = fx_add(s1, &s1); /* sigma^2 exact: sigma has at most 53 significant bits */
  fx_t half = fx_recip(&s2), full = fx_recip(&s1);   /* 1/(2 sigma^2), 1/sigma^2 (sigma >= 1/sqrt 2) */
  fx_t fac = fx_exp_neg(&half), facstep = fx_exp_neg(&full);
  fx_t *rho = xmalloc(sizeof(fx_t) * c->n);
  rho[0] = (fx_t){{0, 0, 0, 0, 1}};
  for (uint32_t i = 1; i < c->n; i++) { rho[i] = fx_mul(&rho[i - 1], &fac); fac = fx_mul(&fac, &facstep); }
  fx_t norm = rho[0];
  for (uint32_t i = 1; i < c->n; i++) { norm = fx_add(norm, &rho[i]); norm = fx_add(norm, &rho[i]); } /* weights 1, 2, 2, ... */
  fx_t rnorm = fx_recip(&norm), cum = {{0}};
  c->hi = xmalloc(sizeof(uint64_t) * c->n);
  c->mid = xmalloc(sizeof(uint64_t) * c->n);
  c->lo = xmalloc(sizeof(uint64_t) * c->n);
  for (uint32_t i = 0; i < c->n; i++) {
    cum = fx_add(cum, &rho[i]);
    if (i) cum = fx_add(cum, &rho[i]);
    fx_t pr = fx_mul(&cum, &rnorm); /* Pr[|X| <= i] with 256 fractional bits */
    /* 191-bit rounding: bits 1..63 -> hi, 64..127 -> mid, 128..191 -> lo, bit 192 rounds */
    uint64_t f3 = pr.w[3], f2 = pr.w[2], f1 = pr.w[1];
    uint64_t hi = f3 >> 1, mid = (f3 << 63) | (f2 >> 1), lo = (f2 << 63) | (f1 >> 1);
    if (f1 & 1) { if (++lo == 0 && ++mid == 0) hi++; }
    if (pr.w[4]) hi = 1ull << 63, mid = lo = 0; /* rounding reached 1 */
    c->hi[i] = hi; c->mid[i] = mid; c->lo[i] = lo;
  }
  c->hi[c->n - 1] = 1ull << 63; c->mid[c->n - 1] = c->lo[c->n - 1] = 0; /* T_{n-1} = 2^191 */
  free(rho);
}
/* Side-channel hardened sampling. u = (u_hi, u_mid, u_lo) is uniform on [0, 2^191); returns |X| = #{i < n-1 :
 * T_i <= u} and applies the sign without a branch. The high words decide unless u_hi equals a high word
 * (probability <= n 2^-63); only then the two low words are drawn and compared, so timing depends on the
 * sample only with that probability. Tables of up to 2048 entries are scanned in full; wider tables (the payload
 * noise) use a branch-free binary search with a fixed number of steps,
 * constant time up to the cache (its memory addresses depend on the secret). */
static inline int64_t cdt_sample(const cdt_t *c) {
  uint64_t r = rnd(), u = r >> 1;
  int64_t idx = 0, eq = 0;
  uint32_t first = 0;
  if (c->n <= 2048) {
    for (uint32_t i = 0; i + 1 < c->n; i++) {
      idx += (int64_t)((c->hi[i] - u - 1) >> 63);              /* 1 iff hi[i] <= u */
      eq += (int64_t)(c->hi[i] == u);
    }
    idx -= eq; /* entries with hi == u are decided below */
    first = (uint32_t)idx;
  } else {
    uint32_t lo = 0, step = 1;
    while (step < c->n) step <<= 1; /* public: depends on the table size only */
    for (step >>= 1; step; step >>= 1) {
      uint32_t cand = lo + step;
      uint64_t inb = (uint64_t)(cand < c->n);
      uint64_t lt = (c->hi[(cand - 1) & -(uint32_t)inb] - u) >> 63; /* hi[cand-1] < u */
      lo += step & (uint32_t)(-(int64_t)(inb & lt));
    }
    idx = lo;
    first = lo;
    eq = (first + 1 < c->n && c->hi[first] == u);
  }
  if (eq) { /* rare: compare the low 128 bits for the entries whose high word equals u */
    uint64_t um = rnd(), ul = rnd();
    for (uint32_t i = first; i + 1 < c->n && c->hi[i] == u; i++)
      idx += c->mid[i] < um || (c->mid[i] == um && c->lo[i] <= ul);
  }
  int64_t sgn = -(int64_t)(r & 1);
  return (idx ^ sgn) - sgn;
}

/* 255-bit wide CDT (cdtw_*, gauss_w): used by no configuration of this release (a mode of the development code that
 * is not part of the paper); kept so that the compiled code is identical to the measured build (docs/VERIFICATION.md),
 * and checked by impl/cdt_test.c. T_i = round(2^255 Pr[|X| <= i]), support cut at
 * n = ceil(20 sigma) + 1 (tail mass 2 e^-200 = 2^-287.6), computed in 512-bit fixed point (64 integer +
 * 448 fractional bits, truncation error below 2^-420 for n <= 2^19). Per-sample statistical distance
 * <= (n+1) 2^-256 + 2^-287 <= 2^-236 for sigma <= 26,000, giving <= 2^-170.7 per session even at N = 2^50. */
typedef struct { uint64_t w[8]; } fxw_t; /* w[0..6] fraction (448 bits), w[7] integer part */
static fxw_t fxw_mul(const fxw_t *a, const fxw_t *b) {
  uint64_t p[16] = {0};
  for (int i = 0; i < 8; i++) {
    unsigned __int128 carry = 0;
    for (int j = 0; j < 8; j++) {
      unsigned __int128 cur = (unsigned __int128)a->w[i] * b->w[j] + p[i + j] + carry;
      p[i + j] = (uint64_t)cur;
      carry = cur >> 64;
    }
    p[i + 8] = (uint64_t)carry;
  }
  fxw_t r;
  for (int i = 0; i < 8; i++) r.w[i] = p[i + 7];
  return r;
}
static fxw_t fxw_add(fxw_t a, const fxw_t *b) {
  unsigned __int128 c = 0;
  for (int i = 0; i < 8; i++) { c += (unsigned __int128)a.w[i] + b->w[i]; a.w[i] = (uint64_t)c; c >>= 64; }
  return a;
}
static fxw_t fxw_sub(fxw_t a, const fxw_t *b) {
  uint64_t br = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t x = a.w[i], y = b->w[i], d = x - y - br;
    br = (x < y) || (x == y && br);
    a.w[i] = d;
  }
  return a;
}
static fxw_t fxw_div_u64(fxw_t a, uint64_t k) {
  unsigned __int128 rem = 0;
  for (int i = 7; i >= 0; i--) { unsigned __int128 cur = (rem << 64) | a.w[i]; a.w[i] = (uint64_t)(cur / k); rem = cur % k; }
  return a;
}
static int fxw_iszero(const fxw_t *a) {
  uint64_t z = 0;
  for (int i = 0; i < 8; i++) z |= a->w[i];
  return !z;
}
static fxw_t fxw_from_double(double x) {
  fxw_t r = {{0}};
  int e;
  double m = frexp(x, &e);
  uint64_t mant = (uint64_t)ldexp(m, 53);
  int sh = e - 53 + 448;
  for (int bit = 0; bit < 53; bit++)
    if (mant >> bit & 1) {
      int pos = sh + bit;
      if (pos >= 0 && pos < 512) r.w[pos / 64] |= 1ull << (pos % 64);
    }
  return r;
}
static fxw_t fxw_exp_neg(const fxw_t *x) {
  fxw_t pos = {{0}}, neg = {{0}}, term = {{0}};
  term.w[7] = 1;
  for (uint64_t k = 0; !fxw_iszero(&term); k++) {
    if (k & 1) neg = fxw_add(neg, &term);
    else pos = fxw_add(pos, &term);
    term = fxw_mul(&term, x);
    term = fxw_div_u64(term, k + 1);
  }
  return fxw_sub(pos, &neg);
}
static fxw_t fxw_recip(const fxw_t *a) {
  fxw_t y = fxw_from_double(1.0 / ((double)a->w[7] + ldexp((double)a->w[6], -64)));
  fxw_t two = {{0}};
  two.w[7] = 2;
  for (int it = 0; it < 10; it++) { /* 53 -> 106 -> 212 -> 424 -> 448+ bits */
    fxw_t ay = fxw_mul(a, &y);
    fxw_t t = fxw_sub(two, &ay);
    y = fxw_mul(&y, &t);
  }
  return y;
}
typedef struct { uint64_t *w3, *w2, *w1, *w0; uint32_t n; } cdtw_t; /* T_i = w3*2^192 + w2*2^128 + w1*2^64 + w0, w3 < 2^63 */
__attribute__((unused)) static void cdtw_init(cdtw_t *c, double sigma) {
  c->n = (uint32_t)ceil(20 * sigma) + 1;
  pqw_check_cdt(c->n);
  fxw_t sg = fxw_from_double(sigma);
  fxw_t s1 = fxw_mul(&sg, &sg), s2 = fxw_add(s1, &s1);
  fxw_t half = fxw_recip(&s2), full = fxw_recip(&s1);
  fxw_t fac = fxw_exp_neg(&half), facstep = fxw_exp_neg(&full);
  fxw_t *rho = xmalloc(sizeof(fxw_t) * c->n);
  rho[0] = (fxw_t){{0, 0, 0, 0, 0, 0, 0, 1}};
  for (uint32_t i = 1; i < c->n; i++) { rho[i] = fxw_mul(&rho[i - 1], &fac); fac = fxw_mul(&fac, &facstep); }
  fxw_t norm = rho[0];
  for (uint32_t i = 1; i < c->n; i++) { norm = fxw_add(norm, &rho[i]); norm = fxw_add(norm, &rho[i]); }
  fxw_t rnorm = fxw_recip(&norm), cum = {{0}};
  c->w3 = xmalloc(sizeof(uint64_t) * c->n);
  c->w2 = xmalloc(sizeof(uint64_t) * c->n);
  c->w1 = xmalloc(sizeof(uint64_t) * c->n);
  c->w0 = xmalloc(sizeof(uint64_t) * c->n);
  for (uint32_t i = 0; i < c->n; i++) {
    cum = fxw_add(cum, &rho[i]);
    if (i) cum = fxw_add(cum, &rho[i]);
    fxw_t pr = fxw_mul(&cum, &rnorm);
    uint64_t f6 = pr.w[6], f5 = pr.w[5], f4 = pr.w[4], f3 = pr.w[3];
    uint64_t w3 = f6 >> 1;
    uint64_t w2 = (f6 << 63) | (f5 >> 1);
    uint64_t w1 = (f5 << 63) | (f4 >> 1);
    uint64_t w0 = (f4 << 63) | (f3 >> 1);
    if (f3 & 1) { if (++w0 == 0 && ++w1 == 0 && ++w2 == 0) w3++; }
    if (pr.w[7]) w3 = 1ull << 63, w2 = w1 = w0 = 0;
    c->w3[i] = w3; c->w2[i] = w2; c->w1[i] = w1; c->w0[i] = w0;
  }
  c->w3[c->n - 1] = 1ull << 63; c->w2[c->n - 1] = c->w1[c->n - 1] = c->w0[c->n - 1] = 0;
  free(rho);
}
__attribute__((unused)) static inline int64_t cdtw_sample(const cdtw_t *c) {
  uint64_t r = rnd(), u = r >> 1;
  int64_t idx = 0, eq = 0;
  uint32_t first = 0;
  if (c->n <= 2048) {
    for (uint32_t i = 0; i + 1 < c->n; i++) {
      idx += (int64_t)((c->w3[i] - u - 1) >> 63);
      eq += (int64_t)(c->w3[i] == u);
    }
    idx -= eq;
    first = (uint32_t)idx;
  } else {
    uint32_t lo = 0, step = 1;
    while (step < c->n) step <<= 1;
    for (step >>= 1; step; step >>= 1) {
      uint32_t cand = lo + step;
      uint64_t inb = (uint64_t)(cand < c->n);
      uint64_t lt = (c->w3[(cand - 1) & -(uint32_t)inb] - u) >> 63;
      lo += step & (uint32_t)(-(int64_t)(inb & lt));
    }
    idx = lo;
    first = lo;
    eq = (first + 1 < c->n && c->w3[first] == u);
  }
  if (eq) {
    uint64_t u2 = rnd(), u1 = rnd(), u0 = rnd();
    for (uint32_t i = first; i + 1 < c->n && c->w3[i] == u; i++)
      idx += c->w2[i] < u2 || (c->w2[i] == u2 && (c->w1[i] < u1 || (c->w1[i] == u1 && c->w0[i] <= u0)));
  }
  int64_t sgn = -(int64_t)(r & 1);
  return (idx ^ sgn) - sgn;
}
static cdt_t cdt_e;
static cdt_t cdt_star;
/* Samples satisfy |x| <= n < q (n = table length, checked against q by pqw_check_cdt), so modq_small applies. */
static void gauss(poly *p, const cdt_t *c) {
  for (unsigned j = 0; j < N; j++) p->c[j] = modq_small(cdt_sample(c));
}
__attribute__((unused)) static void gauss_w(poly *p, const cdtw_t *c) {
  for (unsigned j = 0; j < N; j++) p->c[j] = modq_small(cdtw_sample(c));
}
/* Range precondition of modq_small (no-wrap): a CDT table of n entries yields |x| <= n; require n < q. */
static void pqw_check_cdt(uint32_t n) {
  if (Q && n >= Q) { fprintf(stderr, "FATAL: CDT table of %u entries does not fit below q = %u\n", n, Q); abort(); }
}
/* Uniform in Z_q by rejection on LOGQ-bit chunks. */
static uint32_t uniform_coeff(void) {
  for (;;) {
    uint64_t r = rnd();
    for (int k = 0; k + LOGQ <= 64; k += LOGQ) {
      uint32_t v = (uint32_t)((r >> k) & ((1ull << LOGQ) - 1));
      if (v < Q) return v;
    }
  }
}
static void uniform(poly *p) {
  for (unsigned j = 0; j < N; j++) p->c[j] = uniform_coeff();
}

/* ---------------------------------------------------------- the commitment */

static poly A[K][R][W]; /* public matrices A_j in R_q^{R x W}, NTT domain */

/* Balanced base-2^LOGB decomposition of a digest h in R_q^R: G * out = h exactly. */
static void decompose(poly out[W], const poly h[R]) {
  const int64_t b = 1 << LOGB;
  for (unsigned t = 0; t < R; t++)
    for (unsigned j = 0; j < N; j++) {
      int64_t x = centre(h[t].c[j]); /* 64-bit: x - dgt can exceed 2^31 when q ~ 2^32 */
      for (unsigned u = 0; u < ELL; u++) {
        int64_t dgt = ((x % b) + b) % b;
        if (dgt >= b / 2) dgt -= b;
        if (u == ELL - 1) dgt = x; /* top digit absorbs the carry: |dgt| <= b/2 + 1 */
        out[t * ELL + u].c[j] = modq(dgt);
        x = (x - dgt) / b;
      }
    }
}

/* Leaf encoding of a bit: the vector (bit, 0, ..., 0) in R^W. */
static void leaf_enc(poly out[W], int bit) {
  memset(out, 0, sizeof(poly) * W);
  out[0].c[0] = (uint32_t)bit;
}

/* h = sum_j A_j x_j, with the children encodings x_j given in NTT form. */
static void hash_node(poly h[R], poly xs_ntt[K][W]) {
  for (unsigned t = 0; t < R; t++) {
    acc_t acc = {{0}};
    unsigned n = 0;
    for (unsigned j = 0; j < K; j++)
      for (unsigned u = 0; u < W; u++) {
        acc_fma(&acc, &A[j][t][u], &xs_ntt[j][u]);
        if (++n == ACC_MAX) { acc_reduce(&acc); n = 0; }
      }
    acc_out(&h[t], &acc);
    invntt(&h[t]);
  }
}

static uint64_t db_seed;
#ifdef LOT_LIB /* lotlib.c: the database is the caller's packed bit array (bit idx = byte idx/8, bit idx%8) */
static const uint8_t *db_ext;
static int db_bit(uint64_t idx) { return (db_ext[idx >> 3] >> (idx & 7)) & 1; }
#else
static int db_bit(uint64_t idx) { return (int)(splitmix(idx ^ db_seed) & 1); }
#endif



/* Opening of one leaf: the children encodings of every node on its path. */
#define MAXT 16
typedef struct {
  uint64_t index;
  poly x[DEPTH][K][W]; /* x[L][j] = encoding of child j of the level-L path node */
  int nb;              /* sparse mode: the neighbouring leaf's bit (for the attack test) */
} opening_t;
static opening_t *targets;
static unsigned n_targets;

static unsigned digit(uint64_t index, unsigned L) {
  uint64_t p = 1;
  for (unsigned i = L + 1; i < DEPTH; i++) p *= K;
  return (unsigned)((index / p) % K);
}

#ifndef SPARSE
/* Digest of the subtree rooted at (level, idx); records openings on the way. */
static poly (*scratch)[K][W]; /* per-level children encodings, coefficient form */
static poly (*scratch_ntt)[K][W];
WE_ONLY static void subtree(poly h[R], unsigned level, uint64_t idx) {
  for (unsigned j = 0; j < K; j++) {
    uint64_t child = idx * K + j;
    if (level == DEPTH - 1) {
      leaf_enc(scratch[level][j], db_bit(child));
    } else {
      poly hc[R];
      subtree(hc, level + 1, child);
      decompose(scratch[level][j], hc);
      pqw_wipe(hc, sizeof hc); /* the child's digest: near the bottom of the tree, a function of a few bits */
    }
    for (unsigned u = 0; u < W; u++) {
      scratch_ntt[level][j][u] = scratch[level][j][u];
      ntt(&scratch_ntt[level][j][u]);
    }
  }
  uint64_t span = 1;
  for (unsigned i = level; i < DEPTH; i++) span *= K;
  for (unsigned t = 0; t < n_targets; t++)
    if (targets[t].index / span == idx)
      memcpy(targets[t].x[level], scratch[level], sizeof(poly) * K * W);
  hash_node(h, scratch_ntt[level]);
}

/* Quick mode of full-tree builds: the real digest of the subtree of the first K^d0 leaves (computed
 * by subtree(), so it records the openings of targets inside it), extended to the root over
 * uniformly random sibling digests shared by all targets. Openings verify exactly as in a full tree. */
WE_ONLY static void partial_tree(poly root[R], unsigned d0) {
  static poly xs[K][W], xs_ntt[K][W];
  poly h[R];
  subtree(h, DEPTH - d0, 0);
  for (int L = (int)(DEPTH - d0) - 1; L >= 0; L--) { /* the path goes through child 0 at every level */
    decompose(xs[0], h);
    for (unsigned j = 1; j < K; j++) {
      poly u[R];
      for (unsigned t = 0; t < R; t++) uniform(&u[t]);
      decompose(xs[j], u);
    }
    for (unsigned j = 0; j < K; j++)
      for (unsigned u = 0; u < W; u++) { xs_ntt[j][u] = xs[j][u]; ntt(&xs_ntt[j][u]); }
    for (unsigned t = 0; t < n_targets; t++) memcpy(targets[t].x[L], xs, sizeof xs);
    hash_node(h, xs_ntt);
  }
  memcpy(root, h, sizeof h);
}
#endif

/* Sparse mode (for depths where the full tree is out of reach): build one root-to-leaf
 * path whose sibling subtrees are replaced by uniformly random digests. The opening
 * relation holds exactly, so correctness, timing and noise are those of a real tree. */
#ifdef SPARSE
/* hleaf != NULL: use it as the on-path leaf digest instead of a commitment (no caller in this release). */
static void sparse_path(poly root[R], opening_t *op, const poly *hleaf) {
  static poly xs_ntt[K][W];
  poly h[R];
  for (int L = DEPTH - 1; L >= 0; L--) {
    unsigned iL = digit(op->index, L);
    for (unsigned j = 0; j < K; j++) {
      if (L == DEPTH - 1 && j == iL && hleaf) {
        decompose(op->x[L][j], hleaf);
      } else if (L == DEPTH - 1) {
        int bit = j == iL ? db_bit(op->index) : (int)(rnd() & 1);
        if (j != iL) op->nb = bit;
        leaf_enc(op->x[L][j], bit);
      } else if (j == iL) {
        decompose(op->x[L][j], h);
      } else {
        poly u[R];
        for (unsigned t = 0; t < R; t++) uniform(&u[t]);
        decompose(op->x[L][j], u);
      }
      for (unsigned u = 0; u < W; u++) {
        xs_ntt[j][u] = op->x[L][j][u];
        ntt(&xs_ntt[j][u]);
      }
    }
    hash_node(h, xs_ntt);
  }
  memcpy(root, h, sizeof h);
  pqw_wipe(h, sizeof h);
}
#endif

/* Check the opening against the path relation of paper def:relation without its spectral bound (which lot_verify
 * adds through spectral_ratio): the linear equations of every level plus ||x_L||_inf <= b/2 + 1 on every block in
 * the opening, coefficients given as canonical representatives (< q). Returns 0 if the opening is in the relation,
 * else the first failing check (VR_*), in this order: beta, index, canonical, infinity norm, equations. The codes
 * VR_SALT_* belong to a mode of the development code that is not part of this release and are never returned here;
 * they keep their numbers so that the codes of VR_EQ and VR_SPECTRAL are those of the measured build. */
enum { VR_OK = 0, VR_BETA, VR_INDEX, VR_CANON, VR_INF, VR_SALT_CANON, VR_SALT_COEF, VR_SALT_NORM, VR_EQ, VR_SPECTRAL };
static poly pqw_sec_vxs[K][W]; /* verify's scratch (file scope: wiped after each call) */
WE_ONLY static int verify_reason(const poly root[R], const opening_t *op, int beta) {
  if (beta != 0 && beta != 1) return VR_BETA;
  uint64_t leaves = 1;
  for (int i = 0; i < DEPTH; i++) leaves *= K;
  if (op->index >= leaves) return VR_INDEX;
  const int64_t bnd = (1 << LOGB) / 2 + 1; /* def:relation: ||x_L||_inf <= b/2 + 1 (the top digit absorbs the carry) */
  int canon = 1, inf = 1;
  for (unsigned L = 0; L < DEPTH; L++) {
    unsigned iL = digit(op->index, L);
    for (unsigned j = 0; j < K; j++) {
      if (SKIP_BLOCK(L, j, iL)) continue; /* the on-path leaf block is not part of the opening */
      for (unsigned u = 0; u < W; u++)
        for (unsigned n = 0; n < N; n++) {
          uint32_t c = op->x[L][j][u].c[n];
          canon &= c < Q;
          inf &= llabs(centre(c)) <= bnd;
        }
    }
  }
  if (!canon) return VR_CANON;
  if (!inf) return VR_INF;
  poly (*xs)[W] = pqw_sec_vxs;
  poly h[R], above[W];
  int rc = VR_OK;
  for (int L = DEPTH - 1; L >= 0 && rc == VR_OK; L--) {
    memcpy(xs, op->x[L], sizeof(poly) * K * W);
    if (L == DEPTH - 1) leaf_enc(xs[digit(op->index, L)], beta);
    for (unsigned j = 0; j < K; j++)
      for (unsigned u = 0; u < W; u++) ntt(&xs[j][u]);
    hash_node(h, xs);
    if (L > 0) {
      decompose(above, h);
      if (memcmp(above, op->x[L - 1][digit(op->index, L - 1)], sizeof above)) rc = VR_EQ;
    }
  }
  if (rc == VR_OK && memcmp(h, root, sizeof h)) rc = VR_EQ;
  pqw_wipe(h, sizeof h);
  pqw_wipe(above, sizeof above);
  pqw_wipe(pqw_sec_vxs, sizeof pqw_sec_vxs);
  return rc;
}
WE_ONLY static int verify(const poly root[R], const opening_t *op, int beta) { return verify_reason(root, op, beta) == VR_OK; }

/* Admissibility: the leakage map e -> sum_i e_i x_i of each level must have spectral norm at most
 * beta_sp = sqrt(tau_adm), one threshold for every level (def:relation, lem:admissible). Negacyclic blocks share the
 * eigenvectors of X^N + 1, so sigma_max^2 = max_j sum_i |x_i(zeta_j)|^2 over the complex primitive 2N-th roots zeta_j.
 * tau_adm = ADM_C * K * W * N * (b^2+2)/12, where ADM_C is params/digits_rig.py's c_ratio for this set (per-digest
 * admissibility failure delta_dig <= 2^-(129 + log2((DEPTH-1) K)), inside the security level; for the worst-case sets
 * the constant of the unconditional bound, so that the check never rejects an honest opening); it must not exceed
 * the threshold that LOG_SIGMA_STAR was sized for. Returns the worst ratio sigma_max / beta_sp over the levels (admissible iff <= 1). */
#ifndef ADM_C
#if defined(PATHWE_NO_MAIN) && !defined(LOT_LIB) && LOGQ == 24 && LOGB == 8 && R == 4 && N == 256
#define ADM_C 11.3615 /* test harnesses that include this file for its primitives (cdt_test.c, rngtest.c) */
#else
#error "semi-honest builds need -DADM_C together with a LOG_SIGMA_STAR sized for it (params/make_tables.py, impl/Makefile)"
#endif
#endif
/* All N values x(zeta^(1-2k)) of a ring element at once: twist by zeta^n, then a radix-2 FFT. */
static void canon_embed(double complex out[N], const poly *x) {
  static double complex tw[N], rt[N / 2];
  static int init = 0;
  if (!init) {
    for (unsigned n = 0; n < N; n++) tw[n] = cexp(I * M_PI * n / N);
    for (unsigned n = 0; n < N / 2; n++) rt[n] = cexp(-2 * I * M_PI * n / N);
    init = 1;
  }
  for (unsigned n = 0; n < N; n++) out[brv8(n)] = centre(x->c[n]) * tw[n]; /* bit-reversed input */
  for (unsigned len = 2; len <= N; len <<= 1)
    for (unsigned start = 0; start < N; start += len)
      for (unsigned j = 0; j < len / 2; j++) {
        double complex a = out[start + j], b = out[start + j + len / 2] * rt[j * (N / len)];
        out[start + j] = a + b;
        out[start + j + len / 2] = a - b;
      }
}

/* Library builds keep it out of line: its frame then lies below the stack burn of both callers (lot_admissible,
 * verify_full); test TI of impl/test_hardening.py checks the calls. */
#ifdef LOT_LIB
__attribute__((noinline))
#endif
static double spectral_ratio(const opening_t *op) {
  const double vw = ((double)(1 << LOGB) * (1 << LOGB) + 2) / 12;
  const double tau_adm = ADM_C * K * W * N * vw;
  double worst = 0;
  /* acc and ev hold sums and embeddings of the opening's levels, the last one a function of the sibling leaf
   * encoding (a database bit): automatic, wiped before return (an earlier version kept acc in static memory) */
  double acc[N];
  double complex ev[N];
  for (unsigned L = 0; L < DEPTH; L++) {
    unsigned iL = digit(op->index, L);
    memset(acc, 0, sizeof acc);
    for (unsigned j = 0; j < K; j++) {
      if (SKIP_BLOCK(L, j, iL)) continue;
      for (unsigned u = 0; u < W; u++) {
        canon_embed(ev, &op->x[L][j][u]);
        for (unsigned e = 0; e < N; e++) acc[e] += creal(ev[e]) * creal(ev[e]) + cimag(ev[e]) * cimag(ev[e]);
      }
    }
    double mx = 0;
    for (unsigned e = 0; e < N; e++) mx = acc[e] > mx ? acc[e] : mx;
    double ratio = sqrt(mx / tau_adm);
    worst = ratio > worst ? ratio : worst;
  }
  pqw_wipe(acc, sizeof acc);
  pqw_wipe(ev, sizeof ev);
  return worst;
}

/* ------------------------------------------------------ witness encryption */


typedef struct {
  uint64_t index;
  uint32_t c[DEPTH][K][W][N]; /* compressed to PC bits; [L][i_L] unused at L = DEPTH-1 */
  uint32_t cstar[2][N];       /* compressed to PSTAR bits; one per OT message */
} ct_t;

static inline uint32_t compress(uint32_t x, int p) {
  return (uint32_t)((((uint64_t)x << p) + Q / 2) / Q) & ((1u << p) - 1);
}
static inline uint32_t decompress(uint32_t y, int p) {
  return (uint32_t)(((uint64_t)y * Q + (1u << (p - 1))) >> p);
}

WE_ONLY static uint64_t ct_bits(void) {
  uint64_t polys = (uint64_t)DEPTH * K * W - W; /* no on-path column at the bottom row */
  return polys * N * PC + 2ull * N * PSTAR;
}

/* Ciphertext body: secrets s_0..s_{D-1} and the compressed c components. Returns, in
 * coefficient form, sr = s_0^T root and st = s_{D-1}^T t with t = A_{i_{D-1}} e_1. */
#define NSEC DEPTH
static poly pqw_sec_s[NSEC][R], pqw_sec_s_ntt[NSEC][R]; /* the sender's LWE secrets (wiped after each send) */
static void enc_body(ct_t *ct, const poly root[R], uint64_t index, poly *sr, poly *st) {
  poly (*s)[R] = pqw_sec_s, (*s_ntt)[R] = pqw_sec_s_ntt;
  acc_t acc;
  poly c, e;
  ct->index = index;
  for (unsigned L = 0; L < NSEC; L++)
    for (unsigned t = 0; t < R; t++) {
      uniform(&s[L][t]); /* uniform secrets, as in the elLWE theorem */
      s_ntt[L][t] = s[L][t];
      ntt(&s_ntt[L][t]);
    }
  const int32_t b = 1 << LOGB;
  for (unsigned L = 0; L < DEPTH; L++) {
    unsigned iL = digit(index, L);
    for (unsigned j = 0; j < K; j++) {
      if (SKIP_BLOCK(L, j, iL)) continue;
      for (unsigned u = 0; u < W; u++) {
        memset(&acc, 0, sizeof acc);
        for (unsigned t = 0; t < R; t++) acc_fma(&acc, &s_ntt[L][t], &A[j][t][u]);
        acc_out(&c, &acc);
        invntt(&c);
        gauss(&e, &cdt_e);
        int64_t g = 1;
        for (unsigned v = 0; v < u % ELL; v++) g *= b;
        for (unsigned n = 0; n < N; n++) {
          int64_t x = (int64_t)c.c[n] + centre(e.c[n]);
          if (j == iL) x -= g * centre(s[L + 1][u / ELL].c[n]); /* - s_{L+1}^T G, column u */
          ct->c[L][j][u][n] = compress(modq(x), PC);
        }
      }
    }
  }
  acc_t a0 = {{0}}, a1 = {{0}};
  for (unsigned t = 0; t < R; t++) {
    poly r = root[t];
    ntt(&r);
    acc_fma(&a0, &s_ntt[0][t], &r);
    acc_fma(&a1, &s_ntt[DEPTH - 1][t], &A[digit(index, DEPTH - 1)][t][0]);
  }
  acc_out(sr, &a0);
  acc_out(st, &a1);
  invntt(sr);
  invntt(st);
  pqw_wipe(&a0, sizeof a0); /* NTT(s_0^T root), NTT(s^T t): they determine both payload phases */
  pqw_wipe(&a1, sizeof a1);
  pqw_wipe(&acc, sizeof acc);
  pqw_wipe(&c, sizeof c);
  pqw_wipe(&e, sizeof e);
  pqw_wipe(pqw_sec_s, sizeof pqw_sec_s);
  pqw_wipe(pqw_sec_s_ntt, sizeof pqw_sec_s_ntt);
}

/* Encrypt mu[beta] under the statement (root, index, beta), for beta = 0, 1:
 * c*_beta = s_0^T root - beta * s_{D-1}^T t + e* + round(q/2) mu_beta. */
static void enc(ct_t *ct, const poly root[R], uint64_t index, const uint8_t mu[2][N]) {
  poly sr, st;
  enc_body(ct, root, index, &sr, &st);
  for (int beta = 0; beta < 2; beta++) {
    poly e;
    gauss(&e, &cdt_star);
    for (unsigned n = 0; n < N; n++) e.c[n] = modq_small((int64_t)centre(e.c[n]) + cdt_sample(&cdt_e)); /* e* = e'' + e' */
    for (unsigned n = 0; n < N; n++) {
      int64_t x = (int64_t)sr.c[n] - beta * (int64_t)st.c[n] + centre(e.c[n]) + (int64_t)mu[beta][n] * ((Q + 1) / 2);
      ct->cstar[beta][n] = compress(modq(x), PSTAR);
    }
    pqw_wipe(&e, sizeof e);
  }
  pqw_wipe(&sr, sizeof sr); /* v_beta = s_0^T root - beta s^T t: with c*_beta it gives both messages */
  pqw_wipe(&st, sizeof st);
}

/* Witness in NTT form, cached by the receiver (it only changes when the db does). */
typedef struct {
  poly x[DEPTH][K][W];
  uint64_t index;
} wit_t;
WE_ONLY static void wit_prepare(wit_t *wt, const opening_t *op) {
  wt->index = op->index;
  memcpy(wt->x, op->x, sizeof wt->x);
  for (unsigned L = 0; L < DEPTH; L++)
    for (unsigned j = 0; j < K; j++)
      for (unsigned u = 0; u < W; u++) ntt(&wt->x[L][j][u]);
}

/* <c, W> over the body, in coefficient form: equals s_0^T root - x s_{D-1}^T t + noise. */
static void body_inner(poly *cw, const ct_t *ct, const wit_t *wt) {
  acc_t acc = {{0}};
  unsigned n = 0;
  for (unsigned L = 0; L < DEPTH; L++) {
    unsigned iL = digit(ct->index, L);
    for (unsigned j = 0; j < K; j++) {
      if (SKIP_BLOCK(L, j, iL)) continue;
      for (unsigned u = 0; u < W; u++) {
        poly c;
        for (unsigned m = 0; m < N; m++) c.c[m] = decompress(ct->c[L][j][u][m], PC);
        ntt(&c);
        acc_fma(&acc, &c, &wt->x[L][j][u]);
        if (++n == ACC_MAX) { acc_reduce(&acc); n = 0; }
      }
    }
  }
  acc_out(cw, &acc);
  invntt(cw);
  pqw_wipe(&acc, sizeof acc); /* NTT of the receiver's phase v */
}

/* Returns the raw phase c*_beta - <c, W> (coefficient form); decode by rounding. */
static void dec_phase(poly *phase, const ct_t *ct, const wit_t *wt, int beta) {
  poly cw;
  body_inner(&cw, ct, wt);
  for (unsigned m = 0; m < N; m++)
    phase->c[m] = modq((int64_t)decompress(ct->cstar[beta][m], PSTAR) - cw.c[m]);
  pqw_wipe(&cw, sizeof cw);
}

static void decode(uint8_t out[N], const poly *phase) {
  for (unsigned m = 0; m < N; m++) {
    uint32_t x = phase->c[m];
    out[m] = (x > Q / 4 && x < Q - Q / 4);
  }
}


#ifdef PQW_B2
/* ---------------------------------------- par_id, seed_crs, domain-separated XOF, sender context */
/* Sender context of the library API (lot_ctx_t of impl/lot.h). The semi-honest mode binds no context: lot_send and
 * lot_recv refuse a non-NULL one. */
typedef struct {
  const uint8_t *sid;
  uint16_t sid_len;
  const uint8_t *snd;
  uint16_t snd_len;
  uint8_t ssid[32];
} lot_ctx_t;

static uint8_t pqw_par_id[32];
static uint8_t pqw_seed_crs[32];
#ifdef LOT_TEST
static int pqw_test_ov_par = 0, pqw_test_ov_crs = 0;
static uint8_t pqw_test_par_id[32], pqw_test_seed_crs[32];
static uint64_t pqw_test_index_xor = 0; /* test hook of the context binding (unused by the semi-honest mode) */
#endif

/* One source for every per-message use of par_id and seed_crs: a LOT_TEST override changes all of them together. */
__attribute__((unused)) static const uint8_t *pqw_eff_par_id(void) {
#ifdef LOT_TEST
  return pqw_test_ov_par ? pqw_test_par_id : pqw_par_id;
#else
  return pqw_par_id;
#endif
}
__attribute__((unused)) static const uint8_t *pqw_eff_seed_crs(void) {
#ifdef LOT_TEST
  return pqw_test_ov_crs ? pqw_test_seed_crs : pqw_seed_crs;
#else
  return pqw_seed_crs;
#endif
}

__attribute__((unused)) static int pqw_ctx_valid(const lot_ctx_t *ctx) {
  if (!ctx) return 0;
  if (ctx->snd_len < 1 || ctx->snd_len > 4096 || !ctx->snd) return 0;
  if (ctx->sid_len > 1024 || (ctx->sid_len > 0 && !ctx->sid)) return 0;
  return 1;
}

static uint64_t bench_ctx_ctr = 0;
__attribute__((unused)) static void bench_next_ctx(lot_ctx_t *ctx, uint8_t ssid[32]) {
  static const uint8_t sid_s[] = "pathwe/bench";
  static const uint8_t snd_s[] = "pathwe/sender";
  memset(ssid, 0, 32);
  uint64_t c = bench_ctx_ctr++;
  for (int b = 0; b < 8; b++) ssid[b] = (uint8_t)(c >> (8 * b));
  ctx->sid = sid_s; ctx->sid_len = sizeof sid_s - 1;
  ctx->snd = snd_s; ctx->snd_len = sizeof snd_s - 1;
  memcpy(ctx->ssid, ssid, 32);
}

/* The canonical parameter string P, hashed into par_id (and, with the deployment label, into seed_crs). Its format is
 * shared with the modes of the development code that are not part of this release: their fields are "-" here.
 * Changing any character changes par_id, seed_crs and every public matrix (impl/kat.txt pins them). */
static size_t pqw_param_string(char *buf, size_t cap) {
  return (size_t)snprintf(buf, cap,
    "ver=PQ-WOMBAT/B2;mode=sh;K=%d;DEPTH=%d;R=%d;LOGQ=%d;Q=%u;LOGB=%d;LOGBT=-;MR=-;RT=-;PC=%d;PSTAR=%d;"
    "NK=-;PADB=-;SIGMA_E=%s;LOG_SIGMA_STAR=%s;ADM_C=%s;SIGMA_R=-;"
    "PTG_BITS=-;EPS_GRID=-;EPS1=-;EPSS=-;CDT_SALT=-",
    K, DEPTH, R, LOGQ, Q, LOGB, PC, PSTAR, PQW_STR(SIGMA_E), PQW_STR(LOG_SIGMA_STAR), PQW_STR(ADM_C));
}

static void pqw_compute_par_id(uint8_t out[32]) {
  static const char tag[] = "PQ-WOMBAT/par/v1";
  char pbuf[PQW_PBUF];
  size_t plen = pqw_param_string(pbuf, sizeof pbuf);
  /* snprintf returns the untruncated length (or a negative value, huge as size_t): never hash past the buffer */
  if (plen >= sizeof pbuf) { fprintf(stderr, "FATAL: parameter string P does not fit in %zu bytes\n", sizeof pbuf); abort(); }
  uint8_t in[sizeof tag + PQW_PBUF];
  memcpy(in, tag, sizeof tag);
  memcpy(in + sizeof tag, pbuf, plen);
  shake_t sh;
  shake128_init(&sh, in, sizeof tag + plen);
  for (int i = 0; i < 32; i++) out[i] = shake128_byte(&sh);
}

static void pqw_compute_seed_crs(uint8_t out[32], const uint8_t par_id[32], const uint8_t *label, uint16_t label_len) {
  static const char tag[] = "PQ-WOMBAT/crs/v1";
  size_t total = sizeof tag + 32 + 2 + (size_t)label_len;
  uint8_t *in = xmalloc(total);
  size_t pos = 0;
  memcpy(in + pos, tag, sizeof tag); pos += sizeof tag;
  memcpy(in + pos, par_id, 32); pos += 32;
  in[pos++] = (uint8_t)(label_len & 0xff);
  in[pos++] = (uint8_t)(label_len >> 8);
  if (label_len) memcpy(in + pos, label, label_len);
  shake_t sh;
  shake128_init(&sh, in, total);
  for (int i = 0; i < 32; i++) out[i] = shake128_byte(&sh);
  free(in);
}

static void pqw_sample_uniform(uint32_t *dst, unsigned count, const uint8_t *in, size_t len) {
  shake_t sh;
  shake128_init(&sh, in, len);
  for (unsigned n = 0; n < count;) {
    uint32_t v = 0;
    for (int byte = 0; byte < (LOGQ + 7) / 8; byte++) v |= (uint32_t)shake128_byte(&sh) << (8 * byte);
    v &= (uint32_t)((1ull << LOGQ) - 1);
    if (v < Q) dst[n++] = v;
  }
}

static void pqw_expand_crs(const uint8_t seed_crs[32]) {
  _Static_assert(K < 256 && W < 65536 && R < 256, "domain separation of the public seed");
  static const char tagA[] = "PQ-WOMBAT/A/v1";
  uint8_t inA[sizeof tagA + 32 + 4];
  memcpy(inA, tagA, sizeof tagA);
  memcpy(inA + sizeof tagA, seed_crs, 32);
  for (unsigned j = 0; j < K; j++)
    for (unsigned t = 0; t < R; t++)
      for (unsigned u = 0; u < W; u++) {
        inA[sizeof tagA + 32] = (uint8_t)j;
        inA[sizeof tagA + 33] = (uint8_t)t;
        inA[sizeof tagA + 34] = (uint8_t)(u & 0xff);
        inA[sizeof tagA + 35] = (uint8_t)(u >> 8);
        pqw_sample_uniform(A[j][t][u].c, N, inA, sizeof inA);
      }
}
#endif /* PQW_B2 */


/* Sum of squared coefficients of an opening (the blocks that multiply body components). */
static double witness_norm2(const opening_t *op) {
  double s2 = 0;
  for (unsigned L = 0; L < DEPTH; L++) {
    unsigned iL = digit(op->index, L);
    for (unsigned j = 0; j < K; j++) {
      if (SKIP_BLOCK(L, j, iL)) continue;
      for (unsigned u = 0; u < W; u++)
        for (unsigned n = 0; n < N; n++) {
          double v = centre(op->x[L][j][u].c[n]);
          s2 += v * v;
        }
    }
  }
  return s2;
}

/* Variance of the compression error: rounding integers to a grid of step q/2^PC; zero when
 * nothing is dropped (PC = LOGQ). */
static double round_var(void) {
  double rq = (double)Q / (1u << PC);
  return PC >= LOGQ ? 0 : (rq * rq + 2) / 12;
}


/* ------------------------------------------------------------------- main */

#ifndef PATHWE_NO_MAIN /* lotlib.c and the test programs include this file for its primitives */
static void print_hex(const uint8_t *p, size_t n) {
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}
static int run_kat_dump(void) {
  char pbuf[PQW_PBUF];
  if (pqw_param_string(pbuf, sizeof pbuf) >= sizeof pbuf) return 1;
  printf("P=%s\n", pbuf);
  printf("par_id="); print_hex(pqw_par_id, 32); printf("\n");
  static const uint8_t lbl_bench[] = "pathwe/bench";
  uint8_t sc_empty[32], sc_bench[32];
  pqw_compute_seed_crs(sc_empty, pqw_par_id, NULL, 0);
  pqw_compute_seed_crs(sc_bench, pqw_par_id, lbl_bench, sizeof lbl_bench - 1);
  printf("seed_crs[empty]="); print_hex(sc_empty, 32); printf("\n");
  printf("seed_crs[bench]="); print_hex(sc_bench, 32); printf("\n");
  printf("A[0][0][0][:8]=");
  for (int i = 0; i < 8; i++) printf(i ? ",%u" : "%u", A[0][0][0].c[i]);
  printf("\n");
  return 0;
}

int main(int argc, char **argv) {
  rng_init();
  ntt_init();
  if (!ntt_selftest()) { fprintf(stderr, "NTT self-test failed\n"); return 1; }
  { /* SHAKE128 known-answer test: SHAKE128("") */
    static const uint8_t kat[8] = {0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d};
    shake_t sh;
    shake128_init(&sh, NULL, 0);
    for (int i = 0; i < 8; i++)
      if (shake128_byte(&sh) != kat[i]) { fprintf(stderr, "SHAKE128 self-test failed\n"); return 1; }
  }
  { /* spectral self-test: FFT embedding agrees with direct evaluation at zeta^(1-2k) */
    poly x;
    double complex ev[N];
    for (unsigned n = 0; n < N; n++) x.c[n] = modq((int64_t)(splitmix(n) % 255) - 127);
    canon_embed(ev, &x);
    for (unsigned k = 0; k < N; k += 37) {
      double complex v = 0;
      for (unsigned n = 0; n < N; n++) v += centre(x.c[n]) * cexp(I * M_PI * (double)n * (1.0 - 2.0 * k) / N);
      if (cabs(v - ev[k]) > 1e-6 * (1 + cabs(v))) { fprintf(stderr, "FFT self-test failed\n"); return 1; }
    }
  }
  cdt_init(&cdt_e, SIGMA_E);
  cdt_init(&cdt_star, exp2(LOG_SIGMA_STAR));
  { /* gadget self-test: G * decompose(h) == h */
    poly h[R], w[W];
    for (unsigned t = 0; t < R; t++)
      for (unsigned n = 0; n < N; n++) h[t].c[n] = n < 2 ? (n ? Q / 2 + 1 : Q / 2) : uniform_coeff();
    decompose(w, h);
    for (unsigned t = 0; t < R; t++)
      for (unsigned n = 0; n < N; n++) {
        int64_t acc = 0, g = 1;
        for (unsigned u = 0; u < ELL; u++, g <<= LOGB) acc += g * centre(w[t * ELL + u].c[n]);
        if (modq(acc) != h[t].c[n]) { fprintf(stderr, "gadget self-test failed\n"); return 1; }
      }
  }
  uint64_t leaves = 1;
  for (int i = 0; i < DEPTH; i++) leaves *= K;

  printf("params: K=%d DEPTH=%d (N=%llu leaves) R=%d d=%d q=%u (2^%.2f) b=2^%d ell=%d sigma_e=%.1f sigma*=2^%.2f PC=%d PSTAR=%d\n",
         K, DEPTH, (unsigned long long)leaves, R, N, Q, log2(Q), LOGB, ELL, SIGMA_E, LOG_SIGMA_STAR, PC, PSTAR);
  printf("ciphertext: %.1f KB (both OT messages)\n", ct_bits() / 8.0 / 1024);

  /* par_id -> seed_crs from the label "pathwe/bench"; domain-separated expansion of the public parameters. */
  static const uint8_t bench_lbl[] = "pathwe/bench";
  pqw_compute_par_id(pqw_par_id);
  pqw_compute_seed_crs(pqw_seed_crs, pqw_par_id, bench_lbl, sizeof bench_lbl - 1);
  double t_setup = now();
  pqw_expand_crs(pqw_seed_crs);
  if (argc > 1 && !strcmp(argv[1], "--kat")) return run_kat_dump();
  printf("expand pp from seed (SHAKE128): %.2f ms; expanded size %.0f KB\n", 1e3 * (now() - t_setup),
         (double)K * R * W * N * LOGQ / 8 / 1024);
  db_seed = rnd();

  n_targets = quick() ? 2 : MAXT;
  targets = xcalloc(MAXT, sizeof *targets);
#ifndef SPARSE
  scratch = xcalloc(DEPTH, sizeof *scratch);
  scratch_ntt = xcalloc(DEPTH, sizeof *scratch_ntt);
#endif
#ifndef SPARSE
  /* quick mode: a real subtree of at most 256 leaves, extended to the root by random siblings */
  unsigned d0 = DEPTH;
  uint64_t sub_leaves = leaves;
  if (quick())
    for (d0 = 0, sub_leaves = 1; d0 < DEPTH && sub_leaves * K <= 256; d0++) sub_leaves *= K;
  for (unsigned t = 0; t < n_targets; t++) targets[t].index = rnd() % sub_leaves;
#else
  for (unsigned t = 0; t < n_targets; t++) targets[t].index = rnd() % leaves;
#endif

  /* --- digest of the whole database (or, in sparse mode, one random path per target) */
  static poly roots[MAXT][R];
#ifdef SPARSE
  for (unsigned t = 0; t < n_targets; t++) sparse_path(roots[t], &targets[t], NULL);
  printf("sparse mode: each target gets its own root over random sibling subtrees\n");
#else
  double t0 = now();
  if (d0 < DEPTH) {
    partial_tree(roots[0], d0);
    printf("quick mode: digest of a %llu-leaf subtree (%.2f s), path extended to the root over random siblings\n",
           (unsigned long long)sub_leaves, now() - t0);
  } else {
    subtree(roots[0], 0, 0);
    double t_digest = now() - t0;
    printf("digest of %llu-bit database: %.2f s (%.2f us per internal node)\n", (unsigned long long)leaves, t_digest,
           1e6 * t_digest / ((leaves - 1) / (K - 1)));
  }
  for (unsigned t = 1; t < n_targets; t++) memcpy(roots[t], roots[0], sizeof roots[0]);
#endif

  /* --- openings verify, and fail for the wrong bit */
  int ok = 1;
  for (unsigned t = 0; t < n_targets; t++) {
    int x = db_bit(targets[t].index);
    ok &= verify(roots[t], &targets[t], x) && !verify(roots[t], &targets[t], 1 - x);
  }
  printf("openings verify (and reject the flipped bit): %s\n", ok ? "yes" : "NO");
  double sr_max = 0, t_spec = now();
  for (unsigned t = 0; t < n_targets; t++) {
    double sr = spectral_ratio(&targets[t]);
    sr_max = sr > sr_max ? sr : sr_max;
  }
  t_spec = (now() - t_spec) / n_targets;
  ok &= sr_max <= 1;
  printf("admissibility: worst sigma_max / bound = %.3f (admissible iff <= 1); check takes %.1f ms per opening\n",
         sr_max, 1e3 * t_spec);

  /* predicted decryption noise per coefficient, from the actual witness norms */
  double se2 = SIGMA_E * SIGMA_E;
  double sumx2 = witness_norm2(&targets[0]);
  ct_t *ct = xmalloc(sizeof *ct);
  wit_t *wt = xmalloc(sizeof *wt);
  const int reps = quick() ? 2 : 25;


  /* --- encryption / decryption, timing and noise */
  uint8_t mu[2][N], out[N];
  double t_enc = 0, t_dec = 0, t_prep = 0, sum2 = 0, maxn = 0, wrong_err = 0;
  uint64_t cnt = 0, fails = 0;
  for (unsigned t = 0; t < n_targets; t++) {
    double tp = now();
    wit_prepare(wt, &targets[t]);
    t_prep += now() - tp;
    int x = db_bit(targets[t].index);
    for (int rep = 0; rep < reps; rep++) {
      for (int bb = 0; bb < 2; bb++)
        for (unsigned n = 0; n < N; n++) mu[bb][n] = rnd() & 1;
      double a = now();
      enc(ct, roots[t], targets[t].index, mu);
      double bt = now();
      poly ph;
      dec_phase(&ph, ct, wt, x);
      decode(out, &ph);
      double c = now();
      t_enc += bt - a;
      t_dec += c - bt;
      for (unsigned n = 0; n < N; n++) {
        double nz = centre(modq((int64_t)ph.c[n] - (int64_t)mu[x][n] * ((Q + 1) / 2)));
        sum2 += nz * nz;
        if (fabs(nz) > maxn) maxn = fabs(nz);
        cnt++;
        fails += out[n] != mu[x][n];
      }
      /* the other message must look random to this receiver */
      dec_phase(&ph, ct, wt, 1 - x);
      decode(out, &ph);
      for (unsigned n = 0; n < N; n++) wrong_err += out[n] != mu[1 - x][n];
    }
  }
  unsigned runs = n_targets * reps;

  /* predicted noise: (sigma_e^2 + rounding var) * sum ||x||^2  +  e* + c* rounding */
  double sstar2 = exp2(2 * LOG_SIGMA_STAR) + se2, rs2 = (double)Q / (1u << PSTAR);
  double pred = sqrt((se2 + round_var()) * sumx2 + sstar2 + (rs2 * rs2 + 2) / 12);

  { /* how much of Enc is error sampling? (same number of Gaussian coefficients as one Enc) */
    uint64_t ncoef = (ct_bits() - 2ull * N * PSTAR) / PC + 2 * N;
    poly e;
    double a0 = now();
    for (int rep = 0; rep < 20; rep++)
      for (uint64_t c = 0; c < ncoef; c += N) gauss(&e, &cdt_e);
    printf("of which Gaussian error sampling: %.3f ms\n", 1e3 * (now() - a0) / 20);
  }
  printf("Enc (both messages): %.3f ms    Dec: %.3f ms    witness NTT (cached): %.3f ms\n",
         1e3 * t_enc / runs, 1e3 * t_dec / runs, 1e3 * t_prep / n_targets);
  printf("noise: empirical std %.0f (2^%.2f), predicted %.0f (2^%.2f); max |noise| %.0f = q/%.1f\n",
         sqrt(sum2 / cnt), log2(sqrt(sum2 / cnt)), pred, log2(pred), maxn, Q / maxn);
  printf("decryption: %llu bit errors in %llu decrypted bits; wrong-message bit error rate %.3f (ideal 0.5)\n",
         (unsigned long long)fails, (unsigned long long)cnt, wrong_err / cnt);
  free(ct); free(wt);
  /* the other message must be unrecoverable: its bit error rate is ~0.5 (std 1/(2 sqrt(cnt))) */
  if (!(ok && fails == 0 && wrong_err / cnt > 0.4)) { fprintf(stderr, "FAILED: a correctness check did not pass\n"); return 1; }
  return 0;
}
#endif /* PATHWE_NO_MAIN */
