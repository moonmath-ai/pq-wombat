/* Randomness tests for pathwe.c (run by `make test`).
 *   1. Fork safety: two children forked mid-buffer, and the parent after the fork, must draw
 *      different words (an earlier version of the generator failed this: all three drew identical words).
 *   2. Consumed buffer words are zeroed.
 *   3. Successive refills differ (a refill that repeated its key would repeat its output).
 *   4. A forked child holds neither the parent's next key (cc_key) nor its unconsumed buffer (rbuf) before its first
 *      draw (an earlier version kept both).
 * rng_init() also runs the ChaCha20 and fast-key-erasure known-answer tests on the ChaCha20 path.
 * Exit status 0 iff every test passes. */
#define PATHWE_NO_MAIN
#include "pathwe.c"
#include <sys/wait.h>

#define NW 64
static int child_draw(uint64_t out[NW]) {
  int fd[2];
  if (pipe(fd)) { perror("pipe"); return -1; }
  pid_t pid = fork();
  if (pid < 0) { perror("fork"); return -1; }
  if (pid == 0) {
    uint64_t v[NW];
    for (int i = 0; i < NW; i++) v[i] = rnd();
    ssize_t w = write(fd[1], v, sizeof v);
    _exit(w == (ssize_t)sizeof v ? 0 : 1);
  }
  close(fd[1]);
  size_t got = 0;
  while (got < sizeof(uint64_t) * NW) {
    ssize_t r = read(fd[0], (char *)out + got, sizeof(uint64_t) * NW - got);
    if (r <= 0) break;
    got += (size_t)r;
  }
  close(fd[0]);
  int st;
  waitpid(pid, &st, 0);
  return got == sizeof(uint64_t) * NW && WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : -1;
}

/* Test 4: in a child, before any draw, report whether cc_key and rbuf are all zero. */
static int child_wiped(int *key_zero, int *buf_zero) {
  int fd[2];
  if (pipe(fd)) { perror("pipe"); return -1; }
  pid_t pid = fork();
  if (pid < 0) { perror("fork"); return -1; }
  if (pid == 0) {
    unsigned char r[2] = {1, 1};
#ifdef RNG_CHACHA20
    for (int i = 0; i < 8; i++) r[0] &= cc_key[i] == 0;
#endif
    for (int i = 0; i < 8192; i++) r[1] &= rbuf[i] == 0;
    ssize_t w = write(fd[1], r, 2);
    _exit(w == 2 ? 0 : 1);
  }
  close(fd[1]);
  unsigned char r[2];
  ssize_t got = read(fd[0], r, 2);
  close(fd[0]);
  int st;
  waitpid(pid, &st, 0);
  if (got != 2 || !WIFEXITED(st) || WEXITSTATUS(st)) return -1;
  *key_zero = r[0];
  *buf_zero = r[1];
  return 0;
}

int main(void) {
  int fail = 0;
  rng_init();
  for (int i = 0; i < 100; i++) (void)rnd(); /* mid-buffer, as a server that has already sent */
  uint64_t a[NW], b[NW], p[NW];
  if (child_draw(a) || child_draw(b)) { fprintf(stderr, "FAIL: child did not report\n"); return 1; }
  for (int i = 0; i < NW; i++) p[i] = rnd();
  int ab = !memcmp(a, b, sizeof a), ap = !memcmp(a, p, sizeof a), bp = !memcmp(b, p, sizeof b);
  printf("fork: child A vs child B %s, child A vs parent %s, child B vs parent %s\n",
         ab ? "IDENTICAL" : "differ", ap ? "IDENTICAL" : "differ", bp ? "IDENTICAL" : "differ");
  fail |= ab | ap | bp;

  (void)rnd();
  int zeroed = rbuf[rpos - 1] == 0;
  printf("consumed word zeroed: %s\n", zeroed ? "yes" : "NO");
  fail |= !zeroed;

  uint64_t first[8], second[8];
  while (rpos != 8192) (void)rnd();
  for (int i = 0; i < 8; i++) first[i] = rnd();
  while (rpos != 8192) (void)rnd();
  for (int i = 0; i < 8; i++) second[i] = rnd();
  int rep = !memcmp(first, second, sizeof first);
  printf("successive refills: %s\n", rep ? "IDENTICAL" : "differ");
  fail |= rep;

  { /* 4: the parent has drawn mid-buffer, so both its key and its buffer are non-zero here */
    (void)rnd();
    int kz = 0, bz = 0;
    if (child_wiped(&kz, &bz)) { fprintf(stderr, "FAIL: child did not report\n"); return 1; }
#ifdef RNG_CHACHA20
    printf("fork child before its first draw: parent's key %s, parent's buffer %s\n", kz ? "wiped" : "PRESENT",
           bz ? "wiped" : "PRESENT");
    fail |= !kz | !bz;
#else
    printf("fork child before its first draw (AES-CTR path, no key in memory to wipe): buffer %s\n", bz ? "wiped" : "PRESENT");
    fail |= !bz;
#endif
  }

  printf(fail ? "FAIL\n" : "all randomness tests passed\n");
  return fail;
}
