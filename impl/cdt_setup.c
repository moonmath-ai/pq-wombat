/* One-time cost of the CDT tables: builds the 191-bit table (default) or the 255-bit table (--wide, used by no
 * configuration of this release) for each sigma on the command line and prints the entry count, the table bytes and
 * the wall-clock set-up time. Peak memory is measured from outside, with /usr/bin/time -v (impl/measure_cdt_setup.sh).
 * It times exactly the cdt_init of pathwe.c that every pathwe/lotlib configuration runs once at start-up. */
#define PATHWE_NO_MAIN
#include "pathwe.c"

int main(int argc, char **argv) {
  int wide = 0, start = 1;
  if (argc > 1 && !strcmp(argv[1], "--wide")) { wide = 1; start = 2; }
  for (int a = start; a < argc; a++) {
    double sigma = strtod(argv[a], NULL);
    double t0 = now();
    uint32_t n;
    uint64_t chk;
    if (!wide) {
      cdt_t c;
      cdt_init(&c, sigma);
      n = c.n; chk = c.hi[n / 2] ^ c.mid[n / 3] ^ c.lo[n / 5];
      free(c.hi); free(c.mid); free(c.lo);
    } else {
      cdtw_t c;
      cdtw_init(&c, sigma);
      n = c.n; chk = c.w3[n / 2] ^ c.w2[n / 3] ^ c.w0[n / 5];
      free(c.w3); free(c.w2); free(c.w1); free(c.w0);
    }
    double dt = now() - t0;
    printf("%s sigma %.6g n %u table_bytes %llu setup_s %.3f chk %016llx\n", wide ? "wide255" : "cdt191", sigma, n,
           (unsigned long long)n * (wide ? 32ull : 24ull), dt, (unsigned long long)chk);
    fflush(stdout);
  }
  return 0;
}
