/* Prints the 191-bit (default) or 255-bit (--wide) CDT entries for the sigmas on the command line (checked by
 * cdt_ref.py; `make test` checks the 191-bit tables of every configuration). The 255-bit table is used by no
 * configuration of this release (see pathwe.c, cdtw_init). */
#define PATHWE_NO_MAIN
#include "pathwe.c"
int main(int argc, char **argv) {
  int wide = 0, start = 1;
  if (argc > 1 && !strcmp(argv[1], "--wide")) { wide = 1; start = 2; }
  for (int a = start; a < argc; a++) {
    double sigma = strtod(argv[a], NULL);
    if (!wide) {
      cdt_t c;
      cdt_init(&c, sigma);
      printf("sigma %s n %u\n", argv[a], c.n);
      for (uint32_t i = 0; i < c.n; i++)
        printf("%u %016llx%016llx%016llx\n", i, (unsigned long long)c.hi[i],
               (unsigned long long)c.mid[i], (unsigned long long)c.lo[i]);
      free(c.hi); free(c.mid); free(c.lo);
    } else {
      cdtw_t c;
      cdtw_init(&c, sigma);
      printf("sigma %s n %u\n", argv[a], c.n);
      for (uint32_t i = 0; i < c.n; i++)
        printf("%u %016llx%016llx%016llx%016llx\n", i, (unsigned long long)c.w3[i],
               (unsigned long long)c.w2[i], (unsigned long long)c.w1[i], (unsigned long long)c.w0[i]);
      free(c.w3); free(c.w2); free(c.w1); free(c.w0);
    }
  }
  return 0;
}
