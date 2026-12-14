# PQ-WOMBAT: build, test and benchmark the semi-honest witness encryption and laconic OT of the paper.
#
#   make                 benchmark binaries build/pathwe_*, libraries build/liblot_*.so and the test programs
#   make test            smoke test of every benchmark binary (WE_QUICK=1), randomness tests, CDT tables against an
#                        independent decimal computation, known answers (test_kat.py), C API test (test_api.c)
#                        SKIP_LARGE=1 leaves out the two sets whose sampling table needs 2.5 / 5.1 GB at set-up
#   make test-hardening  hardening tests (test_hardening.py: wiping, locks, lengths, lot_verify forgeries, symbols;
#                        Linux, needs nm and objdump); about a minute
#   make asan            the smoke, randomness, CDT and C API tests built with AddressSanitizer and UBSan (build/asan)
#   make bench           full benchmarks of the six sets of paper table tab:bench, rewriting bench/bench_*.txt
#                        (sequential; pin to one idle core for comparable timings, see ../REPRODUCING.md)
#   make clean           remove build/
#
# Overridable: CC, CFLAGS, CFLAGS_ARCH (empty for portable binaries), BUILD, PYTHON, SKIP_LARGE.
# SPDX-License-Identifier: MIT

CC          ?= cc
CFLAGS      ?= -O3 -Wall -Wextra -Werror
# Pin the language standard (the standard of every measured binary); `override` keeps it when CFLAGS is given on the
# command line (the asan target).
override CFLAGS += -std=gnu17
PYTHON      ?= python3
LDLIBS      ?= -lm
BUILD       ?= build

# Native tuning: -mcpu=native on arm64/aarch64, -march=native elsewhere; dropped if the compiler rejects it.
UNAME_M := $(shell uname -m)
UNAME_S := $(shell uname -s)
ifneq ($(filter arm64 aarch64,$(UNAME_M)),)
  ARCH_CANDIDATE := -mcpu=native
else
  ARCH_CANDIDATE := -march=native
endif
ifeq ($(origin CFLAGS_ARCH),undefined)
  CFLAGS_ARCH := $(shell echo 'int main(void){return 0;}' | $(CC) $(ARCH_CANDIDATE) -x c - -o /dev/null >/dev/null 2>&1 && echo $(ARCH_CANDIDATE))
endif
# Barrett reduction on x86 (faster there; used for every measurement); the hardware divider on arm64.
RED := $(if $(filter arm64 aarch64,$(UNAME_M)),,-DUSE_BARRETT)
# shared libraries: .so on Linux, also .so on macOS (loaded by path)
SHARED := -fPIC -shared -fvisibility=hidden
ifeq ($(UNAME_S),Darwin)
  SHARED += -undefined error
endif

# ---------------------------------------------------------------- parameter sets
# Values from params/build_defs.py (output params/build_defs_output.txt). Rows of the paper (docs/PARAMETERS in
# README.md): k2a = compact set, 2^20 leaves, full tree (293 KB); k4a = arity 4 (371 KB); s30a, s50a = compact sets at
# 2^30 and 2^50 leaves on one sparse path (487 KB, 990 KB); wc20a = worst-case spectral bound (463 KB); wq20a =
# worst-case at quantum-128, the main set (488 KB).
PATHWE := k2a k4a s30a s50a wc20a wq20a
DEFS_pathwe_k2a := -DK=2 -DDEPTH=20 -DR=4 -DLOGQ=24 -DLOGB=8 -DSIGMA_E=8.0 -DLOG_SIGMA_STAR=17.94 -DPC=20 -DPSTAR=6 -DADM_C=11.7607
DEFS_pathwe_s30a := -DK=2 -DDEPTH=30 -DSPARSE -DR=4 -DLOGQ=24 -DLOGB=8 -DSIGMA_E=8.0 -DLOG_SIGMA_STAR=17.95 -DPC=22 -DPSTAR=8 -DADM_C=11.7996
DEFS_pathwe_s50a := -DK=2 -DDEPTH=50 -DSPARSE -DR=4 -DLOGQ=26 -DLOGB=8 -DSIGMA_E=16.0 -DLOG_SIGMA_STAR=18.95 -DPC=20 -DPSTAR=4 -DADM_C=8.8377
DEFS_pathwe_k4a := -DK=4 -DDEPTH=10 -DR=4 -DLOGQ=26 -DLOGB=8 -DSIGMA_E=16.0 -DLOG_SIGMA_STAR=19.44 -DPC=19 -DPSTAR=5 -DADM_C=8.7689
DEFS_pathwe_wc20a := -DK=2 -DDEPTH=20 -DSPARSE -DR=5 -DLOGQ=29 -DLOGB=8 -DSIGMA_E=8.0 -DLOG_SIGMA_STAR=21.34 -DPC=19 -DPSTAR=4 -DADM_C=780.03
DEFS_pathwe_wq20a := -DK=2 -DDEPTH=20 -DSPARSE -DR=5 -DLOGQ=28 -DLOGB=8 -DSIGMA_E=16.0 -DLOG_SIGMA_STAR=22.34 -DPC=20 -DPSTAR=6 -DADM_C=780.03
# sets whose payload-noise table needs 2.5 GB (wc20a) and 5.1 GB (wq20a) at set-up
LARGE := wc20a wq20a

# Library sets: the compact set at 2^10, 2^12, 2^16 and 2^20 leaves (full trees; the digest of a 2^20-bit database
# takes about a minute).
LOTLIB := sha10 sha12 sha16 sha20
DEFS_lot_sha10 := -DK=2 -DDEPTH=10 -DR=4 -DLOGQ=24 -DLOGB=8 -DSIGMA_E=8.0 -DLOG_SIGMA_STAR=17.94 -DPC=19 -DPSTAR=5 -DADM_C=11.6919
DEFS_lot_sha12 := -DK=2 -DDEPTH=12 -DR=4 -DLOGQ=24 -DLOGB=8 -DSIGMA_E=8.0 -DLOG_SIGMA_STAR=17.94 -DPC=19 -DPSTAR=6 -DADM_C=11.7104
DEFS_lot_sha16 := -DK=2 -DDEPTH=16 -DR=4 -DLOGQ=24 -DLOGB=8 -DSIGMA_E=8.0 -DLOG_SIGMA_STAR=17.94 -DPC=20 -DPSTAR=5 -DADM_C=11.7389
DEFS_lot_sha20 := -DK=2 -DDEPTH=20 -DR=4 -DLOGQ=24 -DLOGB=8 -DSIGMA_E=8.0 -DLOG_SIGMA_STAR=17.94 -DPC=20 -DPSTAR=6 -DADM_C=11.7607

# benchmark output files (binary:file), the rows of tab:bench
BENCH := pathwe_k2a:bench_k2_d20_r3 pathwe_k4a:bench_k4_d10_r3 pathwe_s30a:bench_sparse_k2_d30_r3 \
         pathwe_s50a:bench_sparse_k2_d50_r3 pathwe_wc20a:bench_wc_sparse_k2_d20_r3 \
         pathwe_wq20a:bench_wcq128_sparse_k2_d20_r3

PROGS  := $(addprefix pathwe_,$(PATHWE))
BINS   := $(addprefix $(BUILD)/,$(PROGS))
LIBS   := $(addprefix $(BUILD)/liblot_,$(addsuffix .so,$(LOTLIB)))
TLIBS  := $(addprefix $(BUILD)/test/liblot_,$(addsuffix .so,$(LOTLIB)))
SMOKE  := $(if $(SKIP_LARGE),$(filter-out $(addprefix pathwe_,$(LARGE)),$(PROGS)),$(PROGS))
TOOLS  := $(BUILD)/rngtest $(BUILD)/cdt_test $(BUILD)/cdt_setup $(BUILD)/test_api $(BUILD)/quickstart

.PHONY: all lotlib lotlib-test test test-smoke test-kat test-api test-quickstart test-cdt test-rng test-hardening asan bench clean
.DELETE_ON_ERROR:

all: $(BINS) $(LIBS) $(TOOLS)

lotlib: $(LIBS)
lotlib-test: $(TLIBS)

$(BUILD) $(BUILD)/test:
	mkdir -p $@

$(BUILD)/pathwe_%: pathwe.c Makefile | $(BUILD)
	$(CC) $(CFLAGS) -ffp-contract=off $(CFLAGS_ARCH) $(RED) $(DEFS_pathwe_$*) -o $@ pathwe.c $(LDLIBS)

$(BUILD)/liblot_%.so: lotlib.c pathwe.c Makefile | $(BUILD)
	$(CC) $(CFLAGS) -ffp-contract=off $(CFLAGS_ARCH) $(SHARED) $(RED) $(DEFS_lot_$*) -o $@ lotlib.c $(LDLIBS)

# LOT_TEST builds: the same sources with the test hooks (lot_test_*); used by test_kat.py and test_hardening.py only.
$(BUILD)/test/liblot_%.so: lotlib.c pathwe.c Makefile | $(BUILD)/test
	$(CC) $(CFLAGS) -ffp-contract=off $(CFLAGS_ARCH) $(SHARED) $(RED) $(DEFS_lot_$*) -DLOT_TEST -o $@ lotlib.c $(LDLIBS)

# C API test, compiled against lot.h and linked with the library object of the sha10 set; lot_h_check.c checks the
# prototypes and struct layouts of lot.h against lotlib.c at compile time.
$(BUILD)/lotlib_sha10.o: lotlib.c pathwe.c Makefile | $(BUILD)
	$(CC) $(CFLAGS) -ffp-contract=off $(CFLAGS_ARCH) $(RED) $(DEFS_lot_sha10) -c -o $@ lotlib.c
$(BUILD)/test_api: test_api.c lot.h $(BUILD)/lotlib_sha10.o Makefile | $(BUILD)
	$(CC) $(CFLAGS) $(CFLAGS_ARCH) -o $@ test_api.c $(BUILD)/lotlib_sha10.o -lpthread $(LDLIBS)
$(BUILD)/lot_h_check.o: lot_h_check.c lot.h lotlib.c pathwe.c Makefile | $(BUILD)
	$(CC) $(CFLAGS) $(DEFS_lot_sha10) -c -o $@ lot_h_check.c

$(BUILD)/quickstart: ../examples/quickstart.c lot.h $(BUILD)/lotlib_sha10.o Makefile | $(BUILD)
	$(CC) $(CFLAGS) $(CFLAGS_ARCH) -I. -o $@ ../examples/quickstart.c $(BUILD)/lotlib_sha10.o -lpthread $(LDLIBS)

$(BUILD)/rngtest: rngtest.c pathwe.c Makefile | $(BUILD)
	$(CC) $(CFLAGS) -Wno-unused-function $(CFLAGS_ARCH) -o $@ rngtest.c $(LDLIBS)
$(BUILD)/cdt_test: cdt_test.c pathwe.c Makefile | $(BUILD)
	$(CC) $(CFLAGS) -Wno-unused-function $(CFLAGS_ARCH) -o $@ cdt_test.c $(LDLIBS)
$(BUILD)/cdt_setup: cdt_setup.c pathwe.c Makefile | $(BUILD)
	$(CC) $(CFLAGS) -Wno-unused-function $(CFLAGS_ARCH) -o $@ cdt_setup.c $(LDLIBS)

# ---------------------------------------------------------------- tests
test: test-smoke test-rng test-cdt test-api test-quickstart test-kat
	@echo "make test: all tests passed ($(BUILD); smoke tests: $(words $(SMOKE)) of $(words $(PROGS)) benchmark binaries)"

test-smoke: $(addprefix test-,$(SMOKE))

# One configuration in quick mode; the program's exit status is the verdict (non-zero iff a correctness check failed).
test-pathwe_%: $(BUILD)/pathwe_%
	@log=$(BUILD)/pathwe_$*.test.log; t0=$$(date +%s); \
	if WE_QUICK=1 $(TEST_WRAPPER) $< > $$log 2>&1; then echo "PASS pathwe_$* ($$(( $$(date +%s) - t0 )) s)"; \
	else echo "FAIL pathwe_$* (exit status $$?), log $$log:"; cat $$log; exit 1; fi

test-rng: $(BUILD)/rngtest
	@if $(TEST_WRAPPER) $(BUILD)/rngtest > $(BUILD)/rngtest.log 2>&1; then echo "PASS randomness tests"; \
	else echo "FAIL randomness tests:"; cat $(BUILD)/rngtest.log; exit 1; fi

# 191-bit CDT tables of the error widths (sigma_e 8 and 16, and the widths 3.77 and 7.54 of the MLWE error chi*)
test-cdt: $(BUILD)/cdt_test
	@if $(PYTHON) cdt_ref.py $(BUILD)/cdt_test 1 3.77 7.54 8 16 > $(BUILD)/cdt.test.log 2>&1; then echo "PASS cdt tables"; \
	else echo "FAIL cdt tables:"; cat $(BUILD)/cdt.test.log; exit 1; fi

test-api: $(BUILD)/test_api $(BUILD)/lot_h_check.o
	@if $(TEST_WRAPPER) $(BUILD)/test_api > $(BUILD)/test_api.log 2>&1; then echo "PASS C API ($$(grep -c '^ok' $(BUILD)/test_api.log) checks)"; \
	else echo "FAIL C API:"; cat $(BUILD)/test_api.log; exit 1; fi

test-quickstart: $(BUILD)/quickstart
	@$(TEST_WRAPPER) $(BUILD)/quickstart && echo "PASS examples/quickstart.c"

test-kat: $(BINS) $(LIBS) $(TLIBS)
	@BUILD_DIR=$(abspath $(BUILD)) $(PYTHON) test_kat.py $(if $(SKIP_LARGE),--skip-large)

test-hardening: $(LIBS) $(TLIBS) $(BUILD)/rngtest
	@BUILD_DIR=$(abspath $(BUILD)) $(PYTHON) test_hardening.py

# ASan + UBSan: separate build directory, every sanitizer report is fatal. The generic target (CFLAGS_ARCH empty):
# gcc's AddressSanitizer has crashed on the 64-byte AVX-512 accesses that -march=native emits on AVX-512 hosts.
SAN_FLAGS := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
asan:
	$(MAKE) BUILD=build/asan CFLAGS="$(SAN_FLAGS) -Wall -Wextra -Werror" CFLAGS_ARCH= SKIP_LARGE=1 \
	  TEST_WRAPPER="env ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1" \
	  test-smoke test-rng test-cdt test-api test-quickstart
	@echo "make asan: smoke, randomness, CDT and C API tests passed under ASan/UBSan (build/asan)"

# ---------------------------------------------------------------- benchmarks
# Strictly sequential (timings), regardless of -j; stops at the first failing configuration. Writes bench/*.txt.
bench: $(BINS)
	@mkdir -p bench; set -e; for b in $(BENCH); do \
	  echo "running $${b%%:*} > bench/$${b#*:}.txt"; \
	  $(BENCH_WRAPPER) $(BUILD)/$${b%%:*} > bench/$${b#*:}.txt; \
	done; echo ALL_DONE

clean:
	rm -rf build $(BUILD)
