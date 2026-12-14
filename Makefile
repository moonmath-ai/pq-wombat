# PQ-WOMBAT: top-level targets. The implementation lives in impl/ (see impl/Makefile), the parameter scripts in
# params/, the Python binding in python/.
#
#   make                 build every benchmark binary, library and test program (impl/build/)
#   make test            C tests (smoke, randomness, CDT tables, C API, known answers), Python binding tests,
#                        parameter regression tests, and the check that the logs give docs/paper_numbers.txt
#   make test-hardening  hardening tests (Linux; about a minute)
#   make asan            C tests under AddressSanitizer and UndefinedBehaviorSanitizer
#   make bench           benchmarks of paper table tab:bench (rewrites impl/bench/; see REPRODUCING.md)
#   make reproduce-params  regenerate the parameter outputs and compare them with the committed ones (about 15 min)
#   make clean
#
# Variables passed through: CC, CFLAGS, CFLAGS_ARCH, PYTHON, SKIP_LARGE=1 (leave out the two sets whose sampling
# table needs 2.5 and 5.1 GB at set-up). SPDX-License-Identifier: MIT
PYTHON ?= python3
export PYTHON

.PHONY: all test test-c test-python test-params check-numbers test-hardening asan bench reproduce-params clean

all:
	$(MAKE) -C impl all lotlib-test

test: test-c test-python test-params check-numbers
	@echo "make test: all tests passed"

test-c:
	$(MAKE) -C impl test

test-python: all
	$(PYTHON) -m unittest discover -s python -v

test-params:
	cd params && $(PYTHON) -B -m unittest test_params
	cd params && $(PYTHON) -B tab_adm.py | diff tab_adm_output.txt - && $(PYTHON) -B cdt_memory.py | diff cdt_memory_output.txt -
	cd impl && $(PYTHON) kat_ref.py | diff kat.txt -
	@echo "PASS tab:adm, the CDT memory model and the known answers regenerate their committed outputs"

check-numbers:
	$(PYTHON) tools/paper_numbers.py | diff -u docs/paper_numbers.txt - && echo "PASS paper numbers: the logs give docs/paper_numbers.txt"

test-hardening:
	$(MAKE) -C impl test-hardening

asan:
	$(MAKE) -C impl asan

bench:
	$(MAKE) -C impl bench

# Regenerates the deterministic model outputs into params/regen/ and compares them with the committed files.
reproduce-params:
	mkdir -p params/regen
	cd params && $(PYTHON) -B make_tables.py --jobs 8 --cache regen/mt_cache > regen/paper_tables.txt && diff paper_tables.txt regen/paper_tables.txt
	cd params && $(PYTHON) -B build_defs.py > regen/build_defs_output.txt && diff build_defs_output.txt regen/build_defs_output.txt
	cd params && $(PYTHON) -B dual_tradeoff.py > regen/dual_tradeoff_output.txt && diff dual_tradeoff_output.txt regen/dual_tradeoff_output.txt
	cd params && $(PYTHON) -B lsw25_sampling.py > regen/lsw25_sampling_output.txt && diff lsw25_sampling_output.txt regen/lsw25_sampling_output.txt
	cd params && $(PYTHON) -B cdt_memory.py > regen/cdt_memory_output.txt && diff cdt_memory_output.txt regen/cdt_memory_output.txt
	cd params && $(PYTHON) -B hardening_ab_described.py | diff hardening_ab_described_output.txt -
	cd impl && $(PYTHON) kat_ref.py | diff kat.txt -
	@echo "reproduce-params: every regenerated output equals the committed one"

clean:
	$(MAKE) -C impl clean
	rm -rf params/regen
