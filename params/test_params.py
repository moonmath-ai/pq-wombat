#!/usr/bin/env python3
"""Regression tests for the parameter scripts (standard library only).

Run from the repository root:   python3 -m unittest params/test_params.py
or from params/:                python3 -m unittest test_params

Each test pins a number quoted in the paper; see README.md for the mapping.
"""
import importlib.util
import io
import itertools
import math
import os
import random
import re
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True  # keep params/ free of __pycache__

# Under `python3 -m unittest params/test_params.py` (from the repo root) the name `params` is
# bound to this directory as a namespace package; rebind it to params.py so that the scripts'
# own `import params` resolves to the estimator module.
if not hasattr(sys.modules.get("params"), "search"):
    _spec = importlib.util.spec_from_file_location("params", os.path.join(HERE, "params.py"))
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules["params"] = _mod
    _spec.loader.exec_module(_mod)

import digits_rig  # noqa: E402
import make_tables  # noqa: E402
import params  # noqa: E402


def run_main(module, *argv):
    """Run module.main() with the given command line and return its stdout."""
    buf = io.StringIO()
    with mock.patch.object(sys, "argv", [module.__name__ + ".py", *argv]), redirect_stdout(buf):
        module.main()
    return buf.getvalue()


class TestHardness(unittest.TestCase):
    def test_main_set_mlwe(self):
        # elLWE main set: n = 4*256, log q = 24, chi* std, m = 24*256 samples -> 137 bits (table tab:main)
        sig = 8.0 / (8 + 1) ** 0.5 * (2 * 2 ** 0.5) / 2
        self.assertEqual(round(params.mlwe_bits(1024, 24, sig, 3 * 1024)), 137)


class TestParams(unittest.TestCase):
    def test_proven_main_set_n20(self):
        # recommended (elLWE) set at N = 2^20 with the admissibility threshold of lem:admissible (delta_dig <= 2^-128):
        # r = 4, log q = 24, p = (20, 6), 292.88 KB, sigma* = 2^17.914 (impl/Makefile: LOG_SIGMA_STAR=17.92); p* = 6
        # since correctness bounds ||W||^2 by lem:norm (2026-12-06), p* = 5 before.
        # The central-limit threshold of before 2026-12-03 gave p = (20, 4), 292.75 KB, sigma* = 2^17.70.
        x = params.search(("plain", 2, 256, None, 256, 8.0, "elwe"), make_tables.A(logN=20))
        self.assertEqual((x["r"], x["logq"], x["p"], x["p_star"]), (4, 24, 20, 6))
        self.assertAlmostEqual(x["ct_kb"], 292.875, places=3)
        # admissibility inside the level: delta_dig <= 2^-(129 + log2 38) = 2^-134.25 gives sigma* = 2^17.939
        # (impl/Makefile pathwe_k2a: LOG_SIGMA_STAR=17.94, ADM_C=11.7607); 2^17.914 at delta_dig <= 2^-128 (pathwe_k2)
        self.assertAlmostEqual(x["log_sig_star"], 17.939, places=3)
        self.assertEqual(round(x["lwe"]), 137)
        a = make_tables.A(logN=20)
        a.adm_bits = 128.0
        y = params.search(("plain", 2, 256, None, 256, 8.0, "elwe"), a)
        self.assertAlmostEqual(y["log_sig_star"], 17.914, places=3)
        self.assertAlmostEqual(digits_rig.c_ratio(24, 8, 4, 256, 2, 129 + math.log2(38)), 11.7607, delta=1e-4)

    def test_clt_model_reproduces_published_set(self):
        a = make_tables.A(logN=20)
        a.adm_model = "clt"
        x = params.search(("plain", 2, 256, None, 256, 8.0, "elwe"), a)
        self.assertEqual((x["p"], x["p_star"]), (20, 4))
        self.assertAlmostEqual(x["ct_kb"], 292.75, places=2)

    def test_new_sets(self):
        # tab:main rows 2^30 and 2^40 and the arity-4 row of tab:variants under the 2^-128 threshold; since the convention of sec:params
        # (128 + log2 D per instance) the 2^40 and arity-4 sets use log q = 26 (log q = 27 gives 128 bits)
        for cfg, r, logq, logN, kb in ((("plain", 2, 256, None, 256, 8.0, "elwe"), 4, 24, 30, 487.0),
                                       (("plain", 2, 256, None, 256, 16.0, "elwe"), 4, 26, 40, 790),
                                       (("plain", 4, 256, None, 256, 16.0, "elwe"), 4, 26, 20, 371)):
            with self.subTest(logN=logN, k=cfg[1]):
                x = params.evaluate(cfg, r, logq, make_tables.A(logN=logN))
                self.assertEqual(round(x["ct_kb"]), round(kb))

    def test_main_table_line_matches_committed_output(self):
        x = make_tables.best("elwe", make_tables.A(logN=20), sig=(8.0,), bs=(256,), ds=(256,))
        buf = io.StringIO()
        with redirect_stdout(buf):
            make_tables.show("elwe logN=20", x)
        with open(os.path.join(HERE, "paper_tables.txt")) as f:
            self.assertIn(buf.getvalue().strip(), [line.strip() for line in f])


class TestDigitsRig(unittest.TestCase):
    def test_ideal_case_is_central_limit_estimate(self):
        # with o_u = 0, Gamma_q = 1 and V_u = V the bound of lem:slot-mgf is the chi-squared MGF behind c_spec
        for logq, D, w in ((24, 20, 12), (27, 50, 16)):
            c = digits_rig.c_ratio(logq, 8, 4, 256, 2, 80 + math.log2(D), ideal=True)
            self.assertAlmostEqual(c, params.c_spec(w, 256, D, 80), places=6)

    def test_main_set_constants(self):
        m = digits_rig.digit_model(24, 8, 256)
        self.assertEqual((m["q"], m["ell"], m["n_top"]), (2 ** 24 - 7167, 3, 256))
        self.assertAlmostEqual(m["Gamma_q"] - 1, 4.274e-4, places=6)
        self.assertAlmostEqual(m["o_top"], 0.00196, places=5)
        m = digits_rig.digit_model(27, 8, 256)
        self.assertEqual((m["q"], m["ell"], m["n_top"]), (2 ** 27 - 2047, 4, 8))

    def test_thresholds(self):
        # tab:adm: C = tau_adm / (M d V) for delta_dig <= 2^-128, and delta_dig at the central-limit threshold
        self.assertAlmostEqual(digits_rig.c_ratio(24, 8, 4, 256, 2, 128), 11.3615, places=3)
        self.assertAlmostEqual(digits_rig.c_ratio(27, 8, 4, 256, 2, 128), 8.4712, places=3)
        self.assertAlmostEqual(digits_rig.c_ratio(24, 8, 4, 256, 4, 128), 11.3615, places=3)
        tau_clt = params.c_spec(12, 256, 20, 80) * 24 * 256 * (256 ** 2 + 2) / 12
        self.assertAlmostEqual(digits_rig.log2_delta_dig(24, 8, 4, 256, 2, tau_clt), -82.5, places=1)

    @staticmethod
    def _digits(x, b, ell):
        out = []
        for u in range(ell):
            dg = x % b
            if dg >= b // 2:
                dg -= b
            if u == ell - 1:
                dg = x
            out.append(dg)
            x = (x - dg) // b
        return out

    def test_digit_vector_lemma_by_enumeration(self):
        # lem:digit-vector on small moduli: the closed form of o_top, and the MGF bound at random points
        rng = random.Random(1)
        for b, ell, q in ((4, 3, 53), (8, 2, 61), (16, 3, 4093), (4, 4, 251)):
            B = b ** (ell - 1)
            xs = range(-(q - 1) // 2, (q - 1) // 2 + 1)
            dg = [self._digits(x, b, ell) for x in xs]
            tops = {}
            for v in dg:
                tops.setdefault(sum(v[u] * b ** u for u in range(ell - 1)), []).append(v[-1])
            mid = [(min(t) + max(t)) / 2 for t in tops.values()]
            o_top = (B - 1) / (2 * (b - 1) * B)
            self.assertEqual(len(tops), B)
            self.assertAlmostEqual(sum(mid) / B, o_top, places=12)
            n_top = (q - 1) // B + 1
            gamma, vc, vtop = n_top * B / q, (b * b - 1) / 12, (n_top ** 2 - 1) / 12
            o = [-0.5] * (ell - 1) + [o_top]
            for _ in range(200):
                f = [rng.gauss(0, 3 / b) for _ in range(ell)]
                xi = 10 ** rng.uniform(-3, 1)
                lhs = sum(math.exp(sum(f[u] * (v[u] - o[u]) for u in range(ell))) for v in dg) / q
                prox = [(1 + xi) * vc] * (ell - 1) + [vtop + (1 + 1 / xi) / 4]
                rhs = gamma * math.exp(0.5 * sum(prox[u] * f[u] ** 2 for u in range(ell)))
                self.assertLessEqual(lhs, rhs * (1 + 1e-12))


class TestNorm(unittest.TestCase):
    def test_norm_lemma_by_enumeration(self):
        # lem:norm: E exp(theta sum_u dg_u^2) for a uniform coefficient is at most Gamma'_q M_b^(ell-1) M_T
        rng = random.Random(2)
        for b, ell, q in ((4, 3, 53), (8, 2, 61), (16, 3, 4093), (4, 4, 251)):
            B = b ** (ell - 1)
            dg = [TestDigitsRig._digits(x, b, ell) for x in range(-(q - 1) // 2, (q - 1) // 2 + 1)]
            tops = sorted({v[-1] for v in dg})
            self.assertEqual(tops, list(range(tops[0], tops[-1] + 1)))
            gam = len(tops) * B / q
            for _ in range(50):
                th = rng.uniform(0, 3) / (ell * (b / 2 + 1) ** 2)
                lhs = sum(math.exp(th * sum(x * x for x in v)) for v in dg) / q
                mb = sum(math.exp(th * z * z) for z in range(-(b // 2), b // 2)) / b
                mt = sum(math.exp(th * z * z) for z in tops) / len(tops)
                self.assertLessEqual(lhs, gam * mb ** (ell - 1) * mt * (1 + 1e-12))

    def test_norm_threshold(self):
        # sec:prelims "Norm": tau_norm for 2^-90 / (k(D-1)) per digest, relative to the idealised mean w d V
        self.assertAlmostEqual(digits_rig.norm_eps(24, 8, 4, 256, 90 + math.log2(38)), 0.199, places=3)
        self.assertAlmostEqual(digits_rig.norm_eps(27, 8, 4, 256, 90 + math.log2(98)), -0.008, places=3)


class TestLSW25Condition2(unittest.TestCase):
    """params.py asserts LSW25 Thm 3 Condition 2 for every candidate set;
    the search's c_f satisfies it, and a c_f perturbed to 0.75 of it (below the slack of the stronger condition and of s_eta > eta) must fail."""

    def test_condition2_holds_for_search_cf_and_fails_when_perturbed(self):
        import params
        ce = 2 * math.sqrt(2)
        for sigma_chi in (8.0, 16.0):
            sigma0 = sigma_chi / math.sqrt(ce ** 2 + 1)
            for beta_lk in (28100.0, 2.0 ** 20, 50.0):  # the 293 KB set has beta_lk ~ 2^14.8
                cf = beta_lk * math.sqrt((ce ** 2 + 1) * (ce ** 2 + 2)) / ce  # the search's c_f (params.py)
                self.assertGreaterEqual(min(params.lsw25_condition2(beta_lk, sigma0, cf, ce)), 0)
                lo, hi = 0.0, cf  # the least c_f meeting Condition 2, by bisection
                for _ in range(200):
                    mid = (lo + hi) / 2
                    lo, hi = (lo, mid) if params.lsw25_condition2(beta_lk, sigma0, mid, ce)[1] >= 0 else (mid, hi)
                self.assertLess(params.lsw25_condition2(beta_lk, sigma0, 0.99 * hi, ce)[1], 0)  # negative control

    def test_paper_sets_meet_condition2(self):
        # every committed set was emitted by params.evaluate, which asserts the condition; the committed table is
        # reproduced by test_main_table_line_matches_committed_output and by make_tables.py (byte-identical)
        import params
        self.assertTrue(callable(params.lsw25_condition2))
        with open(os.path.join(HERE, "params.py")) as f:
            src = f.read()
        self.assertIn('assert min(lsw25_condition2(beta_eff, sigma0, t_el, S_EL)) >= -1e-12', src)


class TestConvention(unittest.TestCase):
    """Convention of sec:params: every instance of every set meets 129 + log2 h, with h the loss of its
    own theorem and one bit for a doubling of the running time by the reductions, so that the computational terms give
    kappa = -log2(2 h 2^-lambda) >= 128 (statistical terms are absolute and converted separately, sec:prelims)."""

    @staticmethod
    def kappa(lam, h):
        return -math.log2(2 * h * 2.0 ** -lam)

    def test_paper_tables(self):
        import make_tables
        with open(os.path.join(HERE, "paper_tables.txt")) as f:
            lines = [ln for ln in f if ln.strip()]
        self.assertEqual(len(lines), 28)  # the rows of paper_tables.txt (make_tables.scenarios)
        for ln in lines:
            tag = ln.split(" k=")[0].strip()
            kv = dict(re.findall(r"(\w+)=(\S+)", ln[len(tag):]))
            D, lam = int(kv["D"]), float(kv["lwe_exact"])
            with self.subTest(tag=tag):
                if "q128" in tag:  # quantum-128: 0.247 beta >= 129 + log2 D, i.e. the classical target q128_lam(D)
                    self.assertGreaterEqual(lam, make_tables.q128_lam(D))
                    self.assertAlmostEqual(float(kv["target"]), make_tables.q128_lam(D), delta=0.006)
                    continue
                self.assertGreaterEqual(lam, 129 + math.log2(D))
                self.assertAlmostEqual(float(kv["target"]), 129 + math.log2(D), delta=0.006)
                # the computational part; the kappa_s = 40 flooding rows (statistical term 2^-40) have further
                # terms outside kappa (sec:params), so they are not claimed to have 128 bits in total
                if tag.startswith(("stat ", "ablation stat")) and "matched" not in tag:
                    continue
                self.assertGreaterEqual(self.kappa(lam, D), 128.0)
                # admissibility inside the level: the compact elLWE sets size delta_dig for
                # 2^-(129 + log2((D-1) k)), so delta_na <= 2^-129, and with a doubled T the total stays >= 128 bits
                compact = tag.startswith("elwe") and "worstcase" not in tag
                if compact:
                    k = int(kv["k"])
                    self.assertAlmostEqual(float(kv["adm_bits"]), 129 + math.log2((D - 1) * k), delta=0.006)
                    self.assertGreaterEqual(-math.log2(2 * D * 2.0 ** -lam + 2.0 ** -129), 128.0)
        self.assertAlmostEqual(make_tables.q128_lam(20), 0.292 * 539 + 0.001)  # beta >= 540
        self.assertAlmostEqual(make_tables.q128_lam(50), 0.292 * 545 + 0.001)  # beta >= 546

    def test_control_unabsorbed_sizing_fails(self):
        # control: the earlier sizing without the loss (--loss none) gives sets that do NOT meet the convention (2^50: 128 bits,
        # 122.4 after the loss), so the test above would catch a regression to it
        a = make_tables.A(logN=50, loss="none")
        x = params.search(("plain", 2, 256, None, 256, 16.0, "elwe"), a)
        self.assertEqual(x["logq"], 27)
        self.assertLess(x["lwe"], 129 + math.log2(50))
        self.assertLess(self.kappa(x["lwe"], 50), 128.0)
        x = params.search(("plain", 2, 256, None, 256, 16.0, "elwe"), make_tables.A(logN=50))
        self.assertGreaterEqual(x["lwe"], 129 + math.log2(50))


class TestCLI(unittest.TestCase):
    def test_help(self):
        for script in ("params.py", "make_tables.py", "digits_rig.py"):
            with self.subTest(script=script):
                res = subprocess.run([sys.executable, "-B", os.path.join(HERE, script), "--help"],
                                     capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("usage:", res.stdout)


if __name__ == "__main__":
    unittest.main()
