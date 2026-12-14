#!/usr/bin/env python3
"""Hardening ablation of the paper, sec:impl: impl/hardening-ab/ab_analyze.py (fixed before the data) re-run on the
same logged runs (impl/hardening-ab/runs/), pooled over the five sets that the paper describes (the development analysis also covered
a sixth configuration, of a mode that is not part of the paper). The analysis code is imported unchanged; only its
set list and its output file are replaced (impl/ is not modified). scipy is replaced
by a small Student-t quantile (numerical integration of the density and bisection) when it is not installed.
Writes hardening_ab_described.json next to this file and prints the analysis tables.
Usage: python3 hardening_ab_described.py > hardening_ab_described_output.txt
"""
import builtins
import importlib.util
import math
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
AB = os.path.join(os.path.dirname(HERE), "impl", "hardening-ab", "ab_analyze.py")
OUT = os.path.join(HERE, "hardening_ab_described.json")
DESCRIBED = ["k2a", "wc20a", "wq20a", "s50a", "k4a"]


def t_ppf(p, df):
    """Quantile of Student's t (p > 0.5), to about 1e-10."""
    c = math.exp(math.lgamma((df + 1) / 2) - math.lgamma(df / 2)) / math.sqrt(df * math.pi)
    pdf = lambda x: c * (1 + x * x / df) ** (-(df + 1) / 2)

    def cdf(x, n=20000):  # 0.5 + integral_0^x pdf, Simpson
        h = x / n
        s = pdf(0) + pdf(x) + sum((4 if i % 2 else 2) * pdf(i * h) for i in range(1, n))
        return 0.5 + s * h / 3
    lo, hi = 0.0, 100.0
    for _ in range(80):
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if cdf(mid) < p else (lo, mid)
    return (lo + hi) / 2


try:
    import scipy.stats  # noqa: F401
except ImportError:
    sys.modules["scipy"] = types.SimpleNamespace(stats=types.SimpleNamespace(t=types.SimpleNamespace(ppf=t_ppf)))
    sys.modules["scipy.stats"] = sys.modules["scipy"].stats

spec = importlib.util.spec_from_file_location("ab_analyze", AB)
ab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ab)
ab.SETS = DESCRIBED
_open = builtins.open


def redirect(path, mode="r", *a, **k):
    if os.path.basename(str(path)) == "summary.json" and "w" in mode:
        path = OUT
    return _open(path, mode, *a, **k)


ab.open = redirect  # module-level name: main() writes summary.json through it
ab.main()
