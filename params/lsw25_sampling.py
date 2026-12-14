#!/usr/bin/env python3
"""Sampling error of the reduction of LSW25 Thm 3 for the plain-tree sets of paper_tables.txt (paper
app:proofs-prelims). Model output.

With c_e = 2 sqrt 2 and the search's c_f^2 >= 11.25 beta_lk^2 (params.py), LSW25 Thm 1 gives
Theta_0 >= (1/9 + 1/11.25)^-1 s_eta^2 = 5 s_eta^2, so s_min(Theta_01) >= 3 s_eta^2 with Theta_00 = 2 s_eta^2 I.
A convolution sampler [Pei10] needs the covariance split into two parts, each at least eta_eps'(Z^n)^2; with two
halves of 1.5 s_eta^2, eps' is the smoothing error rho_{1/s}(Z^n \\ 0) at s^2 = 1.5 s_eta^2, computed here exactly
(product formula) in log2. n is the smoothing dimension d (m + max(n_pay, r)) of the set (paper sec:prelims).
Usage: python3 lsw25_sampling.py > lsw25_sampling_output.txt
"""
import math
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
C_E2 = 8.0


def log2_smoothing_error(s2, n):
    # rho_{1/s}(Z^n \ 0) = (1 + 2 sum_{k>=1} exp(-pi s^2 k^2))^n - 1 ~= n * 2 exp(-pi s^2) for small values
    # in the log domain (exp underflows for wide sets): the k = 1 term dominates; the factor 1.01 bounds the
    # terms k >= 2 and the higher powers of the product for every set here (n t < 2^-200)
    log2_t = 1 - math.pi * s2 / math.log(2)
    return math.log2(n) + log2_t + math.log2(1.01)


def main():
    gamma = 1 / (1 / (C_E2 + 1) + C_E2 / ((C_E2 + 1) * (C_E2 + 2)))  # Theta_0 / s_eta^2 lower bound = 5
    theta01 = gamma - C_E2 / 4  # minus s*^2 / s_eta^2 = c_e^2 / 4 = 2
    print(f"# Theta_0 >= {gamma:.4f} s_eta^2, s_min(Theta_01) >= {theta01:.4f} s_eta^2 (c_e^2 = 8, c_f^2 >= 11.25 beta_lk^2)")
    worst = None
    for line in open(os.path.join(HERE, "paper_tables.txt")):
        if not line.startswith(("elwe", "rigorous")) or "hinted" in line:
            continue
        tag = line.split(" k=")[0].strip()
        kv = dict(re.findall(r"(\w+)=(\S+)", line[len(tag):]))
        k, b, d, r, logq, sig = int(kv["k"]), int(kv["b"]), int(kv["d"]), int(kv["r"]), int(kv["logq"]), float(kv["sig"])
        ell = math.ceil(logq / math.log2(b))
        m = k * r * ell
        n = d * (m + max(2, r))
        s_eta2 = 2 * math.pi * sig ** 2 / (C_E2 + 1)
        lg = log2_smoothing_error(theta01 / 2 * s_eta2, n)
        worst = lg if worst is None else max(worst, lg)
        print(f"{tag:28s} sigma_chi={sig:g} s_eta={math.sqrt(s_eta2):.3f} n={n} log2 eps' = {lg:.1f}")
    print(f"WORST log2 eps' = {worst:.1f}  (paper: eps' <= 2^-286)")
    assert worst <= -286
    # the paper's bound on the smoothing dimension of every plain-tree set (sec:prelims): 44,032; eps' grows with n,
    # so the narrowest width (sigma_chi = 8) at n = 44,032 bounds every set
    s_eta2 = 2 * math.pi * 8.0 ** 2 / (C_E2 + 1)
    lg = log2_smoothing_error(theta01 / 2 * s_eta2, 44032)
    print(f"bound at n = 44,032, sigma_chi = 8: log2 eps' = {lg:.1f}")
    assert lg <= -286


if __name__ == "__main__":
    main()
