#!/usr/bin/env python3
"""Time/advantage trade-off of the dual attack [MW18] in the core-SVP model of params.py (paper sec:prelims).

params.py charges the dual attack for constant advantage: one sieve of block size beta costs 2^(0.292 beta) and
yields 2^(0.2075 beta) short dual vectors; per-vector bias eps = exp(-2 pi^2 (len sigma / q)^2); if
2^(0.2075 beta) eps^2 < 1 the attack repeats. An attacker may instead stop after one sieve and accept a lower
advantage delta = min(1, 2^(0.104 beta) eps) (sqrt(#vectors) times the bias), at time T = 2^(0.292 beta).
This script computes min over (beta, m) of log2(T/delta) = 0.292 beta - log2 delta and compares it with the
constant-advantage core-SVP figure of params.mlwe_bits (min of primal uSVP and dual). Model outputs; single core.
Usage: python3 dual_tradeoff.py > dual_tradeoff_output.txt"""
import math
import params

LOG2E = math.log2(math.e)


def tradeoff_bits(n, logq, sigma, m_max):
    best = (math.inf, None, None, None)
    lo = max(1, int(0.25 * n))
    step = max(1, (m_max - lo) // 256)
    for beta in range(60, params.BETA_MAX + 1):
        ld = params.log2_delta(beta)
        for m in range(lo, m_max + 1, step):
            dim = m + n
            log_len = dim * ld + n * logq / dim
            ex = log_len + math.log2(sigma) - logq
            if ex > 8:
                continue
            log_eps = -2 * math.pi ** 2 * (2 ** ex) ** 2 * LOG2E
            log_delta = min(0.0, 0.104 * beta + log_eps)
            v = 0.292 * beta - log_delta
            if v < best[0]:
                best = (v, beta, m, log_delta)
    return best


SETS = (  # (label, n = r d, log q, sigma of the MLWE error, sample bound min(#samples, 3n))
    ("main set 293 KB, N=2^20 (r=4, log q 24, sigma_chi* 3.77)", 1024, 24, 3.77124, 3072),
    ("N=2^50 990 KB elLWE (r=4, log q 26, sigma_chi* 7.54)", 1024, 26, 7.54247, 3072),
)
print("# min over (beta, m) of 0.292 beta - log2 delta, one sieve call, delta = min(1, 2^(0.104 beta) eps); model output")
print("| instance | core-SVP (params.mlwe_bits) | trade-off min | beta | m | log2 delta at min | difference |")
print("|---|---|---|---|---|---|---|")
for lab, n, logq, sig, mmax in SETS:
    core = params.mlwe_bits(n, logq, sig, mmax)
    v, beta, m, ldl = tradeoff_bits(n, logq, sig, mmax)
    print(f"| {lab} | {core:.2f} | {v:.2f} | {beta} | {m} | {ldl:.2f} | {v - core:+.2f} |")

# Every non-hinted row of paper_tables.txt: the error width is the one that reproduces the row's lwe_exact with
# 3n samples (elLWE chi* = sigma s / (2 sqrt(s^2+1)) or chi itself); margin = trade-off minimum - row target.
import re
S_EL = 2 * math.sqrt(2)
print("\n# every non-hinted row of paper_tables.txt (sample bound 3n, as params.py)")
print("| row | target | core-SVP | trade-off min | margin over target |")
print("|---|---|---|---|---|")
worst = None
for line in open("paper_tables.txt"):
    if not line.strip() or line.startswith("hinted"):
        continue
    tag = line[:27].strip()
    kv = dict(re.findall(r"(\w+)=(\S+)", line))
    r, logq, sig = int(kv["r"]), int(kv["logq"]), float(kv["sig"])
    target, exact = float(kv["target"]), float(kv["lwe_exact"])
    n = r * 256
    cands = [sig * S_EL / (2 * math.sqrt(S_EL ** 2 + 1)), sig]
    sigma = next((s for s in cands if abs(params.mlwe_bits(n, logq, max(s, 0.5), 3 * n) - exact) < 0.01), None)
    if sigma is None:
        print(f"| {tag} | {target:.2f} | {exact:.2f} (not reproduced) | - | - |")
        continue
    v = tradeoff_bits(n, logq, max(sigma, 0.5), 3 * n)[0]
    margin = v - target
    worst = margin if worst is None else min(worst, margin)
    print(f"| {tag} | {target:.2f} | {exact:.2f} | {v:.2f} | {margin:+.2f} |")
print(f"\nsmallest margin of the trade-off minimum over the target, all reproduced rows: {worst:+.2f} bits")
