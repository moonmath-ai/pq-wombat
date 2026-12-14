#!/usr/bin/env python3
"""Admissibility threshold of honest openings: lem:admissible (paper sec:prelims, "Admissibility").

Notation as in the paper (lem:digit-vector, lem:slot-mgf, lem:admissible):

  q        the modulus: the largest prime below 2^logq with q = 1 mod 2d (as impl/pathwe.c)
  b, ell   gadget base and length, ell = ceil(logq / log2 b)
  n_top    floor((q-1)/b^(ell-1)) + 1, the most values the top digit takes given the lower part
  Gamma_q  n_top b^(ell-1) / q >= 1
  V_c      (b^2-1)/12, variance of a balanced digit on [-b/2, b/2) (mean -1/2)
  V_top    (n_top^2-1)/12
  o_u      -1/2 for u < ell-1; o_top = (b^(ell-1)-1) / (2 (b-1) b^(ell-1))
  V_u(xi)  (1+xi) V_c for u < ell-1;  V_top + (1+1/xi)/4 for the top digit
  S_0      |S_0|^2 = 1/sin^2(pi/(2d)), the geometric sum at slot omega = 0 (the worst slot)

lem:slot-mgf: for a uniform digest h in R_q^r and theta d V_u(xi) < 1 for all u,
  ln E exp(theta E_0(h)) <= psi_0(theta, xi)
     = r ( d ln Gamma_q + sum_u [ -ln(1 - theta d V_u(xi)) + theta o_u^2 |S_0|^2 / (1 - theta d V_u(xi)) ] ).

lem:admissible: with threshold tau_adm, the per-digest failure is
  delta_dig = (d/2) inf_{theta, xi} exp(-theta tau_adm / k + psi_0(theta, xi)),
which bounds every level (any sibling pattern, by Hoelder over the k children); the bottom level is
admissible deterministically. tau_adm(..., adm_bits) is the least threshold found by the optimiser
with delta_dig <= 2^-adm_bits. Every (theta, xi) gives a valid bound, so an imperfect optimiser can
only overestimate tau_adm. Standard library only. With o_u = 0, Gamma_q = 1 and V_u = V = (b^2+2)/12 the same code returns the central-limit
estimate C(M/k) of params.c_spec (test_params.py checks this).
"""
import math
from functools import lru_cache

_GOLD = (math.sqrt(5) - 1) / 2


def _golden(f, lo, hi, iters=60):
    """Minimum of a unimodal f on [lo, hi] (golden-section search); returns (fmin, argmin)."""
    a, b = lo, hi
    c, d = b - _GOLD * (b - a), a + _GOLD * (b - a)
    fc, fd = f(c), f(d)
    for _ in range(iters):
        if fc <= fd:
            b, d, fd = d, c, fc
            c = b - _GOLD * (b - a)
            fc = f(c)
        else:
            a, c, fc = c, d, fd
            d = a + _GOLD * (b - a)
            fd = f(d)
    return (fc, c) if fc <= fd else (fd, d)


def _is_prime(n):
    """Deterministic Miller-Rabin for n < 3.3e24, and a strong probable-prime test beyond."""
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41)
    for p in small:
        if n % p == 0:
            return n == p
    m, s = n - 1, 0
    while m % 2 == 0:
        m //= 2
        s += 1
    for a in small:
        x = pow(a, m, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


@lru_cache(None)
def find_q(logq, d):
    """Largest prime q < 2^logq with q = 1 mod 2d (impl/pathwe.c's choice of q)."""
    m = 2 * d
    q = (1 << logq) - 1
    q -= (q - 1) % m
    while not _is_prime(q):
        q -= m
    return q


@lru_cache(None)
def digit_model(logq, logb, d):
    """Constants of lem:digit-vector for q = find_q(logq, d) and b = 2^logb."""
    q = find_q(logq, d)
    b = 1 << logb
    ell = math.ceil(logq / logb)
    B = b ** (ell - 1)
    n_top = (q - 1) // B + 1
    return dict(q=q, b=b, ell=ell, n_top=n_top, Gamma_q=n_top * B / q,
                V=(b * b + 2) / 12, V_c=(b * b - 1) / 12, V_top=(n_top * n_top - 1) / 12,
                o_top=(B - 1) / (2 * (b - 1) * B), S0sq=1 / math.sin(math.pi / (2 * d)) ** 2)


def psi0(theta, xi, logq, logb, r, d, ideal=False):
    """psi_0(theta, xi) of lem:slot-mgf; inf outside the domain theta d V_u(xi) < 1.

    ideal=True drops the three corrections (o_u = 0, Gamma_q = 1, V_u = V for every digit): the bound is then the
    chi-squared moment generating function behind the central-limit estimate params.c_spec (used by the tests)."""
    M = digit_model(logq, logb, d)
    if ideal:
        x = theta * d * M["V"]
        return math.inf if x >= 1 else -r * M["ell"] * math.log1p(-x)
    x_lo = theta * d * (1 + xi) * M["V_c"]
    x_top = theta * d * (M["V_top"] + (1 + 1 / xi) / 4)
    if x_lo >= 1 or x_top >= 1:
        return math.inf
    lo = -math.log1p(-x_lo) + theta * 0.25 * M["S0sq"] / (1 - x_lo)
    top = -math.log1p(-x_top) + theta * M["o_top"] ** 2 * M["S0sq"] / (1 - x_top)
    return r * (d * math.log(M["Gamma_q"]) + (M["ell"] - 1) * lo + top)


def _theta_max(xi, logq, logb, d, ideal=False):
    M = digit_model(logq, logb, d)
    if ideal:
        return 1 / (d * M["V"])
    return 1 / (d * max((1 + xi) * M["V_c"], M["V_top"] + (1 + 1 / xi) / 4))


def _min_ratio(logq, logb, r, d, xi, const, ideal=False):
    """min over theta of (psi_0(theta, xi) + const) / theta, by golden section in u, theta = theta_max / (1 + e^-u)."""
    tmax = _theta_max(xi, logq, logb, d, ideal)

    def g(u):
        theta = tmax / (1 + math.exp(-u))
        return (psi0(theta, xi, logq, logb, r, d, ideal) + const) / theta
    return _golden(g, -30.0, 30.0, 45)[0]


def _inf_over(logq, logb, r, d, const, ideal=False):
    """inf over (theta, xi) of (psi_0 + const) / theta: a grid in log xi, refined by golden section."""
    if ideal:
        return _min_ratio(logq, logb, r, d, 1.0, const, True)
    grid = [10 ** (-8 + 0.5 * i) for i in range(19)]           # xi from 1e-8 to 10
    vals = [_min_ratio(logq, logb, r, d, xi, const) for xi in grid]
    i = min(range(len(grid)), key=vals.__getitem__)
    lo, hi = math.log(grid[max(i - 1, 0)]), math.log(grid[min(i + 1, len(grid) - 1)])
    best = _golden(lambda t: _min_ratio(logq, logb, r, d, math.exp(t), const), lo, hi, 30)[0]
    return min(best, vals[i])


@lru_cache(None)
def _tau_unit(logq, logb, r, d, adm_bits):
    return _inf_over(logq, logb, r, d, math.log(d / 2) + adm_bits * math.log(2))


def tau_adm(logq, logb, r, d, k, adm_bits):
    """Least threshold tau_adm (up to the optimiser) with delta_dig <= 2^-adm_bits (lem:admissible).

    delta_dig <= (d/2) exp(-theta tau/k + psi_0) <= 2^-adm_bits  <=>  tau >= k (psi_0 + ln(d/2) + adm_bits ln 2) / theta.
    """
    return k * _tau_unit(logq, logb, r, d, adm_bits)


def log2_delta_dig(logq, logb, r, d, k, tau):
    """log2 of the bound on delta_dig at threshold tau: bisection on adm_bits."""
    lo, hi = 0.0, 4000.0
    for _ in range(50):
        mid = (lo + hi) / 2
        if k * _inf_over(logq, logb, r, d, math.log(d / 2) + mid * math.log(2)) <= tau:
            lo = mid
        else:
            hi = mid
    return -lo


def c_ratio(logq, logb, r, d, k, adm_bits, ideal=False):
    """tau_adm as a multiple C of the mean energy M d V of a level of M = k r ell ring elements."""
    M = digit_model(logq, logb, d)
    tau = (k * _inf_over(logq, logb, r, d, math.log(d / 2) + adm_bits * math.log(2), True) if ideal
           else tau_adm(logq, logb, r, d, k, adm_bits))
    return tau / (k * r * M["ell"] * d * M["V"])


@lru_cache(None)
def _top_range(logq, logb, d):
    """T_max = [t_min, t_max], every value the top digit takes (lem:norm)."""
    M = digit_model(logq, logb, d)
    q, b, ell = M["q"], M["b"], M["ell"]
    B = b ** (ell - 1)
    H = (q - 1) // 2
    lo = -(b // 2) * (B - 1) // (b - 1)
    hi = (b // 2 - 1) * (B - 1) // (b - 1)
    return -((H + hi) // B), (H - lo) // B


def _log_mean_exp_sq(lam, a, c):
    """Upper bound on ln( (1/(c-a+1)) sum_{v=a}^{c} exp(lam v^2) ): the exact sum for at most 4097 terms, otherwise
    the integral of the convex function exp(lam x^2) over [a-1/2, c+1/2] (Hermite-Hadamard), itself bounded above
    by the trapezoid rule (an overestimate for convex functions)."""
    n = c - a + 1
    m = lam * max(a * a, c * c)
    if n <= 4097:
        return m + math.log(sum(math.exp(lam * v * v - m) for v in range(a, c + 1)) / n)
    lo, hi, panels = a - 0.5, c + 0.5, 4096
    h = (hi - lo) / panels
    xs = [lo + j * h for j in range(panels + 1)]
    ys = [math.exp(lam * x * x - m) for x in xs]
    integral = h * (sum(ys) - (ys[0] + ys[-1]) / 2)
    return m + math.log(integral / n)


_NORM_GRID = 240


@lru_cache(None)
def _norm_lmgf_grid(logq, logb, d):
    """(lam, L(lam)) on a log grid, L(lam) >= ln E exp(lam ||g^{-1}(h)||^2) for one uniform coefficient (lem:norm):
    ln Gamma'_q + (ell-1) ln M_b(lam) + ln M_T(lam), Gamma'_q = |T_max| b^(ell-1) / q."""
    M = digit_model(logq, logb, d)
    b, ell, q = M["b"], M["ell"], M["q"]
    tmin, tmax = _top_range(logq, logb, d)
    gam = (tmax - tmin + 1) * b ** (ell - 1) / q
    ymax = (ell - 1) * (b / 2) ** 2 + max(tmin * tmin, tmax * tmax)
    out = []
    for j in range(_NORM_GRID):
        lam = 10 ** (-5 + 6.5 * j / (_NORM_GRID - 1)) / ymax      # lam * ymax from 1e-5 to ~3e1
        L = (math.log(gam) + (ell - 1) * _log_mean_exp_sq(lam, -(b // 2), b // 2 - 1)
             + _log_mean_exp_sq(lam, tmin, tmax))
        out.append((lam, L))
    return tuple(out)


@lru_cache(None)
def norm_tau(logq, logb, r, d, bits):
    """Threshold tau_norm with Pr[||Ginv(h)||^2 > tau_norm] <= 2^-bits for uniform h in R_q^r (lem:norm):
    min over the lam grid of (r d L(lam) + bits ln 2) / lam (Chernoff over the r d independent coefficients)."""
    const = bits * math.log(2)
    return min((r * d * L + const) / lam for lam, L in _norm_lmgf_grid(logq, logb, d))


def norm_eps(logq, logb, r, d, bits):
    """eps with tau_norm = (1 + eps) w d V, w = r ell (relative to the idealised mean w d V)."""
    M = digit_model(logq, logb, d)
    return norm_tau(logq, logb, r, d, bits) / (r * M["ell"] * d * M["V"]) - 1


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--logq", type=int, default=24)
    ap.add_argument("--logb", type=int, default=8)
    ap.add_argument("--r", type=int, default=4)
    ap.add_argument("--d", type=int, default=256)
    ap.add_argument("--k", type=int, default=2)
    ap.add_argument("--adm-bits", type=float, default=128)
    a = ap.parse_args()
    M = digit_model(a.logq, a.logb, a.d)
    tau = tau_adm(a.logq, a.logb, a.r, a.d, a.k, a.adm_bits)
    print(f"q = {M['q']} (2^{math.log2(M['q']):.6f}), ell = {M['ell']}, n_top = {M['n_top']}, "
          f"Gamma_q - 1 = {M['Gamma_q'] - 1:.3e}, o_top = {M['o_top']:.5f}, V_top/V_c = {M['V_top'] / M['V_c']:.4f}")
    print(f"tau_adm = {tau:.6e} = C M d V with C = {c_ratio(a.logq, a.logb, a.r, a.d, a.k, a.adm_bits):.4f}"
          f" (M = {a.k * a.r * M['ell']}), delta_dig <= 2^{log2_delta_dig(a.logq, a.logb, a.r, a.d, a.k, tau):.2f}")


if __name__ == "__main__":
    main()
