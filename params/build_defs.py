#!/usr/bin/env python3
"""-D values of the impl/Makefile configurations (output committed as build_defs_output.txt; takes a few minutes).

Every set meets the convention of sec:params (each MLWE instance at 129 + log2 h bits for the loss h of its theorem):
  pathwe_k2a     compact set, N = 2^20, full tree ("elwe logN=20" of paper_tables.txt)
  pathwe_s30a    compact set, N = 2^30, sparse ("elwe logN=30")
  pathwe_s50a    compact set, N = 2^50, sparse ("elwe logN=50")
  pathwe_k4a     arity 4, N = 2^20, full tree ("elwe k=4 logN=20")
  lot_sha10 .. lot_sha20   the library sets at N = 2^10, 2^12, 2^16, 2^20 ("elwe logN=n")
  pathwe_wc20a   worst-case spectral bound, N = 2^20, sparse ("elwe worstcase logN=20")
  pathwe_wq20a   worst-case, quantum-128, N = 2^20, sparse ("elwe worstcase q128"; the main set)

Conventions of impl/Makefile: LOG_SIGMA_STAR is the set's sigma* rounded up to 0.01 bit. ADM_C is the constant C of
the receiver's check sigma_max^2 <= C K W N (b^2+2)/12: for the compact sets digits_rig.c_ratio rounded up to 1e-4
(delta_dig <= 2^-(129 + log2((D-1) k))); for the worst-case sets C = d (b/2+1)^2 * 12 / (b^2+2), rounded up to 0.01, so
that the check never rejects an opening with digits in [-(b/2+1), b/2+1].
Usage: python3 build_defs.py > build_defs_output.txt
"""
import math

import digits_rig
import make_tables as mt
import params


def up(x, digits=2):
    f = 10 ** digits
    return math.ceil(x * f - 1e-9) / f


def semi_honest(name, tag, a, sparse=True, worst=False, grid=None):
    x = mt.best("elwe", a, **(grid or {}))
    logb = int(round(math.log2(x["b"])))
    ell, m, _vw, _vpi, _sz, _lt = params.shape("plain", x["k"], x["b"], None, x["d"], x["r"], x["logq"])
    blocks = m + x["r"] * ell
    assert blocks == x["k"] * x["r"] * ell, "worst-case bound counts K W ring elements"
    if worst:
        c = up(x["d"] * (x["b"] / 2 + 1) ** 2 * 12 / (x["b"] ** 2 + 2))
        cs = f"C_worstcase={c:.2f}"
    else:
        c = up(digits_rig.c_ratio(x["logq"], logb, x["r"], x["d"], x["k"], x["adm_bits"]), 4)
        cs = f"C_adm={c:.4f} (delta_dig <= 2^-{x['adm_bits']:.2f})"
    print(f"{name}: {tag}: k={x['k']} b={x['b']} sig={x['sig_e']:g} r={x['r']} logq={x['logq']} D={x['D']} "
          f"p={x['p']},{x['p_star']} ct={x['ct_kb']:.2f}KB lwe={x['lwe']:.2f} target={x['target']:.2f} "
          f"sigstar=2^{x['log_sig_star']:.6f} {cs}")
    print(f"DEFS_{name} := -DK={x['k']} -DDEPTH={x['D']}{' -DSPARSE' if sparse else ''} -DR={x['r']} -DLOGQ={x['logq']} "
          f"-DLOGB={logb} -DSIGMA_E={x['sig_e']:.1f} -DLOG_SIGMA_STAR={up(x['log_sig_star']):.2f} -DPC={x['p']} "
          f"-DPSTAR={x['p_star']} -DADM_C={c:.2f}" if worst else
          f"DEFS_{name} := -DK={x['k']} -DDEPTH={x['D']}{' -DSPARSE' if sparse else ''} -DR={x['r']} -DLOGQ={x['logq']} "
          f"-DLOGB={logb} -DSIGMA_E={x['sig_e']:.1f} -DLOG_SIGMA_STAR={up(x['log_sig_star']):.2f} -DPC={x['p']} "
          f"-DPSTAR={x['p_star']} -DADM_C={c:.4f}")



if __name__ == "__main__":
    semi_honest("pathwe_k2a", "elwe logN=20", mt.A(logN=20), sparse=False, grid=dict(sig=(8.0,), bs=(256,), ds=(256,)))
    semi_honest("pathwe_s30a", "elwe logN=30", mt.A(logN=30))
    semi_honest("pathwe_s50a", "elwe logN=50", mt.A(logN=50))
    semi_honest("pathwe_k4a", "elwe k=4 logN=20", mt.A(), sparse=False, grid=dict(ks=(4,)))
    for n in (10, 12, 16, 20):
        semi_honest(f"lot_sha{n}", f"elwe logN={n}", mt.A(logN=n), sparse=False,
                    grid=dict(sig=(8.0,), bs=(256,), ds=(256,)))
    semi_honest("pathwe_wc20a", "elwe worstcase logN=20", mt.A(worst_case=True), worst=True)
    semi_honest("pathwe_wq20a", "elwe worstcase q128", mt.A(lam=mt.q128_lam(20), loss="none", worst_case=True), worst=True)
