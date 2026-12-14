#!/usr/bin/env python3
"""Regenerate every LOT parameter set quoted in the paper (output committed as paper_tables.txt).

Each line is the smallest-ciphertext configuration found by params.search() for one scenario:
  * "elwe logN=..."             paper table tab:main, recommended elLWE set for N = 2^10..2^50
                                 (admissibility threshold of lem:admissible, delta_dig <= 2^-(129 + log2((D-1) k));
                                 digits_rig.py), and the lotlib sets at 2^12 and 2^16 (impl/Makefile)
  * "elwe k=4", "strong", "worstcase", "none", "stat", "hinted ..."
                                 paper table tab:variants, regimes and variants at N = 2^20
  * "... q128 ..."               the quantum-128 sets of sec:params (classical target 152 bits in place of 128;
                                 estimator figures in crosscheck_r3_output.txt)
  * "ablation ..."               paper table tab:ablation, proof technique x gadget base at N = 2^50
  * "stat matched ..."           statistical flooding at kappa_s = 128 + log2(2 D) (the flooding term then meets the
                                 convention as well; the kappa_s = 40 rows reproduce DKLLMR's regime and do not)
  * "rigorous worstcase ..."     worst-case spectral threshold, worst-case norm in correctness and unbiased
                                 randomized rounding (no heuristic in security or correctness; model, not implemented)

Convention (sec:params): every MLWE instance meets 129 + log2 D bits, the
D-fold hybrid loss of thm:security and the factor 2 of the reduction's running time (params.py --loss theorem); the
quantum-128 rows need 0.247 beta >= 129 + log2 D.

Usage:
    python3 make_tables.py --jobs 8 --cache mt_cache > paper_tables.txt   # about 10 minutes on 8 cores; resumes
    python3 make_tables.py | diff - paper_tables.txt
"""
import argparse
import math
import os

import params

Q_EXP = 0.247   # the smallest quantum sieving exponent we quote (HKKL26)


def q128_lam(D):
    """Classical target of the quantum-128 rows under the convention: params.mlwe_bits >= this value forces the BKZ block
    size beta >= beta_min = ceil((129 + log2 D) / 0.247) for the primal attack (0.292 beta is the primal cost), hence
    0.247 beta >= 129 + log2 D, and a fortiori 0.2563 beta and 0.265 beta. The loss is in beta_min, so these rows are
    searched with --loss none."""
    beta_min = math.ceil((129 + math.log2(D)) / Q_EXP)  # 129: the factor 2 of t_B <= 2 t (sec:params)
    return 0.292 * (beta_min - 1) + 0.001


def A(**kw):
    """params.py arguments with the paper's defaults, overridden by kw."""
    d = dict(logN=20, lam=128, kappa=40, fail_bits=80, n_star=2, strong=False, worst_case=False, extraction_slack=0.0,
             rmax=24, qmax=180, loss="theorem")
    d.update(kw)
    return argparse.Namespace(**d)


def best(flood, a, variants=("plain",), ks=(2,), sig=(1.0, 4.0, 8.0, 16.0), bs=(2, 16, 256, 4096, 65536), ds=(256, 512)):
    """Smallest ciphertext (ties: fewest encryption mults) over the given grid."""
    res = []
    for v in variants:
        for k in ks:
            for b in bs:
                for d in ds:
                    for s in sig:
                        for bt in ((None,) if v == "plain" else (2, 4, 16)):
                            r = params.search((v, k, b, bt, d, s, flood), a)
                            if r:
                                res.append(r)
    return min(res, key=lambda x: (x["ct_kb"], x["enc_mults"]))


def line(tag, x):
    return (f"{tag:26s} k={x['k']} b={x['b']} bt={x['bt']} d={x['d']} sig={x['sig_e']:g} r={x['r']} logq={x['logq']} "
            f"D={x['D']} p={x['p']},{x['p_star']} ct={x['ct_kb']:.0f}KB lwe={x['lwe']:.0f} sis={x['sis']} "
            f"target={x['target']:.2f} lwe_exact={x['lwe']:.3f} ct_exact={x['ct_kb']:.2f}KB "
            f"adm_bits={'-' if x['adm_bits'] is None else format(x['adm_bits'], '.2f')} "
            f"sigstar=2^{x['log_sig_star']:.2f} sigeW=2^{x['log_sig_eW']:.2f} enc={x['enc_mults'] / 1e6:.2f}M "
            f"dec={x['dec_mults'] / 1e6:.2f}M digest={x['digest_mults'] / 1e9:.1f}G crs={x['crs_bytes']}")


def show(tag, x):
    print(line(tag, x), flush=True)


def scenarios():
    """(tag, flood, A() overrides, best() grid overrides) in the order of paper_tables.txt."""
    sc = [(f"elwe logN={n}", "elwe", dict(logN=n), {}) for n in (10, 20, 30, 40, 50, 12, 16)]
    sc += [
        ("elwe k=4 logN=20", "elwe", {}, dict(ks=(4,))),
        ("elwe strong logN=20", "elwe", dict(strong=True), {}),
        ("elwe worstcase logN=20", "elwe", dict(worst_case=True), {}),
        # quantum-128 rows (sec:params): 0.247 beta >= 129 + log2 D (q128_lam), with the loss in the target
        ("elwe worstcase q128", "elwe", dict(lam=q128_lam(20), loss="none", worst_case=True), {}),
        ("elwe q128 logN=20", "elwe", dict(lam=q128_lam(20), loss="none", adm_bits=129 + math.log2(19 * 2)), {}),
        ("elwe worstcase q128 logN=50", "elwe", dict(lam=q128_lam(50), loss="none", logN=50, worst_case=True), {}),
        ("elwe q128 logN=50", "elwe", dict(lam=q128_lam(50), loss="none", logN=50, adm_bits=129 + math.log2(49 * 2)), {}),
        ("elwe worstcase logN=50", "elwe", dict(logN=50, worst_case=True), {}),
        ("none logN=20", "none", {}, {}),
    ]
    sc += [(f"stat logN={n}", "stat", dict(logN=n), {}) for n in (20, 50)]
    sc += [
        ("ablation stat b=2 N=2^50", "stat", dict(logN=50), dict(bs=(2,))),
        ("ablation elwe b=2 N=2^50", "elwe", dict(logN=50), dict(bs=(2,))),
        ("ablation stat b=256 N=2^50", "stat", dict(logN=50), dict(bs=(256,))),
        # flooding at kappa_s = 128 + log2(2 D): statistical term <= 2^-128 over the D hybrid steps and both payloads
        ("stat matched b=2 N=2^50", "stat", dict(logN=50, kappa=128 + math.log2(100), qmax=260, rmax=40), dict(bs=(2,))),
        ("stat matched N=2^50", "stat", dict(logN=50, kappa=128 + math.log2(100), qmax=260, rmax=40), {}),
        ("stat matched logN=20", "stat", dict(kappa=128 + math.log2(40), qmax=260, rmax=40), {}),
        # no heuristic in security (worst-case spectral threshold) or correctness (worst-case norm, randomized
        # rounding); model, not implemented
        ("rigorous worstcase logN=20", "elwe", dict(worst_case=True, norm_model="worst", rounding="randomized"), {}),
        ("rigorous worstcase logN=50", "elwe", dict(logN=50, worst_case=True, norm_model="worst", rounding="randomized"), {}),
        ("hinted elwe logN=20", "elwe", {}, dict(variants=("hinted",), ks=(4, 8, 16, 32))),
        ("hinted stat logN=20", "stat", {}, dict(variants=("hinted",), ks=(4, 8, 16, 32))),
    ]
    return sc


def _run(item):
    tag, flood, kw, grid = item
    return line(tag, best(flood, A(**kw), **grid))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--jobs", type=int, default=1, help="worker processes (the output order does not depend on it)")
    ap.add_argument("--cache", default=None,
                    help="directory for one finished line per scenario, so that an interrupted run resumes")
    args = ap.parse_args()
    sc = scenarios()
    todo, done = [], {}
    for item in sc:
        f = os.path.join(args.cache, item[0].replace(" ", "_").replace("/", "_") + ".txt") if args.cache else None
        if f and os.path.exists(f):
            done[item[0]] = open(f).read().rstrip("\n")
        else:
            todo.append(item)
    if args.cache:
        os.makedirs(args.cache, exist_ok=True)

    def store(item, ln):
        done[item[0]] = ln
        if args.cache:
            with open(os.path.join(args.cache, item[0].replace(" ", "_").replace("/", "_") + ".txt"), "w") as fh:
                fh.write(ln + "\n")

    if args.jobs > 1:
        import multiprocessing
        with multiprocessing.Pool(args.jobs) as pool:
            for item, ln in zip(todo, pool.imap(_run, todo)):
                store(item, ln)
    else:
        for item in todo:
            store(item, _run(item))
    for item in sc:
        print(done[item[0]], flush=True)


if __name__ == "__main__":
    main()
