# Lattice-estimator cross-check (paper table tab:crosscheck): every set of paper_tables.txt against its
# per-instance target 129 + log2 h (sec:params).
#
# Instances (MLWE of rank r over degree d = 256 read as LWE of dimension n = r d; q is the actual prime modulus of the
# build, digits_rig.find_q, the largest prime = 1 mod 512 below 2^logq):
#   paper_tables rows  uniform secret, error chi* = sigma_chi s / (2 sqrt(s^2 + 1)) (elLWE rows) or chi (flooding,
#                      floor rows), m = k r ell d samples; target from the row (target=...); quantum-128
#                      rows also need 0.247 beta >= 129 + log2 D; the hinted rows are not estimated here
# Model: LWE.estimate.rough (core-SVP, 0.292 beta); "full" = LWE.estimate (default cost model) where marked.
# Quantum bits: floor(c beta) for the block size of the cheapest core-SVP attack, c = 0.265, 0.2563, 0.247.
# Resumable: finished instances are kept in crosscheck_r3_cache.json (not committed) and skipped on a rerun.
# The committed output was produced by the development version of this script, which also estimated instances of
# modes that are not part of the paper; its lines for the rows of paper_tables.txt are those of this script.
#
# Usage (from params/, 8 worker processes):
#   nice -n 10 sage crosscheck_r3.sage /path/to/lattice-estimator > crosscheck_r3_output.txt
# (lattice estimator: https://github.com/malb/lattice-estimator, commit 67e4e7d; several hours on 8 cores)
import json
import math
import os
import re
import subprocess
import sys
from multiprocessing import Pool

EST = sys.argv[1]
sys.path.insert(0, EST)
HERE = os.path.dirname(os.path.abspath("crosscheck_r3.sage"))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
from estimator import LWE, ND
import digits_rig

S_EL = 2 * math.sqrt(2.0)
QC = (("0.265", 0.265), ("0.2563", 0.2563), ("0.247", 0.247))
CACHE = os.path.join(HERE, "crosscheck_r3_cache.json")
FULL = ("--full" in sys.argv)
# --only=TAG: only the paper_tables.txt row TAG (and the full estimate for it), with its own cache
ONLY = next((x.split("=", 1)[1] for x in sys.argv if x.startswith("--only=")), None)
if ONLY:
    CACHE = os.path.join(HERE, "crosscheck_r3_only_cache.json")


def chi_star(s):
    return s * S_EL / (2 * math.sqrt(S_EL ** 2 + 1))


def instances():
    """list of (tag, key, target, quantum_target) with key = (kind, n, q, sd_secret or None, sd_error, m, full)."""
    out = []
    plain_tags = ("stat", "ablation stat", "none", "hinted stat")
    for line in open(os.path.join(HERE, "paper_tables.txt")):
        if not line.strip():
            continue
        tag = line.split(" k=")[0].strip()
        kv = dict(re.findall(r"(\w+)=(\S+)", line[len(tag):]))
        k, b, r, d, logq, sig = int(kv["k"]), int(kv["b"]), int(kv["r"]), int(kv["d"]), int(kv["logq"]), float(kv["sig"])
        D = int(kv["D"])
        q = digits_rig.find_q(logq, d)
        ell = int(math.ceil(logq / math.log2(b)))
        sd = sig if tag.startswith(plain_tags) else chi_star(sig)
        if tag.startswith("hinted"):  # hinted: MP12 node, m = (2 r + r ell_t) + r ell ring elements per level
            continue  # not estimated here (comparison rows of a variant that does not pay off, sec:hinted)
        full = tag in ("elwe logN=20", "elwe logN=50", "elwe worstcase logN=20", "elwe worstcase logN=50") or tag == ONLY
        key = ("lwe", r * d, q, None, round(sd, 6), k * r * ell * d, full)
        qt = (129 + math.log2(D)) if "q128" in tag else None
        out.append((f"{tag} (r={r} b={b} logq={logq} sigma_chi={sig:g} ct={kv['ct']})", key, float(kv["target"]), qt))
    return out


def b2(x):
    return float("%.2f" % float(x))


def run(key):
    kind, n, q, sd_s, sd_e, m, full = key
    Xs = ND.UniformMod(q) if sd_s is None else ND.DiscreteGaussian(sd_s)
    P = LWE.Parameters(n=n, q=q, Xs=Xs, Xe=ND.DiscreteGaussian(sd_e), m=m)
    res = LWE.estimate.rough(P, quiet=True, jobs=1)
    out = {}
    for a in res:
        out[a] = (b2(log(res[a]["rop"], 2)), int(res[a]["beta"]))
    if full:
        rf = LWE.estimate(P, deny_list=("arora-gb", "bkw"), jobs=1, quiet=True)
        best = min(rf, key=lambda a: rf[a]["rop"])
        out["full"] = (b2(log(rf[best]["rop"], 2)), str(best))
    return repr(key), out


def main():
    insts = instances()
    if ONLY:
        insts = [x for x in insts if x[0].split(" (r=")[0] == ONLY]
        assert insts, f"no row {ONLY!r} in paper_tables.txt"
    cache = json.load(open(CACHE)) if os.path.exists(CACHE) else {}
    keys = []
    for _, key, _, _ in insts:
        if repr(key) not in cache and key not in keys:
            keys.append(key)
    if keys:
        with Pool(8) as pool:
            for kr, out in pool.imap_unordered(run, keys):
                cache[kr] = out
                json.dump(cache, open(CACHE, "w"), indent=1)
    rev = subprocess.run(["git", "-C", EST, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    print(f"# lattice-estimator commit {rev or os.path.basename(EST.rstrip('/'))}; LWE.estimate.rough (core-SVP, 0.292 beta); "
          f"classical log2(rop) to two decimals; quantum bits floor(c beta) of the cheapest core-SVP attack")
    ok_all = True
    for tag, key, target, qt in insts:
        kind, n, q, sd_s, sd_e, m, full = key
        r = cache[repr(key)]
        core = {a: v for a, v in r.items() if a in ("usvp", "dual_hybrid", "dual", "bdd", "primal")}
        a0 = min(core, key=lambda a: core[a][0])
        bits, beta = core[a0]
        allmin = min(v[0] for a, v in r.items() if a != "full")
        amin = min((a for a in r if a != "full"), key=lambda a: r[a][0])
        ok = allmin >= target
        qs = " ".join(f"q{nm}={int(math.floor(c * beta))}" for nm, c in QC)
        if qt is not None:
            ok = ok and 0.247 * beta >= qt
        comparison = tag.startswith(("stat ", "ablation stat"))  # flooding rows: comparisons, a lower bound on cost
        if "row not used" not in tag and not comparison:  # rows no build or table uses: informational
            ok_all &= ok
        sec = "uniform" if sd_s is None else f"{float(sd_s):g}"
        det = " ".join(f"{a}=2^{v[0]:.2f}/{v[1]}" for a, v in sorted(r.items()))
        print(f"{'PASS' if ok else 'FAIL'} {tag}: n={n} q={q} (2^{math.log2(q):.4f}) secret={sec} error={float(sd_e):g} m={m} | "
              f"core-SVP min={bits:.2f} ({a0}, beta={beta}) | min over all attacks run={allmin:.2f} ({amin}) | "
              f"target={target:.2f}" + (f" and 0.247 beta >= {qt:.2f}" if qt else "") + f" | {qs} | {det}"
              + (" | flooding comparison row (not counted in ALL_PASS)" if tag.startswith(("stat ", "ablation stat")) else ""))
    print("\nALL_PASS (every set used by a build or a table; rows marked 'row not used' and the flooding comparison rows "
          "are informational)" if ok_all
          else "\nSOME_FAIL")
    print("ALL_DONE")


main()
