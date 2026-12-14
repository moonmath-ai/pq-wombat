#!/usr/bin/env python3
"""Print every number of the paper's tables and of its implementation section from the logs and outputs of this
repository, in the paper's units and rounding, so that they can be compared with the paper (ePrint version).
The committed output is docs/paper_numbers.txt; `make check-numbers` checks that the logs still give it.

    python3 tools/paper_numbers.py > docs/paper_numbers.txt

Sources: params/paper_tables.txt (tab:main, tab:variants, tab:ablation; model outputs), params/crosscheck_r3_output.txt
(tab:crosscheck; model outputs), impl/bench/*.txt (tab:bench, tab:compare; measurements), impl/logs/*.txt and
params/*_output.txt (sec:impl). Standard library only. SPDX-License-Identifier: MIT
"""
import json
import math
import os
import re
import statistics
from decimal import ROUND_HALF_UP, Decimal

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = lambda *a: os.path.join(ROOT, *a)


def read(*a):
    with open(P(*a)) as f:
        return f.read()


def f2(x):
    """Two decimals, half up from the decimal string of the logged value (as the paper rounds)."""
    return str(Decimal(repr(float(x))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def table(rows):
    w = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(str(c).ljust(w[i]) for i, c in enumerate(r)).rstrip() for r in rows)


def load_pt():
    out = {}
    for line in read("params", "paper_tables.txt").splitlines():
        m = re.match(r"^(.*?)\s+(k=\d+ b=.*)$", line)
        tag, rest = m.group(1).strip(), m.group(2)
        kv = dict(re.findall(r"(\w+)=(\S+)", rest))
        out[tag] = kv
    return out


def bench(fn):
    t = read("impl", "bench", fn)
    g = lambda pat: (lambda m: m.group(1) if m else None)(re.search(pat, t))
    return dict(ct=g(r"ciphertext:\s+([\d.]+)"), enc=g(r"Enc \(both messages\):\s+([\d.]+)"), dec=g(r"Dec:\s+([\d.]+)"),
                ntt=g(r"witness NTT \(cached\):\s+([\d.]+)"), expand=g(r"expand pp from seed \(SHAKE128\): ([\d.]+) ms"),
                digest=g(r"digest of \d+-bit database: ([\d.]+) s"), adm=g(r"worst sigma_max / bound = ([\d.]+)"),
                adm_ms=g(r"check takes ([\d.]+) ms per opening"), gauss=g(r"of which Gaussian error sampling:\s+([\d.]+)"),
                meas=g(r"empirical std \d+ \(2\^([\d.]+)\)"), pred=g(r"predicted \d+ \(2\^([\d.]+)\)"),
                maxq=g(r"= q/([\d.]+)"), errors=g(r"decryption: (\d+) bit errors"), bits=g(r"bit errors in (\d+) decrypted"),
                ber=g(r"wrong-message bit error rate ([\d.]+)"))


BENCH = [("full, k=2", "2^20", "bench_k2_d20_r3.txt"), ("full, k=4", "2^20", "bench_k4_d10_r3.txt"),
         ("sparse, k=2", "2^30", "bench_sparse_k2_d30_r3.txt"), ("sparse, k=2", "2^50", "bench_sparse_k2_d50_r3.txt"),
         ("sparse, k=2, worst-case", "2^20", "bench_wc_sparse_k2_d20_r3.txt"),
         ("sparse, k=2, worst-case, quantum-128", "2^20", "bench_wcq128_sparse_k2_d20_r3.txt")]


def main():
    pt = load_pt()
    out = ["# Numbers of the paper from the logs of this repository (tools/paper_numbers.py). Model outputs and",
           "# measurements are labelled; measurements: Intel Xeon 6776P (KVM guest), one core, see REPRODUCING.md.", ""]

    out.append("## tab:main (model output: params/paper_tables.txt)")
    rows = [("N", "D", "(p, p*)", "ct KB", "Enc mults", "Dec mults", "lambda_comp")]
    for n in (10, 20, 30, 40, 50):
        kv = pt[f"elwe logN={n}"]
        D = int(kv["D"])
        rows.append((f"2^{n}", D, f"({kv['p'].replace(',', ', ')})", kv["ct"].rstrip("KB"), kv["enc"], kv["dec"],
                     f"{float(kv['lwe_exact']) - math.log2(D):.1f}"))
    out += [table(rows), ""]

    out.append("## tab:variants, N = 2^20 (model output: params/paper_tables.txt)")
    var = [("elLWE (thm:security)", "elwe logN=20"), ("elLWE, arity 4", "elwe k=4 logN=20"),
           ("elLWE, quantum-128", "elwe q128 logN=20"), ("elLWE, worst-case spectral bound", "elwe worstcase logN=20"),
           ("elLWE, worst-case, quantum-128 (main)", "elwe worstcase q128"),
           ("elLWE, heuristic-free (not implemented)", "rigorous worstcase logN=20"),
           ("statistical flooding, kappa_s=40", "stat logN=20"), ("statistical flooding, kappa_s=133.3", "stat matched logN=20"),
           ("no flooding, no proof (floor)", "none logN=20"), ("hinted, k=32, elLWE", "hinted elwe logN=20"),
           ("hinted, k=32, flooding", "hinted stat logN=20")]
    rows = [("regime", "k", "b", "r", "log q", "sigma_chi", "ct KB", "CRS")]
    for lab, tag in var:
        kv = pt[tag]
        crs = "--" if kv["crs"] == "None" else f"{float(kv['crs']) / 2 ** 30:.1f} GiB"
        rows.append((lab, kv["k"], f"2^{int(math.log2(int(kv['b'])))}", kv["r"], kv["logq"], kv["sig"],
                     kv["ct"].rstrip("KB"), crs))
    out += [table(rows), ""]

    out.append("## tab:ablation, N = 2^50, k = 2 (model output: params/paper_tables.txt)")
    abl = [("flooding kappa_s=40, b=2", "ablation stat b=2 N=2^50"), ("flooding kappa_s=40, b=2^8", "ablation stat b=256 N=2^50"),
           ("flooding kappa_s=40, best b", "stat logN=50"), ("flooding kappa_s=134.6, b=2", "stat matched b=2 N=2^50"),
           ("flooding kappa_s=134.6, best b", "stat matched N=2^50"), ("elLWE, b=2", "ablation elwe b=2 N=2^50"),
           ("elLWE, b=2^8", "elwe logN=50")]
    rows = [("proof technique, gadget base", "b", "ct KB")]
    rows += [(lab, pt[tag]["b"], pt[tag]["ct"].rstrip("KB")) for lab, tag in abl]
    out += [table(rows), ""]

    out.append("## tab:crosscheck (model output: params/crosscheck_r3_output.txt, lattice estimator 67e4e7d)")
    cc = {}
    for line in read("params", "crosscheck_r3_output.txt").splitlines():
        m = re.match(r"^(PASS|FAIL) (.+?) \(r=", line)
        if m:
            cc[m.group(2)] = line
    xs = [("compact, N=2^20 (293 KB)", "elwe logN=20"), ("compact, N=2^50 (990 KB)", "elwe logN=50"),
          ("worst-case spectral bound (463 KB)", "elwe worstcase logN=20"), ("compact, quantum-128 (384 KB)", "elwe q128 logN=20"),
          ("worst-case, quantum-128 (488 KB)", "elwe worstcase q128"), ("flooding, kappa_s=40", "stat logN=20"),
          ("flooding, kappa_s=133.3", "stat matched logN=20")]
    rows = [("parameter set", "n", "log q", "sigma_chi*", "ours", "uSVP", "dual-hybrid", "full", "quantum", "target")]
    for lab, tag in xs:
        line, kv = cc[tag], pt[tag]
        g = lambda pat: (lambda m: m.group(1) if m else "--")(re.search(pat, line))
        tgt = float(g(r"target=([\d.]+)"))
        qt = re.search(r"0\.247 beta >= ([\d.]+)", line)
        err, usvp = float(g(r"error=([\d.]+)")), float(g(r"usvp=2\^([\d.]+)"))
        dh = float(g(r"dual_hybrid=2\^([\d.]+)"))
        full = "%.1f" % float(g(r"full=2\^([\d.]+)")) if "full=" in line else "--"
        rows.append((lab, g(r"n=(\d+)"), kv["logq"], f"{err:.2f}", f"{float(kv['lwe_exact']):.0f}", f"{usvp:.1f}",
                     f"{dh:.1f}", full, g(r"q0\.265=(\d+)"),
                     f"{tgt:.1f}" + (f" (and 0.247 beta >= {float(qt.group(1)):.1f})" if qt else "")))
    out += [table(rows), "quantum exponents 0.265/0.2563/0.247 at the cheapest core-SVP block size:"]
    for lab, tag in xs[:5]:
        line = cc[tag]
        out.append(f"  {lab}: " + "/".join(re.search(rf"q{c}=(\d+)", line).group(1) for c in ("0.265", "0.2563", "0.247")))
    out.append("")

    out.append("## tab:bench (measurements: impl/bench/*.txt)")
    rows = [("setting", "N", "ct KB", "digest s", "Enc ms", "Dec ms", "noise meas./pred.", "max |nu|", "adm. ratio")]
    B = {}
    for lab, n, fn in BENCH:
        b = B[fn] = bench(fn)
        rows.append((lab, n, b["ct"], f"{float(b['digest']):.1f}" if b["digest"] else "--", f2(b["enc"]), f2(b["dec"]),
                     f"2^{b['meas']}/2^{b['pred']}", f"q/{b['maxq']}", b["adm"]))
    out += [table(rows)]
    bers = [float(b["ber"]) for b in B.values()]
    exp = [float(b["expand"]) for b in B.values()]
    out.append(f"bit errors: {sum(int(b['errors']) for b in B.values())} in {sorted({b['bits'] for b in B.values()})} bits "
               f"per run; unchosen-message BER {100 * min(bers):.1f}-{100 * max(bers):.1f}%; parameter expansion "
               f"{min(exp):.2f}-{max(exp):.2f} ms")
    k2 = B["bench_k2_d20_r3.txt"]
    out.append(f"first decryption, compact 2^20 set: Dec {f2(k2['dec'])} + NTT {f2(k2['ntt'])} + admissibility "
               f"{k2['adm_ms']} = {float(k2['dec']) + float(k2['ntt']) + float(k2['adm_ms']):.1f} ms; admissibility check "
               f"at depth 50: {B['bench_sparse_k2_d50_r3.txt']['adm_ms']} ms")
    out.append(f"Gaussian sampling within Enc at D=50: {f2(B['bench_sparse_k2_d50_r3.txt']['gauss'])} of "
               f"{f2(B['bench_sparse_k2_d50_r3.txt']['enc'])} ms")
    worst_c = max(float(B[f]["adm"]) for f in ("bench_k2_d20_r3.txt", "bench_k4_d10_r3.txt", "bench_sparse_k2_d30_r3.txt",
                                               "bench_sparse_k2_d50_r3.txt"))
    worst_w = max(float(B[f]["adm"]) for f in ("bench_wc_sparse_k2_d20_r3.txt", "bench_wcq128_sparse_k2_d20_r3.txt"))
    out.append(f"worst honest opening: {worst_c:.3f} of beta_sp (compact sets), {worst_w:.3f} (worst-case sets)")
    loads = [float(x) for x in re.findall(r": done; load ([\d.]+)", read("impl", "logs", "bench_session.log"))]
    gates = [float(x) for x in re.findall(r"GATE passed: load ([\d.]+)", read("impl", "logs", "bench_session.log"))]
    out.append(f"benchmark session (impl/logs/bench_session.log): one-minute load at start {min(gates):.2f}-{max(gates):.2f}, "
               f"at the end of a run at most {max(loads):.2f}")
    out.append("")

    out.append("## sec:impl, sampling tables (model: params/cdt_memory_output.txt; measured: impl/logs/cdt_setup_measured.txt)")
    mem = {}
    for line in read("params", "cdt_memory_output.txt").splitlines():
        m = re.match(r"^\| (\S+) \|.*\| sigma\* \(([\d.]+ \w+)\) \|", line)
        if m:
            mem[m.group(1)] = m.group(2)
    meas = {}
    for line in read("impl", "logs", "cdt_setup_measured.txt").splitlines():
        m = re.match(r"^MEAS (\S+) cdt191 sigma (\S+) .* setup_s ([\d.]+) .* peak_rss_kB (\d+)", line)
        if m:
            meas[m.group(2)] = (m.group(1), float(m.group(3)), int(m.group(4)))
    sig = {"pathwe_k2a": "251465", "pathwe_s50a": "506429", "pathwe_wc20a": "2.65448e+06", "pathwe_wq20a": "5.30897e+06"}
    for cfg, s in sig.items():
        name, t, rss = meas[s]
        rs = f"{rss / 1024:.1f} MB" if rss < 1 << 20 else f"{rss / 2 ** 20:.2f} GB"
        out.append(f"{cfg}: table of sigma* {mem[cfg]} resident (model); set-up peak RSS {rs}, set-up {t:.2f} s "
                   f"(measured as {name})")
    out.append("one-minute load average of the set-up measurements: "
               + re.search(r"load ([\d.]+)", read("impl", "logs", "cdt_setup_measured.txt")).group(1))
    out.append("")

    out.append("## sec:impl, hardening ablation (params/hardening_ab_described.json from impl/hardening-ab/runs)")
    ab = json.loads(read("params", "hardening_ab_described.json"))
    sets = ab["sets"]
    encd = [v["Enc"]["mean_diff"] for v in sets.values()]
    decd = [v["Dec"]["mean_diff"] for v in sets.values()]
    sd_max = max(100 * statistics.stdev(v["Enc"][c]) / statistics.mean(v["Enc"][c]) for v in sets.values() for c in ("old", "new"))
    pe, pd = ab["pooled"]["Enc"], ab["pooled"]["Dec"]
    hi = max(v["Enc"]["t95"][1] for v in sets.values())
    out.append(f"{len(sets)} sets x {sorted({v['pairs'] for v in sets.values()})} pairs; run-to-run std of Enc at most "
               f"{sd_max:.1f}%; per set Enc {min(encd):+.1f} to {max(encd):+.1f}%, Dec {min(decd):+.1f} to {max(decd):+.1f}%")
    out.append(f"pooled: Enc {pe['mean']:+.1f}% (95% {pe['cluster_boot95'][0]:.1f} to {pe['cluster_boot95'][1]:.1f}), "
               f"Dec {pd['mean']:+.1f}% (95% {pd['cluster_boot95'][0]:.1f} to {pd['cluster_boot95'][1]:.1f}); bound on Enc "
               f"{math.ceil(10 * pe['cluster_boot95'][1]) / 10:.1f}% on average, {math.ceil(10 * hi) / 10:.1f}% on any set")
    dg = {}
    for fn in sorted(os.listdir(P("impl", "hardening-ab", "runs-diag"))):
        m = re.match(r"r(\d+)_(\w+)_(\w+)\.txt", fn)
        tx = read("impl", "hardening-ab", "runs-diag", fn)
        dg.setdefault((m.group(2), m.group(3)), []).append(
            (float(re.search(r"Enc \(both messages\):\s+([\d.]+)", tx).group(1)),
             float(re.search(r"Gaussian error sampling:\s+([\d.]+)", tx).group(1))))
    rel = lambda s, c, i: 100 * (statistics.mean(x[i] for x in dg[(s, c)]) / statistics.mean(x[i] for x in dg[(s, "new")]) - 1)
    ds = sorted({k[0] for k in dg})
    de = [rel(s, c, 0) for s in ds for c in ("v1", "v2")]
    dgs = [rel(s, c, 1) for s in ds for c in ("v1", "v2")]
    out.append(f"diagnostic builds (undo only the wiping / only the reduction change): Enc {min(de):+.1f} to {max(de):+.1f}%, "
               f"error sampling {min(dgs):+.0f} to {max(dgs):+.0f}%")
    out.append("")

    out.append("## other model outputs quoted in the paper")
    dt = read("params", "dual_tradeoff_output.txt")
    out.append("dual attack, low advantage (params/dual_tradeoff_output.txt): " +
               re.search(r"smallest margin[^\n]*", dt).group(0))
    for line in dt.splitlines():
        if line.startswith("| main set") or line.startswith("| N=2^50"):
            out.append("  " + line)
    out.append("LSW25 sampling error (params/lsw25_sampling_output.txt): " +
               re.search(r"WORST[^\n]*", read("params", "lsw25_sampling_output.txt")).group(0))
    k1 = re.search(r"PASS K1: [^;\n]*", read("impl", "logs", "kat_development_run.log")).group(0)
    out.append("known answers in the development repository (impl/logs/kat_development_run.log): " + k1)
    print("\n".join(out))


if __name__ == "__main__":
    main()
