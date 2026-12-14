#!/usr/bin/env python3
"""Analysis of the interleaved A/B timing of the hardening ablation (paper sec:impl; README.md next to this file),
fixed before the data.

Per set and quantity (Enc, Dec, Gaussian sampling): median of the old (cb9f958) and new (8a65d8a) runs; per round the
paired relative difference new/old - 1 (the two runs of a round are back to back); its mean with a 95% t interval,
the median with a 95% bootstrap percentile interval (10,000 resamples of the pairs, fixed seed), and the exact
two-sided sign-flip p-value of the mean. Pooled over the sets: the mean of all paired relative differences with a
95% interval from a cluster bootstrap over rounds (resampling rounds keeps the within-round dependence) and from a
t interval over the per-round means. Order effect: mean difference between the run in second and in first position
of a pair (second/first - 1). Verdict per set (Enc): "overhead resolved" if the t interval of the mean excludes 0,
otherwise "not resolved; |overhead| below <larger end>%".

Also compares the A/B medians with the earlier batch values (old code at cb9f958, hardened code at 8a65d8a, both
commits of the development repository). Writes summary.json next to this file and prints the tables. The development
analysis also covered a sixth configuration of a mode that is not part of the paper; params/hardening_ab_described.py
runs this analysis over the five described sets.
"""
import glob
import itertools
import json
import os
import random
import re
import statistics

from scipy import stats

HERE = os.path.dirname(os.path.abspath(__file__))
SETS = ["k2a", "wc20a", "wq20a", "s50a", "k4a"]
LABEL = {"k2a": "full k=2 2^20", "wc20a": "worst-case", "wq20a": "quantum-128", "s50a": "sparse 2^50",
         "k4a": "full k=4"}
# earlier batch values (Enc ms) of the old and the hardened code (development logs at adbf3a2 and 85d0cfb)
BATCH = {"k2a": (6.497, 6.293), "wc20a": (10.640, 11.120), "wq20a": (14.448, 15.426), "s50a": (28.312, 29.095),
         "k4a": (11.143, 11.361)}
PAT = {"Enc": r"Enc \(both messages\):\s+([\d.]+) ms", "Dec": r"Dec:\s+([\d.]+) ms",
       "Gauss": r"of which Gaussian error sampling:\s+([\d.]+) ms"}
B = 10000


def parse(fn):
    t = open(fn).read()
    out = {}
    for k, p in PAT.items():
        m = re.search(p, t)
        out[k] = float(m.group(1)) if m else None
    m = re.search(r"sibling cpu\d+ busy ([\d.]+), other cpus busy ([\d.]+)", t)
    out["sib_busy"], out["other_busy"] = (float(m.group(1)), float(m.group(2))) if m else (None, None)
    m = re.search(r"order '(\w+) (\w+)'", t)
    out["first"] = m.group(1) if m else None
    m = re.search(r"# start \S+ load averages ([\d.]+) ([\d.]+) ([\d.]+)", t)
    out["load_start"] = [float(x) for x in m.groups()] if m else None
    return out


def tint(xs):
    n = len(xs)
    m = statistics.mean(xs)
    if n < 2:
        return m, m, m
    h = stats.t.ppf(0.975, n - 1) * statistics.stdev(xs) / n ** 0.5
    return m, m - h, m + h


def signflip(xs):
    n = len(xs)
    obs = abs(sum(xs))
    cnt = sum(1 for s in itertools.product((1, -1), repeat=n) if abs(sum(a * b for a, b in zip(s, xs))) >= obs - 1e-15)
    return cnt / 2 ** n


def boot_median(xs, rng):
    n = len(xs)
    ms = sorted(statistics.median(rng.choices(xs, k=n)) for _ in range(B))
    return ms[int(0.025 * B)], ms[int(0.975 * B) - 1]


def main():
    runs = {}
    for fn in glob.glob(os.path.join(HERE, "runs", "r*_*_*.txt")):
        r, s, c = re.match(r"r(\d+)_(\w+)_(old|new)\.txt", os.path.basename(fn)).groups()
        runs[(int(r), s, c)] = parse(fn)
    rng = random.Random(20261211)
    summ = {"sets": {}, "pooled": {}}
    rounds = sorted({r for r, _, _ in runs})
    print("| set | runs (pairs) | quantity | median old | median new | median diff | mean paired diff [95% t] | "
          "median paired diff [95% bootstrap] | sign-flip p | verdict |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for s in SETS:
        pairs = [r for r in rounds if (r, s, "old") in runs and (r, s, "new") in runs]
        if not pairs:
            continue
        summ["sets"][s] = {"pairs": len(pairs)}
        for q in ("Enc", "Dec", "Gauss"):
            o = [runs[(r, s, "old")][q] for r in pairs]
            n = [runs[(r, s, "new")][q] for r in pairs]
            if None in o or None in n:
                continue
            d = [100 * (b / a - 1) for a, b in zip(o, n)]
            m, lo, hi = tint(d)
            md = statistics.median(d)
            blo, bhi = boot_median(d, rng)
            p = signflip(d)
            mo, mn = statistics.median(o), statistics.median(n)
            if lo > 0 or hi < 0:
                verdict = f"resolved: {m:+.1f}% [{lo:+.1f}, {hi:+.1f}]"
            else:
                verdict = f"not resolved; |difference| below {max(abs(lo), abs(hi)):.1f}%"
            summ["sets"][s][q] = dict(old=o, new=n, diff_pct=d, median_old=mo, median_new=mn, mean_diff=m,
                                      t95=[lo, hi], median_diff=md, boot95=[blo, bhi], signflip_p=p, verdict=verdict)
            print(f"| {LABEL[s]} | {len(pairs)} | {q} | {mo:.3f} ms | {mn:.3f} ms | {100 * (mn / mo - 1):+.1f}% | "
                  f"{m:+.2f}% [{lo:+.2f}, {hi:+.2f}] | {md:+.2f}% [{blo:+.2f}, {bhi:+.2f}] | {p:.3g} | {verdict} |")
    # pooled over sets
    for q in ("Enc", "Dec", "Gauss"):
        per_round = {}
        for r in rounds:
            ds = [100 * (runs[(r, s, "new")][q] / runs[(r, s, "old")][q] - 1) for s in SETS
                  if (r, s, "old") in runs and (r, s, "new") in runs and runs[(r, s, "old")][q] is not None]
            if ds:
                per_round[r] = ds
        if not per_round:
            continue
        alld = [x for v in per_round.values() for x in v]
        rk = list(per_round)
        bs = []
        for _ in range(B):
            pick = rng.choices(rk, k=len(rk))
            xs = [x for r in pick for x in per_round[r]]
            bs.append(statistics.mean(xs))
        bs.sort()
        m, lo, hi = tint([statistics.mean(v) for v in per_round.values()])
        summ["pooled"][q] = dict(n=len(alld), mean=statistics.mean(alld), cluster_boot95=[bs[int(0.025 * B)], bs[int(0.975 * B) - 1]],
                                 t95_over_round_means=[lo, hi], rounds=len(rk))
        print(f"\npooled {q}: {len(alld)} pairs over {len(rk)} rounds, mean paired diff {statistics.mean(alld):+.2f}% "
              f"[{bs[int(0.025 * B)]:+.2f}, {bs[int(0.975 * B) - 1]:+.2f}] (cluster bootstrap over rounds), "
              f"t over round means {m:+.2f}% [{lo:+.2f}, {hi:+.2f}]")
    # order effect: second run of a pair against the first
    od = []
    for (r, s, c), v in runs.items():
        if c == "old" and (r, s, "new") in runs:
            a, b = v["Enc"], runs[(r, s, "new")]["Enc"]
            first = v["first"]
            od.append(100 * (b / a - 1) if first == "old" else 100 * (a / b - 1))
    if od:
        m, lo, hi = tint(od)
        summ["order_effect_enc"] = dict(n=len(od), mean=m, t95=[lo, hi])
        print(f"order effect (Enc, second/first - 1): {m:+.2f}% [{lo:+.2f}, {hi:+.2f}] over {len(od)} pairs")
    # interference and the batch values
    sb = [v["sib_busy"] for v in runs.values() if v["sib_busy"] is not None]
    ob = [v["other_busy"] for v in runs.values() if v["other_busy"] is not None]
    ls = [v["load_start"][2] for v in runs.values() if v["load_start"]]
    if sb:
        summ["interference"] = dict(sib_busy_max=max(sb), other_busy_max=max(ob), load15_start_max=max(ls))
        print(f"interference: sibling busy max {max(sb):.3f}, other cpus busy max {max(ob):.3f}, "
              f"15-min load at run start max {max(ls):.2f}")
    print("\n| set | Enc R6 batch (old) | A/B median old | Enc HARDEN batch (new) | A/B median new | batch diff | A/B diff (mean paired) |")
    print("|---|---|---|---|---|---|---|")
    for s in SETS:
        e = summ["sets"].get(s, {}).get("Enc")
        if not e:
            continue
        bo, bn = BATCH[s]
        print(f"| {LABEL[s]} | {bo:.3f} ms | {e['median_old']:.3f} ms | {bn:.3f} ms | {e['median_new']:.3f} ms | "
              f"{100 * (bn / bo - 1):+.1f}% | {e['mean_diff']:+.1f}% |")
    json.dump(summ, open(os.path.join(HERE, "summary.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
