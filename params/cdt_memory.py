#!/usr/bin/env python3
"""One-time memory of the CDT sampling tables per build configuration: a MEMORY MODEL computed exactly from
the -D values of impl/Makefile and the table layout of impl/pathwe.c (output committed as cdt_memory_output.txt).

    python3 cdt_memory.py > cdt_memory_output.txt

Layout (impl/pathwe.c, cdt_init):
  * 191-bit table (errors sigma_e, payload noise sigma* = 2^LOG_SIGMA_STAR):
    n = ceil(16 sigma) + 1 entries of three 64-bit words (24 n bytes resident); during set-up a temporary array of
    n 320-bit fixed-point values (40 n bytes) is live, so the set-up peak of the table is 64 n bytes.
The tables are built one after another at start-up (sigma_e, then sigma*), so the peak of a process is the largest (tables already built + table being built + its temporary array).
Set-up time is not modelled here: impl/measure_cdt_setup.sh measures it, with the peak resident set size, by
/usr/bin/time -v on impl/build/cdt_setup (one process per table), and its log (impl/logs/cdt_setup_measured.txt)
is the source of the measured columns.
"""
import math
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
MAKEFILE = os.path.join(HERE, "..", "impl", "Makefile")


def n191(sigma):
    return math.ceil(16 * sigma) + 1


def configs():
    """name -> dict of -D macros (string values) for every pathwe_* and lot_* configuration of impl/Makefile."""
    out = {}
    for line in open(MAKEFILE):
        m = re.match(r"^DEFS_((?:pathwe|lot)_\w+)\s*:=\s*(.*)$", line)
        if not m:
            continue
        d = {}
        for tok in m.group(2).split():
            k, _, v = tok[2:].partition("=")
            d[k] = v if v else "1"
        out[m.group(1)] = d
    return out


def tables(name, d):
    """List of (label, sigma, kind) in start-up order; kind 191 (the 191-bit tables)."""
    sig_e = float(d.get("SIGMA_E", "8.0"))
    return [("sigma_e", sig_e, 191), ("sigma*", 2.0 ** float(d.get("LOG_SIGMA_STAR", "17.36")), 191)]


def model(name, d):
    resident = 0
    peak = 0
    rows = []
    for label, sigma, kind in tables(name, d):
        n = n191(sigma)
        res, tmp = 24 * n, 40 * n
        peak = max(peak, resident + res + tmp)
        resident += res
        rows.append((label, sigma, n, res))
    return rows, resident, peak


def human(b):
    for unit, f in (("GiB", 2 ** 30), ("MiB", 2 ** 20), ("KiB", 2 ** 10)):
        if b >= f:
            return f"{b / f:.2f} {unit}"
    return f"{b} B"


def main():
    import sys
    if "--list" in sys.argv:  # distinct tables for impl/measure_cdt_setup.sh: configuration kind sigma entries
        seen = set()
        for name, d in configs().items():
            for label, sigma, kind in tables(name, d):
                key = (kind, repr(sigma))
                if label == "sigma_e" or key in seen:
                    continue
                seen.add(key)
                print(name, kind, repr(sigma), n191(sigma))
        return
    print("# CDT table memory per configuration: MEMORY MODEL from impl/Makefile and the table layout of impl/pathwe.c")
    print("# (not a measurement; impl/measure_cdt_setup.sh measures set-up time and peak RSS)")
    print("| configuration | tables (sigma: entries) | largest table | resident (all tables) | set-up peak |")
    print("|---|---|---|---|---|")
    for name, d in configs().items():
        rows, res, peak = model(name, d)
        big = max(rows, key=lambda x: x[3])
        desc = "; ".join(f"{lab} {s:.6g}: {n:,}" for lab, s, n, _ in rows)
        print(f"| {name} | {desc} | {big[0]} ({human(big[3])}) | {human(res)} ({res:,} B) | {human(peak)} ({peak:,} B) |")


if __name__ == "__main__":
    main()
