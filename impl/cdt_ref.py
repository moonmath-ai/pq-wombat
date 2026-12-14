"""Independent check of the 191-bit (default, 16 sigma) and 255-bit (--wide, 20 sigma) CDT tables of pathwe.c.

T_i = round(2^B Pr[|X| <= i]) for X ~ D_{Z,sigma} cut at n = ceil(cut * sigma) + 1 entries, weights 1 for i = 0
and 2 otherwise, last entry 2^B. Computed with Python's decimal module at 100 (191-bit) or 140 (255-bit) digits.
Usage: python3 cdt_ref.py [--wide] build/cdt_test 1 8 3.77
Exit status 0 iff every entry matches exactly."""
import math
import subprocess
import sys
from decimal import Decimal, getcontext


def reference(sigma, wide=False):
    getcontext().prec = 140 if wide else 100
    cut = 20 if wide else 16
    bits = 255 if wide else 191
    s_f = float(sigma)
    s = Decimal(s_f)  # exact binary value of the double
    n = math.ceil(cut * s_f) + 1  # matches C's (uint32_t)ceil(cut * sigma) + 1
    rho = [(-(Decimal(i) * i) / (2 * s * s)).exp() for i in range(n)]
    w = [rho[0]] + [2 * r for r in rho[1:]]
    tot = sum(w)
    scale = Decimal(2) ** bits
    out, cum = [], Decimal(0)
    for i in range(n):
        cum += w[i]
        out.append(int((cum / tot * scale).to_integral_value(rounding="ROUND_HALF_UP")))
    out[-1] = 1 << bits
    return n, out


def main():
    args = sys.argv[1:]
    wide = False
    if args and args[0] == "--wide":
        wide = True
        args = args[1:]
    exe, sigmas = args[0], args[1:]
    cmd = [exe] + (["--wide"] if wide else []) + sigmas
    lines = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.split("\n")
    ok, k = True, 0
    for sg in sigmas:
        head = lines[k].split()
        n_c = int(head[3])
        n_r, ref = reference(float(sg), wide=wide)
        k += 1
        diff = [i for i in range(n_c) if int(lines[k + i].split()[1], 16) != ref[i]] if n_c == n_r else ["n"]
        k += n_c
        kind = "255-bit" if wide else "191-bit"
        print(f"sigma {sg} ({kind}): n = {n_c} (reference {n_r}); mismatching entries: {len(diff)}")
        ok &= not diff
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
