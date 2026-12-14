#!/usr/bin/env python3
"""Paper table tab:adm: the admissibility threshold beta_sp^2 = C_adm * m d V of lem:admissible (digits_rig.py) for the
compact sets (d = 256, b = 2^8, r = 4), per-digest failure delta_dig <= 2^-(129 + log2((D-1) k)), and the idealised
least C_adm (no top-digit, mean and Gamma_q corrections). Model output; standard library only.
Usage: python3 tab_adm.py > tab_adm_output.txt          SPDX-License-Identifier: MIT
"""
import math

import digits_rig

ROWS = (("N=2^10, k=2", 24, 2, 10), ("N=2^20, k=2", 24, 2, 20), ("N=2^30, k=2", 24, 2, 30), ("N=2^40, k=2", 26, 2, 40),
        ("N=2^50, k=2", 26, 2, 50), ("N=2^20, k=4", 26, 4, 10))


def main():
    print("| set | log q | ell | n_top | Gamma_q - 1 | target (bits) | C_adm | idealised |")
    print("|---|---|---|---|---|---|---|---|")
    for lab, logq, k, D in ROWS:
        M = digits_rig.digit_model(logq, 8, 256)
        target = 129 + math.log2((D - 1) * k)
        c = digits_rig.c_ratio(logq, 8, 4, 256, k, target)
        ci = digits_rig.c_ratio(logq, 8, 4, 256, k, target, ideal=True)
        print(f"| {lab} | {logq} | {M['ell']} | {M['n_top']} | {M['Gamma_q'] - 1:.1e} | {target:.2f} | "
              f"{math.ceil(c * 1e4 - 1e-9) / 1e4:.4f} | {ci:.4f} |")


if __name__ == "__main__":
    main()
