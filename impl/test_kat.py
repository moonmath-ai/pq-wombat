#!/usr/bin/env python3
"""Known-answer tests of PQ-WOMBAT (`make test-kat`; part of `make test`).

  1. kat_ref.py, the independent Python reference, regenerates impl/kat.txt from impl/Makefile byte for byte.
  2. Every benchmark binary (build/pathwe_*, `--kat`) prints the known answers of its section: the parameter string
     P, par_id, seed_crs for the empty label and for "pathwe/bench", and the first coefficients of the public matrix.
  3. Every library (build/liblot_*.so) gives the same P, par_id and seed_crs for both labels, and its LOT_TEST build
     (build/test/liblot_*.so) the same public-matrix coefficients.
  4. The start-up self-tests of pathwe.c use the right constants: SHAKE128("") (FIPS 202), the ChaCha20 block of
     RFC 8439 section 2.3.2, and the fast-key-erasure refills, recomputed here in Python.

    BUILD_DIR=impl/build python3 impl/test_kat.py [--skip-large]

--skip-large leaves out the binaries of the two sets whose sampling table needs 2.5 and 5.1 GB at start-up.
Exit status 0 iff every check passed. Standard library only. SPDX-License-Identifier: MIT
"""
import argparse
import ctypes
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

IMPL = Path(__file__).resolve().parent
BUILD = Path(os.environ.get("BUILD_DIR", IMPL / "build")).resolve()
sys.path.insert(0, str(IMPL))
import kat_ref  # noqa: E402

LARGE = ("pathwe_wc20a", "pathwe_wq20a")


class Info(ctypes.Structure):
    _fields_ = [(n, ctypes.c_int32) for n in ("k", "depth", "r", "logq", "logb", "pc", "pstar", "mode")] + \
               [("q", ctypes.c_uint32), ("flags", ctypes.c_uint32)] + \
               [(n, ctypes.c_uint64) for n in ("leaves", "wire_bytes", "root_bytes", "opening_bytes", "wit_bytes")] + \
               [("sigma_s", ctypes.c_double), ("par_id", ctypes.c_uint8 * 32), ("seed_crs", ctypes.c_uint8 * 32)]


def parse_kat(text):
    secs, cur = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            cur = secs.setdefault(m.group(1), {})
        elif cur is not None and "=" in line:
            k, v = line.split("=", 1)
            cur[k] = v
    return secs


FAILS = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print("FAIL " + msg, flush=True)
    return cond


def load(so: Path, label: bytes, tmp: Path, name: str):
    """A library keeps one set-up per loaded image: each label gets its own copy of the file."""
    dst = tmp / name
    shutil.copy2(so, dst)
    lib = ctypes.CDLL(str(dst))
    lib.lot_setup.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.lot_params.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.lot_info.argtypes = [ctypes.POINTER(Info)]
    rc = lib.lot_setup(label, len(label))
    inf = Info()
    lib.lot_info(ctypes.byref(inf))
    return lib, inf, rc


# ------------------------------------------------------------------ ChaCha20 and fast key erasure (RFC 8439)
def chacha20_block(key_words, counter, nonce_words):
    def rotl(x, k):
        return ((x << k) | (x >> (32 - k))) & 0xFFFFFFFF
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + list(key_words) + [counter] + list(nonce_words)
    x = st[:]

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl(x[b] ^ x[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return [(x[i] + st[i]) & 0xFFFFFFFF for i in range(16)]


def fke_refill(key):
    """One refill of the fast-key-erasure generator: block 0 is the next key, blocks 1..1024 the 8192 output words."""
    nxt = chacha20_block(key, 0, (0, 0, 0))[:8]
    out = []
    for blk in range(1, 1025):
        o = chacha20_block(key, blk, (0, 0, 0))
        out += [o[2 * w] | o[2 * w + 1] << 32 for w in range(8)]
    return nxt, out


def test_selftest_constants():
    src = (IMPL / "pathwe.c").read_text()
    n = 0
    # SHAKE128("") first bytes (FIPS 202)
    m = re.search(r"static const uint8_t kat\[8\] = \{([^}]*)\}", src)
    want = [int(x, 16) for x in m.group(1).split(",")]
    n += check(want == list(hashlib.shake_128(b"").digest(8)), "SHAKE128('') self-test constant of pathwe.c")
    # RFC 8439 section 2.3.2: key 00 01 .. 1f, nonce 00:00:00:09:00:00:00:4a:00:00:00:00, counter 1
    key = [int.from_bytes(bytes(range(4 * i, 4 * i + 4)), "little") for i in range(8)]
    blk = chacha20_block(key, 1, (0x09000000, 0x4A000000, 0))
    m = re.search(r"static const uint32_t expect\[4\] = \{([^}]*)\}", src)
    n += check([int(x, 16) for x in m.group(1).split(",")] == blk[:4], "ChaCha20 RFC 8439 self-test constant")
    n += check(blk[:4] == [0xE4E7F110, 0x15593BD1, 0x1FDD0F50, 0xC47120A3], "ChaCha20 block equals RFC 8439 2.3.2")
    k1, t1 = fke_refill(key)
    k2, t2 = fke_refill(k1)
    m = re.search(r"int ok = t\[0\] == (0x[0-9a-f]+)ULL && t\[8191\] == (0x[0-9a-f]+)ULL;\s*cc_fke\(k, t\);\s*"
                  r"ok = ok && t\[0\] == (0x[0-9a-f]+)ULL && k\[0\] == (0x[0-9a-f]+)U && k\[7\] == (0x[0-9a-f]+)U;", src)
    got = [int(x, 16) for x in m.groups()]
    n += check(got == [t1[0], t1[8191], t2[0], k2[0], k2[7]], "fast-key-erasure self-test constants")
    return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--skip-large", action="store_true")
    args = ap.parse_args()
    kat_text = (IMPL / "kat.txt").read_text()
    check(kat_ref.generate_kats(IMPL / "Makefile") == kat_text, "kat_ref.py does not regenerate kat.txt")
    kats = parse_kat(kat_text)
    cfgs = kat_ref.parse_makefile_defs(IMPL / "Makefile")
    check(sorted(kats) == sorted(cfgs), f"kat.txt sections {sorted(kats)} != Makefile sets {sorted(cfgs)}")
    print("PASS kat_ref.py regenerates kat.txt", flush=True)

    nb, bins, skipped = 0, 0, []
    for sec in sorted(s for s in kats if s.startswith("pathwe_")):
        if args.skip_large and sec in LARGE:
            skipped.append(sec)
            continue
        exe = BUILD / sec
        r = subprocess.run([str(exe), "--kat"], capture_output=True, text=True, timeout=600)
        check(r.returncode == 0, f"{sec} --kat exited {r.returncode}: {r.stderr[-500:]}")
        got = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
        for k, v in kats[sec].items():
            nb += 1
            check(got.get(k) == v, f"{sec}: {k} = {got.get(k)}, known answer {v}")
        bins += 1

    nl, libs = 0, 0
    with tempfile.TemporaryDirectory(dir=BUILD) as td:
        tmp = Path(td)
        for sec in sorted(s for s in kats if s.startswith("lot_")):
            cfg, kat = sec[4:], kats[sec]
            for lbl, key in ((b"", "seed_crs[empty]"), (b"pathwe/bench", "seed_crs[bench]")):
                lib, inf, rc = load(BUILD / f"liblot_{cfg}.so", lbl, tmp, f"{cfg}_{key[9:-1]}.so")
                buf = ctypes.create_string_buffer(512)
                lib.lot_params(buf, 512)
                nl += check(rc == 0, f"{sec}: lot_setup {rc}")
                nl += check(buf.value.decode() == kat["P"], f"{sec}: P")
                nl += check(bytes(inf.par_id).hex() == kat["par_id"], f"{sec}: par_id")
                nl += check(bytes(inf.seed_crs).hex() == kat[key], f"{sec}: {key}")
                nl += check(inf.flags == 0 and inf.mode == 0, f"{sec}: flags {inf.flags}, mode {inf.mode}")
            tl, tinf, rc = load(BUILD / "test" / f"liblot_{cfg}.so", b"pathwe/bench", tmp, f"{cfg}_test.so")
            tl.lot_test_pp_sample.argtypes = [ctypes.POINTER(ctypes.c_uint32)] * 3
            a0, z1, z2 = (ctypes.c_uint32 * 8)(), (ctypes.c_uint32 * 8)(), (ctypes.c_uint32 * 8)()
            tl.lot_test_pp_sample(a0, z1, z2)
            nl += check(",".join(map(str, a0)) == kat["A[0][0][0][:8]"], f"{sec}: public matrix A")
            nl += check(bytes(tinf.seed_crs).hex() == kat["seed_crs[bench]"], f"{sec}: LOT_TEST build seed_crs")
            libs += 1
    ns = test_selftest_constants()
    if FAILS:
        print(f"\n{len(FAILS)} known-answer check(s) FAILED")
        sys.exit(1)
    print(f"PASS K1: {nb} known-answer checks on {bins} benchmark binaries, {nl} on {libs} libraries"
          + (f"; not run here: {', '.join(skipped)} (--skip-large)" if skipped else ""))
    print(f"PASS self-test constants: {ns} checks (SHAKE128, ChaCha20, fast key erasure)")


if __name__ == "__main__":
    main()
