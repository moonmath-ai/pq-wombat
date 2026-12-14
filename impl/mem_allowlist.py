#!/usr/bin/env python3
"""Memory allowlist scan of a shipped LOT library (test MA of impl/test_hardening.py).

    mem_allowlist.py build/liblot_<cfg>.so      prints one JSON object

The library is loaded with ctypes (as the applications load it). Every object of its .data and .bss is taken from
`nm -S --defined-only` and located from the load base (address of lot_info minus its nm value). The API runs in
sequence (set-up, info, params, hash of a database whose last K leaves are 1 with three openings, verify of the
honest openings for both bits and of a forged opening, admissible, prepare, send, recv for both bits, root
pack/unpack, opening index, statistics); after each call every object that is not on the allowlist is
read and its non-zero byte count recorded. Allowlisted objects are public or documented state; some of them are
also checked for their exact content (seed, par_id, the FFT twiddles). Output: {"calls": [...], "nonzero":
{call: {object: bytes}}, "allow_checks": {...}, "objects": n, "allowlisted": [...], "dup_allow": [...]}.
"""
import ctypes
import json
import re
import subprocess
import sys

# name (without the compiler's numeric suffix) -> reason
ALLOW = {
    "A": "public matrix (expanded from seed_crs)", "zetas": "NTT constants", "ninv": "NTT constant", "Q": "modulus",
    "BARRETT_M": "Barrett constant",
    "cdt_e": "CDT descriptor (pointer to a public table)", "cdt_star": "CDT descriptor",
    "tw": "FFT twiddles", "rt": "FFT twiddles", "init": "FFT twiddle flag",
    "ready": "set-up flag", "setup_flags": "set-up flags", "setup_seed": "seed_crs (public; content checked)",
    "pqw_par_id": "par_id (public; content checked)", "pqw_seed_crs": "seed_crs (public; content checked)",
    "done": "fork-handler registration flag", "scratch": "pointer (heap scratch, wiped: MH-scan (b))",
    "scratch_ntt": "pointer (heap scratch, wiped)", "ctbuf": "pointer (last ciphertext, public)",
    "rbuf": "generator output buffer (secret by design: future output, wiped as consumed)", "rpos": "generator position",
    "cc_key": "generator key (secret by design)", "rng_stale": "generator fork flag", "pqw_lock": "library mutex",
    "last_tries": "statistic returned by lot_last_tries (always 0 here)", "last_amb": "statistic (always 0 here)",
    "completed": "C runtime", "__dso_handle": "C runtime",
    "__TMC_END__": "C runtime",
}

# The allowlisted names the build is expected to have (a new static that happens to carry an allowlisted name is
# reported instead of being skipped silently)
_COMMON = {"A", "BARRETT_M", "Q", "cc_key", "cdt_e", "completed", "ctbuf", "done", "last_amb", "last_tries", "ninv",
           "pqw_lock", "pqw_par_id", "pqw_seed_crs", "rbuf", "ready", "rng_stale", "rpos", "scratch", "scratch_ntt",
           "setup_flags", "setup_seed", "zetas"}
EXPECT_ALLOWED = {0: _COMMON | {"cdt_star", "init", "rt", "tw"}}


class Info(ctypes.Structure):
    _fields_ = [(n, ctypes.c_int32) for n in ("k", "depth", "r", "logq", "logb", "pc", "pstar", "mode")] + \
               [("q", ctypes.c_uint32), ("flags", ctypes.c_uint32)] + \
               [(n, ctypes.c_uint64) for n in ("leaves", "wire_bytes", "root_bytes", "opening_bytes", "wit_bytes")] + \
               [("sigma_s", ctypes.c_double), ("par_id", ctypes.c_uint8 * 32), ("seed_crs", ctypes.c_uint8 * 32)]


class Ctx(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_char_p), ("sid_len", ctypes.c_uint16), ("snd", ctypes.c_char_p),
                ("snd_len", ctypes.c_uint16), ("ssid", ctypes.c_uint8 * 32)]


def main():
    path = sys.argv[1]
    syms = []
    for line in subprocess.run(["nm", "-S", "--defined-only", path], capture_output=True, text=True, check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 4:
            syms.append((p[3], int(p[0], 16), int(p[1], 16), p[2]))
    func = {n: v for n, v, _s, t in syms if t in "tT"}
    objs = [(n, v, s) for n, v, s, t in syms if t in "dDbB" and s > 0]
    lib = ctypes.CDLL(path)
    base = ctypes.cast(lib.lot_info, ctypes.c_void_p).value - func["lot_info"]
    plain = lambda n: re.sub(r"\.\d+$", "", n)
    allowed = [o for o in objs if plain(o[0]) in ALLOW]
    counts = {}
    for o in allowed:
        counts[plain(o[0])] = counts.get(plain(o[0]), 0) + 1
    dup_allow = sorted(k for k, c in counts.items() if c > 1)  # two objects under one allowlisted name
    scanned = [o for o in objs if plain(o[0]) not in ALLOW]
    V, S = ctypes.c_void_p, ctypes.c_size_t
    rec = {"calls": [], "nonzero": {}, "objects": len(objs), "scanned": [o[0] for o in scanned],
           "allowlisted": sorted(o[0] for o in allowed), "dup_allow": dup_allow}

    def scan(call):
        rec["calls"].append(call)
        nz = {}
        for n, v, s in scanned:
            b = ctypes.string_at(base + v, s)
            c = s - b.count(0)
            if c:
                nz[n] = c
        if nz:
            rec["nonzero"][call] = nz

    lib.lot_setup.argtypes = [ctypes.c_char_p, S]
    assert lib.lot_setup(b"mem-allowlist", 13) == 0
    scan("lot_setup")
    inf = Info()
    lib.lot_info(ctypes.byref(inf))
    scan("lot_info")
    lib.lot_params.argtypes = [ctypes.c_char_p, S]
    pbuf = ctypes.create_string_buffer(512)
    lib.lot_params(pbuf, 512)
    scan("lot_params")
    mode = inf.mode
    nb = inf.leaves // 8
    bits = bytearray((37 * i + 11) & 255 for i in range(nb))
    bits[-1] = 0xFF  # the last K leaves are 1
    idx = [5, 102, int(inf.leaves) - 1]
    bits[0] |= 1 << 5  # D[5] = 1
    bits = bytes(bits)
    root = (ctypes.c_uint32 * (inf.r * 256))()
    ob = inf.opening_bytes
    ops = ctypes.create_string_buffer(ob * len(idx))
    lib.lot_hash.argtypes = [ctypes.c_char_p, S, ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint, V, V, S]
    assert lib.lot_hash(bits, nb, (ctypes.c_uint64 * 3)(*idx), 3, root, ops, ob * 3) == 0
    scan("lot_hash")
    bit = lambda i: (bits[i >> 3] >> (i & 7)) & 1
    lib.lot_verify.argtypes = [V, V, S, ctypes.c_int]
    res = {}
    for t, i in enumerate(idx):
        o = ctypes.byref(ops, t * ob)
        res[f"verify_{i}_b"] = lib.lot_verify(root, o, ob, bit(i))
        scan(f"lot_verify(honest, {i})")
        res[f"verify_{i}_nb"] = lib.lot_verify(root, o, ob, 1 - bit(i))
        scan(f"lot_verify(other bit, {i})")
    forged = ctypes.create_string_buffer(ops.raw[2 * ob:3 * ob], ob)  # the opening of the last leaf (sibling 1)
    forged[ob - 64] = forged.raw[ob - 64] ^ 1
    forged[ob // 2] = forged.raw[ob // 2] ^ 1
    res["verify_forged"] = lib.lot_verify(root, forged, ob, 1)
    scan("lot_verify(forged)")
    lib.lot_admissible.argtypes = [V, S]
    lib.lot_admissible.restype = ctypes.c_double
    res["adm"] = lib.lot_admissible(ctypes.byref(ops, 2 * ob), ob)
    scan("lot_admissible(honest)")
    res["adm_forged"] = lib.lot_admissible(forged, ob)
    scan("lot_admissible(forged)")
    lib.lot_prepare.argtypes = [V, S, V, S]
    wits = []
    for t in range(3):
        w = ctypes.create_string_buffer(inf.wit_bytes)
        assert lib.lot_prepare(ctypes.byref(ops, t * ob), ob, w, inf.wit_bytes) == 0
        wits.append(w)
        scan(f"lot_prepare({idx[t]})")
    ctx = Ctx(b"sid", 3, b"sender", 6, (ctypes.c_uint8 * 32)(*range(32)))
    cptr = None if mode == 0 else ctypes.byref(ctx)
    lib.lot_send.restype = ctypes.c_int64
    lib.lot_send.argtypes = [V, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p, V, V, S]
    lib.lot_recv.argtypes = [V, V, S, ctypes.c_int, ctypes.c_char_p, S, V, V, V, V]
    wire = ctypes.create_string_buffer(inf.wire_bytes)
    for t in (0, 2):
        m0, m1 = bytes([0x5A ^ t]) * 32, bytes([0xA5 ^ t]) * 32
        assert lib.lot_send(root, idx[t], m0, m1, cptr, wire, inf.wire_bytes) == inf.wire_bytes
        scan(f"lot_send({idx[t]})")
        for b in (bit(idx[t]), 1 - bit(idx[t])):
            out = ctypes.create_string_buffer(32)
            tr, am = ctypes.c_uint64(0), ctypes.c_uint(0)
            rc = lib.lot_recv(root, wits[t], inf.wit_bytes, b, wire.raw, inf.wire_bytes, cptr, out, ctypes.byref(tr),
                              ctypes.byref(am))
            res[f"recv_{idx[t]}_{b}"] = [rc, out.raw == (m1 if b else m0)]
            scan(f"lot_recv({idx[t]}, beta={b})")
    lib.lot_root_pack.argtypes = [V, V, S]
    lib.lot_root_unpack.argtypes = [ctypes.c_char_p, S, V]
    packed = ctypes.create_string_buffer(inf.root_bytes)
    lib.lot_root_pack(root, packed, inf.root_bytes)
    scan("lot_root_pack")
    r2 = (ctypes.c_uint32 * (inf.r * 256))()
    lib.lot_root_unpack(packed.raw, inf.root_bytes, r2)
    scan("lot_root_unpack")
    lib.lot_opening_index.argtypes = [V, S]
    lib.lot_opening_index.restype = ctypes.c_uint64
    lib.lot_opening_index(ops, ob)
    scan("lot_opening_index")
    lib.lot_last_tries.restype = ctypes.c_uint64
    lib.lot_last_tries()
    lib.lot_last_amb()
    scan("lot_last_tries/amb")
    # content of the allowlisted public state
    chk = {}
    obj = {plain(n): (v, s) for n, v, s in allowed}
    rd = lambda n: ctypes.string_at(base + obj[n][0], obj[n][1])
    seed, pid = bytes(inf.seed_crs), bytes(inf.par_id)
    for n, want in (("setup_seed", seed), ("pqw_seed_crs", seed), ("pqw_par_id", pid)):
        if n in obj:
            chk[n] = rd(n) == want
    if "tw" in obj and "rt" in obj:  # FFT twiddles of canon_embed: tw[n] = exp(i pi n / N), rt[n] = exp(-2 i pi n / N)
        import cmath
        import struct
        N = 256
        tw = struct.unpack(f"<{2 * N}d", rd("tw"))
        rt = struct.unpack(f"<{N}d", rd("rt"))
        chk["tw"] = all(abs(complex(tw[2 * n], tw[2 * n + 1]) - cmath.exp(1j * cmath.pi * n / N)) < 1e-12 for n in range(N))
        chk["rt"] = all(abs(complex(rt[2 * n], rt[2 * n + 1]) - cmath.exp(-2j * cmath.pi * n / N)) < 1e-12 for n in range(N // 2))
    rec["allow_checks"] = chk
    names = {plain(n) for n, _v, _s in allowed}
    rec["allowed_unexpected"] = sorted(names - EXPECT_ALLOWED[mode])
    rec["allowed_missing"] = sorted(EXPECT_ALLOWED[mode] - names)
    rec["results"] = res
    print(json.dumps(rec))


if __name__ == "__main__":
    main()
