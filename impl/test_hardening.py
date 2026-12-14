#!/usr/bin/env python3
"""Hardening tests of the library (`make test-hardening`; Linux with GNU binutils: nm, objdump, LD_PRELOAD).

    BUILD_DIR=impl/build python3 impl/test_hardening.py [--only TR,VF,...]

Each test prints one PASS line. The C harness harden_harness.c includes lotlib.c (so it reaches the internal secret
buffers) and replaces getentropy by a fixed stream ($PQW_FIXED_ENTROPY), so every run is reproducible.

  RF  a forked child holds neither the parent's generator key nor its buffered output (rngtest.c test 4)
  TR  the generator drawn from 4 threads gives the multiset of the single-threaded stream (no race on its state)
  TH  40 lot_send calls from 4 threads: every message decrypts
  VF  forged openings are rejected for the intended reason by lot_verify's relation check: a bottom-level sibling
      solved so that the opening opens the other bit (infinity norm), a non-canonical coefficient, an index out of
      range, and an infinity-short but not admissible sibling block with the path recomputed (spectral bound)
  MH  after a send or a digest, the named secret buffers, the heap scratch and the static data hold no secret; the
      messages, secrets and payload keys of send, recv, hash and verify are not left on the calling thread's stack
  MS  the same stack scan through dlopen of the shipped -O3 library
  MA  every static object of the shipped library outside a public allowlist is zero after every API call
  SU  the stack high-water mark of each entry point stays within its burn depth (minus 16 KiB); the wrappers run on
      stacks of the documented size
  SC  a context is refused (-3) by lot_send of the semi-honest library
  LN  every length argument is checked at every entry point (harness built with AddressSanitizer)
  NR  lot_admissible and lot_prepare refuse before lot_setup
  TK  no production library exports a test entry point (lot_test_*, lot_setup_test_seed); the LOT_TEST build does
  SK  a LOT_TEST build with a faulty Keccak round constant fails lot_setup (the start-up known-answer test)
  TG  test-only macros do not compile in production builds
  MR  the default generator is ChaCha20 with fast key erasure also under __APPLE__ (AES-CTR only on request)
  CT  no division instruction in the Gaussian sampler wrapper (the reduction modulo q is branch- and division-free)
  TI  the implementations are out-of-line functions called by their locked wrappers (so the stack burn covers them)

These tests check the current code. The development repository ran each of them also against the code before the
corresponding fix (a control that must fail); those controls need that history and are not part of this release.
SPDX-License-Identifier: MIT
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

IMPL = Path(__file__).resolve().parent
BUILD = Path(os.environ.get("BUILD_DIR", IMPL / "build")).resolve()
CC = os.environ.get("CC", "cc")
PY = sys.executable
PASSED = []
MAKEFILE = (IMPL / "Makefile").read_text()
LOTLIB = re.search(r"^LOTLIB\s*:=\s*(.+)$", MAKEFILE, re.M).group(1).split()
TMP = None


def ok(tid, msg):
    PASSED.append(tid)
    print(f"PASS {tid}: {msg}", flush=True)


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def arch():
    m = os.uname().machine
    cand = "-mcpu=native" if m in ("arm64", "aarch64") else "-march=native"
    r = subprocess.run([CC, cand, "-x", "c", "-", "-o", os.devnull], input=b"int main(void){return 0;}", capture_output=True)
    return ([cand] if r.returncode == 0 else []) + ([] if m in ("arm64", "aarch64") else ["-DUSE_BARRETT"])


ARCH = arch()


def defs(cfg):
    m = re.search(rf"^DEFS_lot_{cfg}\s*:=\s*(.+)$", MAKEFILE, re.M)
    check(m, f"no DEFS_lot_{cfg} in impl/Makefile")
    return m.group(1).split()


def run(cmd, timeout=600, env=None, entropy=7):
    e = dict(os.environ)
    e["PQW_FIXED_ENTROPY"] = str(entropy)
    if env:
        e.update(env)
    try:
        r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout, env=e)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return "timeout", "", ""


def kv(out):
    return dict(re.findall(r"(\w+)=([^\s]+)", out))


def harness(cfg, extra=(), san=False):
    tag = f"h_{cfg}_{'_'.join(x.strip('-') for x in extra)}{'_asan' if san else ''}"
    out = TMP / tag
    if out.exists():
        return out
    flags = (["-O1", "-g", "-fsanitize=address", "-fno-omit-frame-pointer", "-w"] if san
             else ["-O2", "-w", "-ffp-contract=off"] + ARCH)
    cmd = [CC, "-std=gnu17"] + flags + defs(cfg) + list(extra) + [f"-I{IMPL}", "-o", str(out),
                                                                   str(IMPL / "harden_harness.c"), "-lm", "-lpthread"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    check(r.returncode == 0, f"harness compile failed ({cfg}): {r.stderr[:2000]}")
    return out


def compile_lib(cfg, out, extra=()):
    cmd = [CC, "-std=gnu17", "-O2", "-Wall", "-Wextra", "-Werror", "-ffp-contract=off"] + ARCH + \
          ["-fPIC", "-shared", "-fvisibility=hidden"] + defs(cfg) + list(extra) + ["-o", str(out), str(IMPL / "lotlib.c"), "-lm"]
    return subprocess.run(cmd, capture_output=True, text=True)


def shim():
    so = TMP / "fixed_entropy.so"
    if not so.exists():
        c = TMP / "fixed_entropy.c"
        c.write_text(textwrap.dedent("""
            #include <stddef.h>
            #include <stdint.h>
            #include <stdlib.h>
            static uint64_t st; static int init;
            int getentropy(void *buf, size_t len) {
              if (!init) { const char *e = getenv("PQW_FIXED_ENTROPY"); st = e ? strtoull(e, NULL, 0) : 1; init = 1; }
              for (size_t i = 0; i < len; i++) {
                uint64_t z = (st += 0x9e3779b97f4a7c15ull);
                z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull; z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
                ((uint8_t *)buf)[i] = (uint8_t)((z ^ (z >> 31)) >> 24);
              }
              return 0;
            }"""))
        subprocess.run([CC, "-O2", "-fPIC", "-shared", "-o", str(so), str(c)], check=True)
    return so


# ------------------------------------------------------------------ tests
def test_RF():
    rc, out, _ = run([BUILD / "rngtest"])
    check(rc == 0 and "parent's key wiped, parent's buffer wiped" in out, f"RF: {out}")
    ok("RF", "a forked child, before its first draw: the parent's key and buffered output are wiped")


def test_TR():
    n = 1 << 18
    h = harness("sha10", ["-DLOT_TEST"])
    base = kv(run([h, "tr", 1, 4 * n])[1])
    for r in range(5):
        a = kv(run([h, "tr", 1, 4 * n])[1])
        b = kv(run([h, "tr", 4, n])[1])
        check(a == base and b.get("multiset") == base["multiset"] and b["zeros"] == "0" and b["dups"] == "0",
              f"TR rep {r}: T=1 {a}, T=4 {b}")
    ok("TR", "4 threads x 2^18 words through the library lock: multiset equal to the single-threaded stream, no zero, "
             "no duplicate (5 of 5)")


def test_TH():
    h = harness("sha10")
    for r in range(5):
        for t, n in ((1, 40), (4, 10)):
            d = kv(run([h, "th", t, n])[1])
            check(d.get("decrypted") == d.get("messages") == "40", f"TH T={t}: {d}")
    ok("TH", "40 concurrent lot_send calls from 4 threads (and 40 from one): all decrypt (5 of 5)")


VR = {"0": "ok", "1": "beta", "2": "index", "3": "canonical", "4": "infinity norm", "8": "equations", "9": "spectral"}
VF_WANT = {"vf_sib": "4", "vf_canon": "3", "vf_index": "2", "vf_spec": "9"}


def test_VF():
    lines = []
    for cfg in ("sha10", "sha12"):
        d = kv(run([harness(cfg), "vf"])[1])
        check(d.get("honest") == "0", f"VF {cfg}: honest opening rejected {d}")
        check(d.get("solved") == "1" and d.get("found") == "1", f"VF {cfg}: a forgery was not constructed {d}")
        for k, want in VF_WANT.items():
            check(d.get(k) == want, f"VF {cfg} {k}: reason {VR.get(d.get(k), d.get(k))}, want {VR[want]}")
        lines.append(f"{cfg}: " + ", ".join(f"{k[3:]} -> {VR[d[k]]}" for k in VF_WANT))
    ok("VF", "honest openings accepted, forged openings rejected for the intended reason; " + "; ".join(lines))


def regions(binary: Path):
    out = subprocess.run(["nm", "-S", str(binary)], capture_output=True, text=True).stdout
    sym = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 4:
            sym[p[3]] = (int(p[0], 16), int(p[1], 16))
    anchor = sym["harness_anchor_data"][0]
    pat = re.compile(r"^(s|s_ntt|sn|mu|pqw_sec_\w+)(\.\d+)?$")
    regs = [(n, a - anchor, sz) for n, (a, sz) in sym.items() if pat.match(n)]
    f = binary.with_suffix(".regions")
    f.write_text("".join(f"{n} {o} {s}\n" for n, o, s in regs))
    return f, regs


def ref_patterns(r):
    """Search windows of the reference secrets written by the harness's `stackref` (records: tag, u32 length, bytes)."""
    pats, off = [], 0
    while off < len(r):
        tag, n = chr(r[off]), int.from_bytes(r[off + 1:off + 5], "little")
        val = r[off + 5:off + 5 + n]
        off += 5 + n
        if tag == "k":
            pats += [val[i:i + 16] for i in range(0, len(val), 16)]
        elif tag == "v":
            pats += [p for p in (val[i:i + 32] for i in range(0, len(val), 128)) if len(set(p)) > 2]
        elif tag == "b":
            pats += [val[i:i + 64] for i in range(0, len(val), 64)]
        elif tag == "m":
            pats.append(val)
    return pats


def test_MH():
    res = []
    h = harness("sha10")
    d = kv(run([h, "mhdbg"])[1])
    check(d.get("named_secret_nonzero") == "0", f"MH named secrets after a send: {d}")
    f, regs = regions(h)
    o = run([h, "mhscan", f])[1]
    d = kv(o)
    nz = {m.group(1): int(m.group(2)) for m in re.finditer(r"region (\S+) size=\d+ nonzero=(\d+)", o)}
    check(d.get("scratch_last_level_nonzero") == "0" and d.get("mu_found") == "0", f"MH scan: {d}")
    check(nz and all(v == 0 for v in nz.values()), f"MH: secrets left in {nz}")
    res.append(f"named secret buffers zero after a send; heap scratch 0 B; message bits not in static data; "
               f"{len(nz)} named regions zero")
    for op in ("send", "recv", "hash", "verify"):
        dump, ref = TMP / f"stk_{op}.bin", TMP / f"ref_{op}.bin"
        run([h, "stackdump", dump, op])
        run([h, "stackref", ref, op])
        pats = ref_patterns(ref.read_bytes())
        check(pats, f"MH-stack {op}: no reference patterns")
        found = sum(dump.read_bytes().count(p) for p in pats)
        check(found == 0, f"MH-stack {op}: {found} secret windows found on the thread stack")
        res.append(f"stack/{op}: 0 of {len(pats)} windows")
    ok("MH", "; ".join(res))


def test_MS():
    drv = TMP / "harden_dl"
    r = subprocess.run([CC, "-O2", "-w", "-o", str(drv), str(IMPL / "harden_dl.c"), "-ldl", "-lpthread"],
                       capture_output=True, text=True)
    check(r.returncode == 0, f"MS driver: {r.stderr}")
    h = harness("sha10")
    res = []
    for op in ("send", "recv", "hash", "verify"):
        ref, hid = TMP / f"ms_ref_{op}.bin", TMP / f"ms_hid_{op}.bin"
        run([h, "stackref", ref, op])
        run([h, "stackdump", TMP / "ms_hdump.bin", op], env={"HH_ID_OUT": str(hid)})
        dump, did = TMP / "ms_dump.bin", TMP / "ms_did.bin"
        rc, o, e = run([drv, BUILD / "liblot_sha10.so", dump, did, op], env={"LD_PRELOAD": str(shim())})
        check(rc == 0, f"MS {op}: driver failed {o} {e[-500:]}")
        check(hid.read_bytes() == did.read_bytes() and len(did.read_bytes()) > 0,
              f"MS {op}: the dlopen run differs from the harness run that gave the references")
        pats = ref_patterns(ref.read_bytes())
        found = sum(dump.read_bytes().count(p) for p in pats)
        check(found == 0, f"MS {op}: {found} secret windows on the stack of the shipped library")
        res.append(f"{op}: 0 of {len(pats)}")
    ok("MS", "thread-stack scan through dlopen of the shipped -O3 liblot_sha10.so (root and wire equal to the "
             "harness run that gave the references): " + "; ".join(res))


def test_MA():
    lines = []
    for c in LOTLIB[:2]:
        rc, out, err = run([PY, IMPL / "mem_allowlist.py", BUILD / f"liblot_{c}.so"], timeout=1200)
        check(rc == 0, f"MA scan of {c} failed: {err[-1000:]}")
        d = json.loads(out)
        r = d["results"]
        check(not d["nonzero"], f"MA {c}: non-allowlisted objects non-zero after API calls: {d['nonzero']}")
        check(not d["dup_allow"], f"MA {c}: several objects under one allowlisted name: {d['dup_allow']}")
        check(d["allow_checks"] and all(d["allow_checks"].values()), f"MA {c}: allowlisted content differs")
        check(not d["allowed_unexpected"] and not d["allowed_missing"], f"MA {c}: allowlisted names differ")
        check(all(v == 1 for k, v in r.items() if k.startswith("verify_") and k.endswith("_b"))
              and all(v == 0 for k, v in r.items() if k.endswith("_nb") or k == "verify_forged"), f"MA {c}: verify {r}")
        rv = [v for k, v in r.items() if k.startswith("recv_")]
        check(len(rv) == 4 and all(v[0] == 1 for v in rv) and sum(v[1] for v in rv) == 2,
              f"MA {c}: the held bit's payload must decrypt and the other must not {r}")
        lines.append(f"{c}: {len(d['scanned'])} objects over {len(d['calls'])} calls")
    ok("MA", "every static object outside the public allowlist is zero after every API call (" + "; ".join(lines) + ")")


def test_SU():
    lines = []
    used = {}
    for cfg in ("sha10", "sha12"):
        rc, o, e = run([harness(cfg), "su"], timeout=900)
        check(rc == 0 and "ss done" in o, f"SU {cfg}: {rc} {o} {e[-300:]}")
        for m in re.finditer(r"su (\w+) used=(\d+) burn=(\d+) ok=(\d)", o):
            check(m.group(4) == "1", f"SU {cfg} {m.group(1)}: used {m.group(2)} + 16 KiB > burn {m.group(3)}")
            used[cfg, m.group(1)] = int(m.group(2))
        lines.append(f"{cfg}: " + ", ".join(f"{m.group(1)} {int(m.group(2)) // 1024} of {int(m.group(3)) // 1024} KiB"
                                            for m in re.finditer(r"su (\w+) used=(\d+) burn=(\d+)", o)))
    # depth 20: the per-level growth of the hash chain between depth 10 and 12, extrapolated, within the burn depth
    per = (used["sha12", "hash"] - used["sha10", "hash"]) / 2
    pred = used["sha10", "hash"] + 10 * max(per, 0)
    burn = int(kv(run([harness("sha20"), "burn"])[1])["burn_deep"])
    check(pred + 16384 <= burn, f"SU sha20: predicted hash chain {pred:.0f} B + 16 KiB > burn {burn}")
    ok("SU", "stack high-water marks within the burn depths minus 16 KiB; " + "; ".join(lines)
       + f"; sha20 by extrapolation {pred / 1024:.0f} of {burn // 1024} KiB")


SC_CODE = r'''
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
lib.lot_setup.argtypes = [ctypes.c_char_p, ctypes.c_size_t]; assert lib.lot_setup(b"x", 1) == 0
class Ctx(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_char_p), ("sid_len", ctypes.c_uint16), ("snd", ctypes.c_char_p),
                ("snd_len", ctypes.c_uint16), ("ssid", ctypes.c_uint8 * 32)]
V, S = ctypes.c_void_p, ctypes.c_size_t
lib.lot_send.restype = ctypes.c_int64
lib.lot_send.argtypes = [V, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_char_p, V, V, S]
root = (ctypes.c_uint32 * (4 * 256))(); wire = ctypes.create_string_buffer(1 << 20)
c = Ctx(b"sid", 3, b"snd", 3)
print("with_ctx=%d without=%d" % (lib.lot_send(root, 5, bytes(32), bytes(32), ctypes.byref(c), wire, len(wire)),
      lib.lot_send(root, 5, bytes(32), bytes(32), None, wire, len(wire))))
'''


def test_SC():
    f = TMP / "sc.py"
    f.write_text(SC_CODE)
    d = kv(run([PY, f, BUILD / "liblot_sha10.so"])[1])
    check(d.get("with_ctx") == "-3" and int(d.get("without", -1)) > 0, f"SC: {d}")
    ok("SC", "lot_send of the semi-honest library refuses a context (-3) and sends without one")


def test_LN():
    lines = []
    for cfg in ("sha10", "sha12"):
        b = harness(cfg, san=True)
        rc, o, e = run([b, "ln"], env={"ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0"})
        d = kv(o)
        check(rc == 0 and d.get("ln_checks") == d.get("ln_ok") and "ERROR: AddressSanitizer" not in e,
              f"LN {cfg}: {o} {e[-800:]}")
        lines.append(f"{cfg} {d['ln_ok']}/{d['ln_checks']}")
    ok("LN", f"short and long buffers refused at every entry point under AddressSanitizer ({', '.join(lines)}), "
             "including an opening count whose 32-bit product with the opening size would wrap")


NR_CODE = r'''
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
class Info(ctypes.Structure):
    _fields_ = [(n, ctypes.c_int32) for n in ("k", "depth", "r", "logq", "logb", "pc", "pstar", "mode")] + \
               [("q", ctypes.c_uint32), ("flags", ctypes.c_uint32)] + \
               [(n, ctypes.c_uint64) for n in ("leaves", "wire_bytes", "root_bytes", "opening_bytes", "wit_bytes")] + \
               [("sigma_s", ctypes.c_double), ("par_id", ctypes.c_uint8 * 32), ("seed_crs", ctypes.c_uint8 * 32)]
inf = Info(); lib.lot_info(ctypes.byref(inf))
op = ctypes.create_string_buffer(inf.opening_bytes); wit = ctypes.create_string_buffer(inf.wit_bytes)
lib.lot_admissible.restype = ctypes.c_double
lib.lot_admissible.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
lib.lot_prepare.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
print("adm=%g" % lib.lot_admissible(op, inf.opening_bytes), flush=True)
print("prep=%d" % lib.lot_prepare(op, inf.opening_bytes, wit, inf.wit_bytes), flush=True)
'''


def test_NR():
    f = TMP / "nr.py"
    f.write_text(NR_CODE)
    for c in LOTLIB:
        rc, o, e = run([PY, f, BUILD / f"liblot_{c}.so"])
        check(rc == 0 and kv(o) == {"adm": "-1", "prep": "-1"}, f"NR {c}: {rc} {o} {e[-500:]}")
    ok("NR", f"before lot_setup, lot_admissible and lot_prepare return -1 ({', '.join(LOTLIB)})")


def exports(so):
    return subprocess.run(["nm", "-D", "--defined-only", str(so)], capture_output=True, text=True, check=True).stdout


def test_TK():
    for c in LOTLIB:
        syms = exports(BUILD / f"liblot_{c}.so")
        check("lot_send" in syms and "lot_abi_version" in syms and not re.search(r"\b(lot_test_|lot_setup_test_seed)", syms),
              f"TK: production {c} exports test symbols or lacks the API")
        tsyms = exports(BUILD / "test" / f"liblot_{c}.so")
        check("lot_test_send_delta" in tsyms and "lot_setup_test_seed" in tsyms, f"TK: test build {c} lacks its hooks")
        check("PQW_TEST_BUILD" not in (BUILD / f"liblot_{c}.so").read_bytes().decode("latin-1"), f"TK: {c} is a test build")
    ok("TK", f"none of the {len(LOTLIB)} production libraries exports lot_test_* or lot_setup_test_seed or carries the "
             "test-build marker; their LOT_TEST builds export the hooks")


def test_SK_TG_MR():
    b = harness("sha10", ["-DLOT_TEST", "-DPQW_TEST_SHAKE_FAULT"])
    d = kv(run([b, "setup"])[1])
    check(d.get("setup") == "-1", f"SK: {d}")
    d0 = kv(run([harness("sha10"), "setup"])[1])
    check(d0.get("setup") == "0", f"SK baseline: {d0}")
    ok("SK", "a LOT_TEST build with a faulty Keccak round constant fails lot_setup (-1); the correct build sets up (0)")
    res = []
    for m in ("-DPQW_TEST_SHAKE_FAULT", "-DPQW_PBUF=64"):
        r = compile_lib("sha10", TMP / "tg.so", [m])
        check(r.returncode != 0 and "test-only" in r.stderr, f"TG: production build accepted {m}")
        r2 = compile_lib("sha10", TMP / "tg_t.so", [m, "-DLOT_TEST"])
        check(r2.returncode == 0, f"TG: LOT_TEST build refused {m}: {r2.stderr[:500]}")
        res.append(m[2:].split("=")[0])
    ok("TG", f"production builds with {', '.join(res)} do not compile, LOT_TEST builds do")
    stub = TMP / "stub" / "CommonCrypto"
    stub.mkdir(parents=True, exist_ok=True)
    (stub / "CommonCryptor.h").write_text("typedef void *CCCryptorRef;\n")

    def macros(extra=()):
        r = subprocess.run([CC, "-E", "-dM", "-D__APPLE__", "-U__linux__", "-DPATHWE_NO_MAIN", f"-I{TMP / 'stub'}"]
                           + list(extra) + [str(IMPL / "pathwe.c")], capture_output=True, text=True)
        return set(re.findall(r"#define (RNG_\w+)", r.stdout))
    n, n2 = macros(), macros(["-DRNG_AES_CTR"])
    check("RNG_CHACHA20" in n and "RNG_AES_CTR" not in n and "RNG_AES_CTR" in n2, f"MR: {n} {n2}")
    ok("MR", "under __APPLE__ the default generator is ChaCha20 with fast key erasure; AES-CTR only with -DRNG_AES_CTR")


CT_SRC = r'''
#define PATHWE_NO_MAIN
#include "pathwe.c"
__attribute__((noinline)) void w_gauss(poly *p, const cdt_t *c) { gauss(p, c); }
int main(int argc, char **argv) { (void)argv; if (argc > 5) ntt_init(); return 0; } /* Q is written: a runtime value */
'''


def test_CT():
    src = TMP / "ct_wrap.c"
    src.write_text(CT_SRC)
    res = []
    for cfg in ("sha10", "sha20"):
        exe = TMP / f"ct_{cfg}"
        r = subprocess.run([CC, "-std=gnu17", "-O3", "-w", "-ffp-contract=off"] + ARCH + defs(cfg) +
                           [f"-I{IMPL}", "-o", str(exe), str(src), "-lm"], capture_output=True, text=True)
        check(r.returncode == 0, f"CT compile {cfg}: {r.stderr[:800]}")
        dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", str(exe)], capture_output=True, text=True).stdout
        m = re.search(r"<w_gauss>:\n(.*?)\n\n", dis, re.S)
        check(m, f"CT {cfg}: w_gauss not found in the disassembly")
        divs = len(re.findall(r"\s(i?div[a-z]*)\s", m.group(1)))
        check(divs == 0, f"CT {cfg}: {divs} division instruction(s) in the sampler wrapper")
        res.append(f"{cfg}: 0 div")
    ok("CT", "no division instruction in the Gaussian sampler wrapper (" + ", ".join(res) + ")")


TI_PAIRS = {"lot_info": "lot_info_impl", "lot_setup": "lot_setup_impl", "lot_hash": "lot_hash_impl",
            "lot_verify": "verify_full", "lot_prepare": "lot_prepare_impl", "lot_send": "send_impl",
            "lot_recv": "recv_impl"}


def test_TI():
    for c in LOTLIB:
        so = BUILD / f"liblot_{c}.so"
        dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", str(so)], capture_output=True, text=True, check=True).stdout
        funcs, cur = {}, None
        for line in dis.splitlines():
            m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
            if m:
                cur = m.group(1)
                funcs[cur] = []
            elif cur:
                funcs[cur].append(line)
        missing = []
        for wrap, impl in TI_PAIRS.items():
            if not any(re.match(rf"^{impl}(\.\w+)*$", f) for f in funcs):
                missing.append(f"{impl} (no symbol)")
            elif not re.search(rf"call\s+[0-9a-f]+ <{impl}(\.\w+)*>", "\n".join(funcs.get(wrap, []))):
                missing.append(f"{wrap} does not call {impl}")
        for wrap in ("lot_admissible", "verify_full"):
            if not re.search(r"call\s+[0-9a-f]+ <spectral_ratio(\.\w+)*>", "\n".join(funcs.get(wrap, []))):
                missing.append(f"{wrap} does not call spectral_ratio")
        check(not missing, f"TI {c}: {missing}")
    ok("TI", f"in each of the {len(LOTLIB)} libraries the {len(TI_PAIRS)} implementations (and spectral_ratio) are "
             "out-of-line functions called by their wrappers")


TESTS = {"RF": test_RF, "TR": test_TR, "TH": test_TH, "VF": test_VF, "MH": test_MH, "MS": test_MS, "MA": test_MA,
         "SU": test_SU, "SC": test_SC, "LN": test_LN, "NR": test_NR, "TK": test_TK, "SK": test_SK_TG_MR,
         "CT": test_CT, "TI": test_TI}


def main():
    global TMP
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default=",".join(TESTS))
    args = ap.parse_args()
    if sys.platform != "linux":
        sys.exit("test_hardening.py needs Linux (nm, objdump, LD_PRELOAD, __data_start)")
    want = args.only.split(",")
    t0 = time.time()
    TMP = Path(tempfile.mkdtemp(prefix="pqw_hardening_", dir=BUILD))
    try:
        for t in want:
            TESTS[t]()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    exp = []
    for t in want:
        exp += {"SK": ["SK", "TG", "MR"]}.get(t, [t])
    check(PASSED == exp, f"tests run: {PASSED}, expected {exp}")
    print(f"\nALL {len(PASSED)} HARDENING TESTS PASSED in {time.time() - t0:.0f} s")


if __name__ == "__main__":
    main()
