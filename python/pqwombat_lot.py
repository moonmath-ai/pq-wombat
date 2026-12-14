"""Python binding (ctypes, standard library only) of liblot_<set>.so, the laconic OT of PQ-WOMBAT against
semi-honest receivers. Reference documentation: docs/API.md.

    from pqwombat_lot import Lot
    lot = Lot("sha10", label=b"my-deployment/v1")         # loads impl/build/liblot_sha10.so
    bits = bytes(lot.info.leaves // 8)                       # the receiver's database, bit i = bit i%8 of byte i/8
    root, (opening,) = lot.hash(bits, [5])                   # receiver: digest and the opening of index 5
    assert lot.verify(root, opening, 0)                      # D[5] = 0
    wire = lot.send(root, 5, m0, m1)                         # sender: 32-byte messages for D[5] = 0 and D[5] = 1
    m = lot.recv(root, lot.prepare(opening), 0, wire)        # receiver: m == m0

The library directory is lib_dir, else $PQWOMBAT_LIB_DIR, else impl/build next to this file's directory.
A loaded library image keeps one deployment label; a Lot with another label of the same set loads a private copy of
the library file. Messages are 32 bytes. The semi-honest receiver gets no integrity check: a wrong beta, or a
message for another digest, gives an unrelated 32-byte value (use the result as the key of an authenticated
encryption if wrong values must be detected). SPDX-License-Identifier: MIT
"""
import array
import atexit
import ctypes
import os
import shutil
import sys
import tempfile
import threading

ABI_VERSION = 2
__all__ = ["Lot", "LotError", "LotInfo", "ABI_VERSION"]


class LotError(RuntimeError):
    """A library call returned an error code."""


class LotInfo(ctypes.Structure):
    _fields_ = [(n, ctypes.c_int32) for n in ("k", "depth", "r", "logq", "logb", "pc", "pstar", "mode")] + \
               [("q", ctypes.c_uint32), ("flags", ctypes.c_uint32)] + \
               [(n, ctypes.c_uint64) for n in ("leaves", "wire_bytes", "root_bytes", "opening_bytes", "wit_bytes")] + \
               [("sigma_s", ctypes.c_double), ("par_id", ctypes.c_uint8 * 32), ("seed_crs", ctypes.c_uint8 * 32)]


_V, _S, _U64 = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64
_SIGS = {
    "lot_abi_version": ([], ctypes.c_int),
    "lot_info": ([ctypes.POINTER(LotInfo)], None),
    "lot_params": ([ctypes.c_char_p, _S], ctypes.c_int),
    "lot_setup": ([ctypes.c_char_p, _S], ctypes.c_int),
    "lot_hash": ([ctypes.c_char_p, _S, ctypes.POINTER(_U64), ctypes.c_uint, _V, _V, _S], ctypes.c_int),
    "lot_verify": ([_V, ctypes.c_char_p, _S, ctypes.c_int], ctypes.c_int),
    "lot_admissible": ([ctypes.c_char_p, _S], ctypes.c_double),
    "lot_opening_index": ([ctypes.c_char_p, _S], _U64),
    "lot_prepare": ([ctypes.c_char_p, _S, _V, _S], ctypes.c_int),
    "lot_send": ([_V, _U64, ctypes.c_char_p, ctypes.c_char_p, _V, _V, _S], ctypes.c_int64),
    "lot_recv": ([_V, ctypes.c_char_p, _S, ctypes.c_int, ctypes.c_char_p, _S, _V, _V, _V, _V], ctypes.c_int),
    "lot_root_pack": ([_V, _V, _S], ctypes.c_int),
    "lot_root_unpack": ([ctypes.c_char_p, _S, _V], ctypes.c_int),
}
_LOADED = {}  # real path of a library file -> label of its set-up in this process
_LOCK = threading.Lock()
_COPIES = None


def _default_dir():
    env = os.environ.get("PQWOMBAT_LIB_DIR")
    if env:
        return env
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "impl", "build")


def _bytes(x, n, what):
    if not isinstance(x, (bytes, bytearray, memoryview)):
        raise TypeError(f"{what} must be bytes")
    x = bytes(x)
    if n is not None and len(x) != n:
        raise ValueError(f"{what} must be {n} bytes, got {len(x)}")
    return x


class Lot:
    """One parameter set (one library file) set up for one deployment label."""

    def __init__(self, cfg="sha10", label=b"", lib_dir=None, path=None):
        global _COPIES
        label = _bytes(label, None, "label")
        if len(label) > 65535:
            raise ValueError("label longer than 65535 bytes")
        path = os.path.realpath(path or os.path.join(lib_dir or _default_dir(), f"liblot_{cfg}.so"))
        if not os.path.exists(path):
            raise FileNotFoundError(f"{path}: build it with `make -C impl lotlib`")
        with _LOCK:
            if path in _LOADED and _LOADED[path] != label:  # another label: a private copy is another image
                if _COPIES is None:
                    _COPIES = tempfile.mkdtemp(prefix="pqwombat_")
                    atexit.register(shutil.rmtree, _COPIES, True)  # the copies are removed at exit
                n = 0
                while True:
                    cand = os.path.join(_COPIES, f"{n}_{os.path.basename(path)}")
                    if cand not in _LOADED or _LOADED[cand] == label:
                        break
                    n += 1
                if not os.path.exists(cand):
                    shutil.copy2(path, cand)
                path = cand
            self.lib = ctypes.CDLL(path)
            for name, (args, res) in _SIGS.items():
                f = getattr(self.lib, name)
                f.argtypes, f.restype = args, res
            if self.lib.lot_abi_version() != ABI_VERSION:
                raise LotError(f"{path}: ABI version {self.lib.lot_abi_version()}, this binding needs {ABI_VERSION}")
            if hasattr(self.lib, "lot_setup_test_seed") or hasattr(self.lib, "lot_test_rnd"):
                raise LotError(f"{path} is a LOT_TEST build (test hooks); load a production library")
            rc = self.lib.lot_setup(label, len(label))
            if rc != 0:
                raise LotError(f"lot_setup returned {rc}")
            _LOADED[path] = label
        self.path, self.label = path, label
        self.info = LotInfo()
        self.lib.lot_info(ctypes.byref(self.info))
        self.root_words = self.info.r * 256

    # ------------------------------------------------------------ helpers
    def _root(self, root):
        """A digest: bytes of r * 256 little-endian uint32 coefficients, each below q."""
        root = _bytes(root, 4 * self.root_words, "root")
        a = array.array("I", root)
        if sys.byteorder != "little":
            a.byteswap()
        if max(a) >= self.info.q:
            raise ValueError("root coefficient not below q")
        return (ctypes.c_uint32 * self.root_words).from_buffer_copy(a.tobytes())

    def _check(self, rc, what):
        if rc < 0:
            raise LotError(f"{what} returned {rc}")
        return rc

    # ------------------------------------------------------------ API
    def params(self):
        """The canonical parameter string (its hash is info.par_id)."""
        buf = ctypes.create_string_buffer(1024)
        n = self.lib.lot_params(buf, len(buf))
        return buf.raw[:n].decode("ascii")

    def hash(self, bits, indices=()):
        """Receiver: digest of the database `bits` (leaves / 8 bytes) and the openings of `indices`."""
        bits = _bytes(bits, self.info.leaves // 8, "database")
        idx = [int(i) for i in indices]
        if any(i < 0 or i >= self.info.leaves for i in idx):
            raise ValueError("index out of range")
        root = (ctypes.c_uint32 * self.root_words)()
        ob = self.info.opening_bytes
        ops = ctypes.create_string_buffer(ob * len(idx)) if idx else None
        arr = (_U64 * len(idx))(*idx) if idx else None
        self._check(self.lib.lot_hash(bits, len(bits), arr, len(idx), root, ops, ob * len(idx)), "lot_hash")
        openings = [ops.raw[t * ob:(t + 1) * ob] for t in range(len(idx))] if idx else []
        return bytes(root), openings

    def verify(self, root, opening, beta):
        """True iff the opening is in the path relation for (root, its index, beta), admissibility included."""
        opening = _bytes(opening, self.info.opening_bytes, "opening")
        return self._check(self.lib.lot_verify(self._root(root), opening, len(opening), int(beta)), "lot_verify") == 1

    def admissible(self, opening):
        """Worst spectral ratio of the opening's levels (admissible iff <= 1)."""
        opening = _bytes(opening, self.info.opening_bytes, "opening")
        r = self.lib.lot_admissible(opening, len(opening))
        if r < 0:
            raise LotError("lot_admissible failed")
        return r

    def opening_index(self, opening):
        opening = _bytes(opening, self.info.opening_bytes, "opening")
        return self.lib.lot_opening_index(opening, len(opening))

    def prepare(self, opening):
        """Receiver precomputation of an opening (once per opening)."""
        opening = _bytes(opening, self.info.opening_bytes, "opening")
        wit = ctypes.create_string_buffer(self.info.wit_bytes)
        self._check(self.lib.lot_prepare(opening, len(opening), wit, len(wit)), "lot_prepare")
        return wit.raw

    def send(self, root, index, m0, m1):
        """Sender: message transferring m0 if D[index] = 0 and m1 if D[index] = 1 (32-byte messages)."""
        m0, m1 = _bytes(m0, 32, "m0"), _bytes(m1, 32, "m1")
        index = int(index)
        if index < 0 or index >= self.info.leaves:
            raise ValueError("index out of range")
        wire = ctypes.create_string_buffer(self.info.wire_bytes)
        n = self._check(self.lib.lot_send(self._root(root), index, m0, m1, None, wire, len(wire)), "lot_send")
        return wire.raw[:n]

    def recv(self, root, wit, beta, wire):
        """Receiver: m_beta from a sender message, with a prepared opening of the message's index for bit beta."""
        wit = _bytes(wit, self.info.wit_bytes, "prepared opening")
        wire = _bytes(wire, self.info.wire_bytes, "wire")
        if beta not in (0, 1):
            raise ValueError("beta must be 0 or 1")
        out = ctypes.create_string_buffer(32)
        self._check(self.lib.lot_recv(self._root(root), wit, len(wit), beta, wire, len(wire), None, out, None, None),
                    "lot_recv")
        return out.raw

    @staticmethod
    def wire_index(wire):
        """The index a sender message is for (its first 8 bytes, little-endian)."""
        return int.from_bytes(_bytes(wire, None, "wire")[:8], "little")

    def root_pack(self, root):
        """Wire format of a digest (info.root_bytes bytes)."""
        out = ctypes.create_string_buffer(self.info.root_bytes)
        self._check(self.lib.lot_root_pack(self._root(root), out, len(out)), "lot_root_pack")
        return out.raw

    def root_unpack(self, data):
        data = _bytes(data, self.info.root_bytes, "packed digest")
        root = (ctypes.c_uint32 * self.root_words)()
        if self.lib.lot_root_unpack(data, len(data), root) != 1:
            raise ValueError("not a packed digest of this set")
        return bytes(root)
