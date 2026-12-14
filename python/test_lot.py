#!/usr/bin/env python3
"""Tests of the Python binding (standard library only; needs impl/build/liblot_sha10.so and liblot_sha12.so).

    make -C impl lotlib && python3 -m unittest discover -s python -v
SPDX-License-Identifier: MIT
"""
import os
import random
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pqwombat_lot import Lot, LotError, _default_dir  # noqa: E402

BUILT = all(os.path.exists(os.path.join(_default_dir(), f"liblot_{c}.so")) for c in ("sha10", "sha12"))

RNG = random.Random(20261214)


def rbytes(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


def bit(bits, i):
    return (bits[i >> 3] >> (i & 7)) & 1


@unittest.skipUnless(BUILT, "libraries not built: run `make -C impl lotlib` (or `make` at the top level)")
class TestLot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lot = Lot("sha10", label=b"pq-wombat/test-python/v1")
        cls.bits = rbytes(cls.lot.info.leaves // 8)
        cls.idx = [0, 5, 77, 1023]
        cls.root, cls.ops = cls.lot.hash(cls.bits, cls.idx)
        cls.wits = [cls.lot.prepare(o) for o in cls.ops]

    def test_info(self):
        i = self.lot.info
        self.assertEqual((i.k, i.depth, i.r, i.leaves, i.mode, i.q), (2, 10, 4, 1024, 0, 16770049))
        self.assertTrue(self.lot.params().startswith("ver=PQ-WOMBAT/B2;mode=sh;K=2;DEPTH=10;"))
        self.assertEqual(len(self.root), 4 * 4 * 256)

    def test_roundtrip_both_bits(self):
        for t, i in enumerate(self.idx):
            m0, m1 = rbytes(32), rbytes(32)
            wire = self.lot.send(self.root, i, m0, m1)
            self.assertEqual(len(wire), self.lot.info.wire_bytes)
            self.assertEqual(Lot.wire_index(wire), i)
            b = bit(self.bits, i)
            self.assertEqual(self.lot.recv(self.root, self.wits[t], b, wire), (m0, m1)[b])
            self.assertNotEqual(self.lot.recv(self.root, self.wits[t], 1 - b, wire), (m0, m1)[1 - b])

    def test_verify(self):
        for t, i in enumerate(self.idx):
            b = bit(self.bits, i)
            self.assertTrue(self.lot.verify(self.root, self.ops[t], b))
            self.assertFalse(self.lot.verify(self.root, self.ops[t], 1 - b))
            self.assertEqual(self.lot.opening_index(self.ops[t]), i)
            self.assertLessEqual(self.lot.admissible(self.ops[t]), 1.0)
        forged = bytearray(self.ops[1])
        forged[len(forged) // 2] ^= 1
        self.assertFalse(self.lot.verify(self.root, bytes(forged), bit(self.bits, 5)))

    def test_refusals(self):
        with self.assertRaises(ValueError):
            self.lot.send(self.root[:-4], 5, bytes(32), bytes(32))  # short root
        with self.assertRaises(ValueError):
            self.lot.send(b"\xff" * len(self.root), 5, bytes(32), bytes(32))  # coefficients >= q
        with self.assertRaises(ValueError):
            self.lot.send(self.root, self.lot.info.leaves, bytes(32), bytes(32))
        with self.assertRaises(ValueError):
            self.lot.send(self.root, 5, bytes(31), bytes(32))
        with self.assertRaises(TypeError):
            self.lot.send(list(self.root), 5, bytes(32), bytes(32))
        wire = self.lot.send(self.root, 5, bytes(32), bytes(32))
        with self.assertRaises(ValueError):
            self.lot.recv(self.root, self.wits[1], 0, wire[:-1])
        with self.assertRaises(ValueError):
            self.lot.recv(self.root, self.wits[1], 2, wire)
        with self.assertRaises(LotError):  # the message is for index 5, the opening for index 0
            self.lot.recv(self.root, self.wits[0], 0, wire)
        with self.assertRaises(ValueError):
            self.lot.hash(self.bits[:-1])

    def test_root_wire_format(self):
        packed = self.lot.root_pack(self.root)
        self.assertEqual(len(packed), self.lot.info.root_bytes)
        self.assertEqual(self.lot.root_unpack(packed), self.root)
        with self.assertRaises(ValueError):
            self.lot.root_unpack(b"\xff" * len(packed))

    def test_labels_give_independent_deployments(self):
        other = Lot("sha10", label=b"pq-wombat/test-python/other")
        self.assertEqual(bytes(other.info.par_id), bytes(self.lot.info.par_id))
        self.assertNotEqual(bytes(other.info.seed_crs), bytes(self.lot.info.seed_crs))
        same = Lot("sha10", label=b"pq-wombat/test-python/v1")
        self.assertEqual(bytes(same.info.seed_crs), bytes(self.lot.info.seed_crs))

    def test_threads(self):
        errors = []

        def worker(t):
            for r in range(5):
                k = (t + r) % len(self.idx)
                m0, m1 = rbytes(32), rbytes(32)
                w = self.lot.send(self.root, self.idx[k], m0, m1)
                b = bit(self.bits, self.idx[k])
                if self.lot.recv(self.root, self.wits[k], b, w) != (m0, m1)[b]:
                    errors.append((t, r))
        ths = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for th in ths:
            th.start()
        for th in ths:
            th.join()
        self.assertEqual(errors, [])

    def test_other_set(self):
        lot = Lot("sha12", label=b"pq-wombat/test-python/v1")
        self.assertEqual((lot.info.depth, lot.info.leaves), (12, 4096))
        bits = rbytes(lot.info.leaves // 8)
        root, (op,) = lot.hash(bits, [4095])
        m0, m1 = rbytes(32), rbytes(32)
        b = bit(bits, 4095)
        self.assertEqual(lot.recv(root, lot.prepare(op), b, lot.send(root, 4095, m0, m1)), (m0, m1)[b])


if __name__ == "__main__":
    unittest.main()
