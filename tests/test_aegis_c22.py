"""C22: Salted reverse SHA-256 bit-plane chain commitment tests."""
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_types import Limits


class AegisCommitBlockTests(unittest.TestCase):
    def _salts(self, width, tag):
        return tuple(bytes([tag, i]) + b'\xaa' * 14 for i in range(width))

    def test_distinct_salts_and_context_produce_distinct_roots(self):
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=2, context='round-1:shard-A:v1')
        c1 = commit_block(desc, (9, 5), lambda p: self._salts(4, 1)[p])
        c2 = commit_block(desc, (9, 5), lambda p: self._salts(4, 2)[p])
        self.assertEqual(len(c1.root), 64)
        self.assertNotEqual(c1.root, c2.root)
        self.assertEqual(len(c1.chunks), 4)
        for chunk in c1.chunks:
            self.assertEqual(len(chunk.salt), 16)
            self.assertEqual(len(chunk.next_digest), 32)
            self.assertEqual(len(chunk.bits), 1)
        # Context / version change produces different root even with identical salts and values
        desc_v2 = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=2, context='round-1:shard-A:v2')
        c_v2 = commit_block(desc_v2, (9, 5), lambda p: self._salts(4, 1)[p])
        self.assertNotEqual(c1.root, c_v2.root)

    def test_invalid_values_salts_and_preallocation_limits_rejected(self):
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=2, context='ctx')
        # Wrong value count or out-of-range value rejected
        with self.assertRaises(ValueError):
            commit_block(desc, (9,), lambda p: b'\x00' * 16)
        with self.assertRaises(ValueError):
            commit_block(desc, (16, 0), lambda p: b'\x00' * 16)
        with self.assertRaises(ValueError):
            commit_block(desc, (-1, 0), lambda p: b'\x00' * 16)
        # Wrong salt length rejected
        with self.assertRaises(ValueError):
            commit_block(desc, (1, 2), lambda p: b'\x00' * 15)
        # Preallocation limit enforced
        with self.assertRaises(ValueError):
            commit_block(desc, (1, 2), lambda p: b'\x00' * 16, limits=Limits(max_fields_per_block=1))
        # 128-field plane body packs into exactly 16 bit bytes + 16 salt + 32 digest = 64 bytes
        d128 = BlockDescriptor(width=2, offset=0, scale=Fraction(1), count=128, context='ctx128')
        c128 = commit_block(d128, tuple(i % 4 for i in range(128)), lambda p: bytes([p]) * 16)
        self.assertEqual(len(c128.chunks[0].body_bytes), 64)
