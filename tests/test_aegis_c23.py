"""C23: Immutable Frontier, verify_opening, and signed root checks."""
from dataclasses import replace
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, PlaneChunk, commit_block
from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, sign_envelope
from eqee.aegis_frontier import Frontier, verify_opening, verify_signed_root
from eqee.aegis_types import Interval
from eqee.signing import KeyRegistry, generate_private_key


class AegisFrontierOpeningTests(unittest.TestCase):
    def _fixture(self):
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=3, context='r1:A:v1')
        vals = (9, 5, 14)
        commitment = commit_block(desc, vals, lambda p: bytes([p + 1]) * 16)
        frontier = Frontier.initial(desc, commitment.root)
        return desc, vals, commitment, frontier

    def test_valid_progressive_opening_and_tamper_rejections(self):
        desc, vals, comm, frontier = self._fixture()
        f2 = verify_opening(frontier, comm.chunks[:2])
        self.assertEqual(f2.opened_planes, 2)
        self.assertEqual(f2.intervals, (Interval(8, 11), Interval(4, 7), Interval(12, 15)))
        f4 = verify_opening(f2, comm.chunks[2:])
        self.assertEqual(f4.opened_planes, 4)
        self.assertEqual(f4.intervals, tuple(Interval(v, v) for v in vals))

        # Tamper bit
        c0 = comm.chunks[0]
        bad_bit = replace(c0, bits=bytes([c0.bits[0] ^ 0x80]))
        with self.assertRaises(ValueError):
            verify_opening(frontier, (bad_bit,))
        # Tamper salt
        with self.assertRaises(ValueError):
            verify_opening(frontier, (replace(c0, salt=b'\xff' * 16),))
        # Tamper tail digest on final plane
        c3 = comm.chunks[3]
        with self.assertRaises(ValueError):
            verify_opening(verify_opening(frontier, comm.chunks[:3]), (replace(c3, next_digest=b'\x11' * 32),))
        # Duplicate / reorder rejected
        with self.assertRaises(ValueError):
            verify_opening(frontier, (c0, c0))
        with self.assertRaises(ValueError):
            verify_opening(frontier, (comm.chunks[1], c0))
        # Non-zero padding bit rejected (count=3, low 5 bits must be 0)
        with self.assertRaises(ValueError):
            verify_opening(frontier, (replace(c0, bits=bytes([c0.bits[0] | 0x01])),))
        # Cross-epoch / wrong context root rejected
        desc_other = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=3, context='r1:A:v2')
        f_other = Frontier.initial(desc_other, comm.root)
        with self.assertRaises(ValueError):
            verify_opening(f_other, comm.chunks[:1])

    def test_signed_root_check_reuses_c14_envelope(self):
        desc, _, comm, _ = self._fixture()
        key = generate_private_key()
        reg = KeyRegistry()
        reg.add('k1', key.public_key(), node='A', group='g1')
        hdr = FrameHeader(PROTOCOL_VERSION, 'ROOT', 'a' * 64, 'A', 1, 'ch', 'rq', 1, 0)
        payload = comm.root.encode('ascii')
        env = sign_envelope(hdr, payload, key, key_id='k1', node='A', group='g1')
        self.assertTrue(verify_signed_root(env, reg, expected_contract_id='a' * 64, expected_root=comm.root, expected_generation=0))
        self.assertFalse(verify_signed_root(env, reg, expected_contract_id='a' * 64, expected_root='0' * 64, expected_generation=0))
        reg.retire('k1')
        self.assertFalse(verify_signed_root(env, reg, expected_contract_id='a' * 64, expected_root=comm.root, expected_generation=0))
