"""C27: Version CAS, new-epoch correction widening to hard domain, and quarantine."""
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frontier import FrontierRegistry
from eqee.aegis_types import Interval


class AegisFrontierRegistryTests(unittest.TestCase):
    def test_version_cas_stale_rejection_and_quarantine_widening(self):
        reg = FrontierRegistry()
        d1 = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=1, context='r1:A:v1')
        c1 = commit_block(d1, (9,), lambda p: bytes([p + 1]) * 16)
        reg.register_root('A', version=1, descriptor=d1, root=c1.root, hard_domains=(Interval(0, 10),))
        reg.apply_opening('A', expected_version=1, chunks=c1.chunks)
        self.assertEqual(reg.effective_intervals('A'), (Interval(9, 9),))

        # New epoch version 2 replaces version 1 and widens back to declared hard domain
        d2 = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=1, context='r1:A:v2')
        c2 = commit_block(d2, (6,), lambda p: bytes([p + 9]) * 16)
        reg.register_root('A', version=2, descriptor=d2, root=c2.root, hard_domains=(Interval(0, 10),))
        self.assertEqual(reg.effective_intervals('A'), (Interval(0, 10),))
        # Stale version 1 proof rejected
        with self.assertRaises(ValueError):
            reg.apply_opening('A', expected_version=1, chunks=c1.chunks)
        # Valid version 2 proof narrows cleanly
        reg.apply_opening('A', expected_version=2, chunks=c2.chunks)
        self.assertEqual(reg.effective_intervals('A'), (Interval(6, 6),))
        # Quarantine widens back to declared hard domain
        reg.quarantine('A', reason='witness_fault')
        self.assertEqual(reg.effective_intervals('A'), (Interval(0, 10),))
        with self.assertRaises(ValueError):
            reg.apply_opening('A', expected_version=2, chunks=c2.chunks)
