"""C25: Root support/field domain checks and trust eligibility."""
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_contract import FieldSpec, ShardSpec
from eqee.aegis_frontier import Frontier, validate_root_support, verify_opening
from eqee.aegis_types import Interval


class AegisRootSupportTests(unittest.TestCase):
    def test_impossible_count_or_wrong_support_rejected(self):
        shard = ShardSpec('A', ('m1', 'm2', 'm3'), (FieldSpec('correct_count', Interval(0, 3), Fraction(1), True),))
        desc_ok = BlockDescriptor(width=2, offset=0, scale=Fraction(1), count=1, context='r:A')
        comm_ok = commit_block(desc_ok, (3,), lambda p: bytes([p]) * 16)
        f_ok = verify_opening(Frontier.initial(desc_ok, comm_ok.root), comm_ok.chunks)
        validate_root_support(f_ok, shard, ('correct_count',))
        # Committed value 4 exceeds shard support 3 -> rejected once opened (even in a valid 3-bit block)
        desc_wide = BlockDescriptor(width=3, offset=0, scale=Fraction(1), count=1, context='r:A:wide')
        comm_bad = commit_block(desc_wide, (4,), lambda p: bytes([p]) * 16)
        f_bad = verify_opening(Frontier.initial(desc_wide, comm_bad.root), comm_bad.chunks)
        with self.assertRaises(ValueError):
            validate_root_support(f_bad, shard, ('correct_count',))
        # Wrong field count mismatch rejected
        with self.assertRaises(ValueError):
            validate_root_support(f_ok, shard, ('correct_count', 'extra_count'))
        # Unverified commitment cannot claim trust_eligible
        unverified = Frontier.initial(desc_ok, comm_ok.root, trust_eligible=False)
        with self.assertRaises(ValueError):
            validate_root_support(unverified, shard, ('correct_count',), require_trusted=True)
