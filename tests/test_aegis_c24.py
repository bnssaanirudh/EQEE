"""C24: 100 x 19-field reference vectors progressive narrowing and terminal digest."""
from fractions import Fraction
import random
import unittest

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frontier import Frontier, verify_opening
from eqee.aegis_types import Interval


class AegisVectorPrefixTests(unittest.TestCase):
    def test_100_by_19_vectors_nested_and_exact(self):
        rng = random.Random(20261224)
        for idx in range(100):
            desc = BlockDescriptor(width=8, offset=0, scale=Fraction(1), count=19, context=f'vec:{idx}')
            values = tuple(rng.randrange(256) for _ in range(19))
            comm = commit_block(desc, values, lambda p, i=idx: rng.randbytes(16))
            frontier = Frontier.initial(desc, comm.root)
            prev_intervals = frontier.intervals
            for p in range(8):
                nxt = verify_opening(frontier, (comm.chunks[p],))
                for old_iv, cur_iv, truth in zip(prev_intervals, nxt.intervals, values):
                    self.assertTrue(old_iv.lo <= cur_iv.lo <= truth <= cur_iv.hi <= old_iv.hi)
                prev_intervals = nxt.intervals
                frontier = nxt
            self.assertEqual(frontier.intervals, tuple(Interval(v, v) for v in values))
            # Re-applying already-opened plane (non-nested/duplicate) rejected
            with self.assertRaises(ValueError):
                verify_opening(frontier, (comm.chunks[0],))
