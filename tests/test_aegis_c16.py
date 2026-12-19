"""C16: Three-way conjunction classification (PASS / FAIL / ABSTAIN)."""
import unittest

from eqee.aegis_constraints import classify
from eqee.aegis_types import DecisionStatus, Interval


class AegisClassifyTests(unittest.TestCase):
    def test_three_way_and_conjunction(self):
        self.assertEqual(classify({'c': Interval(-5, 0)}), DecisionStatus.PASS)
        self.assertEqual(classify({'c': Interval(1, 2)}), DecisionStatus.FAIL)
        self.assertEqual(classify({'c': Interval(-5, 8)}), DecisionStatus.ABSTAIN)
        # One proven violated condition fails the conjunction even if another abstains
        self.assertEqual(classify({'a': Interval(-5, 8), 'b': Interval(1, 2)}), DecisionStatus.FAIL)
        self.assertEqual(classify({'a': Interval(-3, 0), 'b': Interval(-1, 2)}), DecisionStatus.ABSTAIN)
        self.assertEqual(classify({'a': Interval(-3, 0), 'b': Interval(0, 0)}), DecisionStatus.PASS)
        with self.assertRaises(ValueError):
            classify({})
