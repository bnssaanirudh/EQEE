"""C29: Exact rational group recall and F1 constraints with zero-denominator abstention."""
from fractions import Fraction
import unittest

from eqee.aegis_constraints import (
    classify,
    compile_f1_constraint,
    compile_group_recall_constraint,
    constraint_bounds,
    f1_interval_bound,
    group_recall_interval_bound,
)
from eqee.aegis_types import DecisionStatus, Interval


class AegisRecallF1Tests(unittest.TestCase):
    def test_exact_recall_and_f1_fixtures(self):
        # TP=8, FN=2, FP=4 -> recall = 8/10 = 4/5, F1 = 16 / (16 + 4 + 2) = 16/22 = 8/11
        rc = compile_group_recall_constraint('rec_g0', ('A',), Fraction(4, 5))
        cells_ok = {('A', 'tp'): Interval(8, 8), ('A', 'fn'): Interval(2, 2), ('A', 'fp'): Interval(4, 4)}
        self.assertEqual(classify({'rec_g0': constraint_bounds(rc, cells_ok)}), DecisionStatus.PASS)
        self.assertEqual(group_recall_interval_bound(Interval(8, 8), Interval(2, 2)), (Fraction(4, 5), Fraction(4, 5)))
        self.assertEqual(f1_interval_bound(Interval(8, 8), Interval(4, 4), Interval(2, 2)), (Fraction(8, 11), Fraction(8, 11)))

        f1c = compile_f1_constraint('f1_ge_8_11', ('A',), Fraction(8, 11))
        self.assertEqual(classify({'f1_ge_8_11': constraint_bounds(f1c, cells_ok)}), DecisionStatus.PASS)
        cells_bad = {('A', 'tp'): Interval(7, 7), ('A', 'fn'): Interval(3, 3), ('A', 'fp'): Interval(4, 4)}
        self.assertEqual(classify({'f1_ge_8_11': constraint_bounds(f1c, cells_bad)}), DecisionStatus.FAIL)

    def test_zero_denominator_returns_none_or_abstain(self):
        self.assertIsNone(group_recall_interval_bound(Interval(0, 0), Interval(0, 0)))
        self.assertIsNone(f1_interval_bound(Interval(0, 0), Interval(0, 0), Interval(0, 0)))
