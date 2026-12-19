"""C86-C87, C89-C90: Paired counts, exact [4,12] delta example, separate gate, margin bound."""
from fractions import Fraction
import unittest

from eqee.aegis_paired import (
    PairedCounts,
    evaluate_paired_release_gate,
    joint_paired_delta_bounds,
    transfer_margin_same_argmax,
    validate_paired_total,
)
from eqee.aegis_types import DecisionStatus, Interval


class AegisPairedTests(unittest.TestCase):
    def test_paired_counts_and_exact_c87_example(self):
        pc = PairedCounts(n00=120, n01=26, n10=18, n11=836)
        validate_paired_total(pc, 1000)
        self.assertEqual(pc.old_correct, 854)
        self.assertEqual(pc.new_correct, 862)
        self.assertEqual(pc.delta, 8)
        with self.assertRaises(ValueError):
            validate_paired_total(pc, 999)
        with self.assertRaises(ValueError):
            PairedCounts(-1, 0, 0, 1)
        with self.assertRaises(ValueError):
            PairedCounts(True, 0, 0, 1)

        # C87: N=1000, old[810,850], new[820,860], improved[24,28], regressed[16,20] => [4,12]
        bounds = joint_paired_delta_bounds(
            1000,
            Interval(810, 850),
            Interval(820, 860),
            Interval(24, 28),
            Interval(16, 20),
        )
        self.assertEqual(bounds, Interval(4, 12))

    def test_separate_release_gates_and_margin_guard(self):
        # Delta PASS alone cannot authorize deployment when absolute or group fails/abstains
        self.assertEqual(
            evaluate_paired_release_gate(
                absolute_status=DecisionStatus.ABSTAIN,
                delta_status=DecisionStatus.PASS,
                group_status=DecisionStatus.PASS,
            ),
            DecisionStatus.ABSTAIN,
        )
        self.assertEqual(
            evaluate_paired_release_gate(
                absolute_status=DecisionStatus.FAIL,
                delta_status=DecisionStatus.PASS,
                group_status=DecisionStatus.PASS,
            ),
            DecisionStatus.FAIL,
        )
        self.assertEqual(
            evaluate_paired_release_gate(
                absolute_status=DecisionStatus.PASS,
                delta_status=DecisionStatus.PASS,
                group_status=DecisionStatus.PASS,
            ),
            DecisionStatus.PASS,
        )
        # C90: margin > 2*epsilon strictly; None (unknown) returns False
        self.assertTrue(transfer_margin_same_argmax(Fraction(5, 10), Fraction(2, 10)))
        self.assertFalse(transfer_margin_same_argmax(Fraction(4, 10), Fraction(2, 10)))
        self.assertFalse(transfer_margin_same_argmax(None, Fraction(1, 10)))
        self.assertFalse(transfer_margin_same_argmax(Fraction(5, 10), None))
