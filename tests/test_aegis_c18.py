"""C18: Exact rational accuracy and bounded/clipped loss constraint compilation."""
from fractions import Fraction
import unittest

from eqee.aegis_constraints import (
    classify,
    compile_accuracy_constraint,
    compile_bounded_loss_constraint,
    constraint_bounds,
)
from eqee.aegis_contract import FieldSpec, ShardSpec
from eqee.aegis_types import DecisionStatus, Interval


class AegisRationalMetricTests(unittest.TestCase):
    def test_exact_rational_accuracy_boundaries(self):
        shards = (
            ShardSpec('A', tuple(f'a{i}' for i in range(600)),
                      (FieldSpec('correct_count', Interval(0, 600), Fraction(1), True),)),
            ShardSpec('B', tuple(f'b{i}' for i in range(400)),
                      (FieldSpec('correct_count', Interval(0, 400), Fraction(1), True),)),
        )
        c = compile_accuracy_constraint('acc_80', shards, Fraction(4, 5))
        # 800/1000 passes
        pass_cells = {('A', 'correct_count'): Interval(480, 480), ('B', 'correct_count'): Interval(320, 320)}
        self.assertEqual(classify({'acc_80': constraint_bounds(c, pass_cells)}), DecisionStatus.PASS)
        # 799/1000 fails
        fail_cells = {('A', 'correct_count'): Interval(479, 479), ('B', 'correct_count'): Interval(320, 320)}
        self.assertEqual(classify({'acc_80': constraint_bounds(c, fail_cells)}), DecisionStatus.FAIL)
        # Zero denominator and out-of-range thresholds rejected
        with self.assertRaises(ValueError):
            compile_accuracy_constraint('empty', (), Fraction(4, 5))
        for bad in (Fraction(-1, 10), Fraction(11, 10), 0.8):
            with self.assertRaises(ValueError):
                compile_accuracy_constraint('bad', shards, bad)

    def test_bounded_clipped_loss_requires_enforced_domain_and_scale(self):
        scale = Fraction(1, 100)
        max_loss = Fraction(2, 1)  # clipped to [0, 2] per sample => scaled int [0, 200] per sample
        shards = (
            ShardSpec('A', ('a0', 'a1'),
                      (FieldSpec('loss_sum', Interval(0, 400), scale, True),)),
            ShardSpec('B', ('b0', 'b1'),
                      (FieldSpec('loss_sum', Interval(0, 400), scale, True),)),
        )
        # Mean loss <= 1/2 (0.5): sum scaled ints <= 200 across N=4
        c = compile_bounded_loss_constraint('loss_half', shards, Fraction(1, 2), max_loss, field_scale=scale)
        ok_cells = {('A', 'loss_sum'): Interval(100, 100), ('B', 'loss_sum'): Interval(100, 100)}
        self.assertEqual(classify({'loss_half': constraint_bounds(c, ok_cells)}), DecisionStatus.PASS)
        bad_cells = {('A', 'loss_sum'): Interval(101, 101), ('B', 'loss_sum'): Interval(100, 100)}
        self.assertEqual(classify({'loss_half': constraint_bounds(c, bad_cells)}), DecisionStatus.FAIL)
        # Unclipped domain exceeding support * max_loss rejected
        unbounded = (
            ShardSpec('A', ('a0', 'a1'),
                      (FieldSpec('loss_sum', Interval(0, 401), scale, True),)),
        )
        with self.assertRaises(ValueError):
            compile_bounded_loss_constraint('bad', unbounded, Fraction(1, 2), max_loss, field_scale=scale)
        # Mismatched scale rejected
        with self.assertRaises(ValueError):
            compile_bounded_loss_constraint('bad', shards, Fraction(1, 2), max_loss, field_scale=Fraction(1, 10))
