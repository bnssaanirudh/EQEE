"""C15: Sign-aware exact integer linear constraint_bounds evaluation."""
from fractions import Fraction
import unittest

from eqee.aegis_constraints import Constraint, Term, constraint_bounds
from eqee.aegis_types import Interval


class AegisConstraintBoundsTests(unittest.TestCase):
    def test_exact_bound_and_mixed_sign(self):
        # g = 800 - correct, correct in [792, 805] => [-5, 8]
        c = Constraint('acc', (Term('A', 'correct_count', -1),), 800)
        iv = constraint_bounds(c, {('A', 'correct_count'): Interval(792, 805)})
        self.assertEqual(iv, Interval(-5, 8))
        # Mixed sign: g = 2*x - 3*y + 4, x in [1, 3], y in [0, 2]
        # min = 2*1 - 3*2 + 4 = 0; max = 2*3 - 3*0 + 4 = 10
        m = Constraint('mix', (Term('A', 'x', 2), Term('B', 'y', -3)), 4)
        self.assertEqual(constraint_bounds(m, {('A', 'x'): Interval(1, 3), ('B', 'y'): Interval(0, 2)}), Interval(0, 10))

    def test_missing_cell_and_incompatible_scales_rejected(self):
        c = Constraint('mix', (Term('A', 'x', 1), Term('B', 'y', 1)), 0)
        with self.assertRaises(ValueError):
            constraint_bounds(c, {('A', 'x'): Interval(0, 1)})
        with self.assertRaises(ValueError):
            constraint_bounds(
                c,
                {('A', 'x'): Interval(0, 1), ('B', 'y'): Interval(0, 1)},
                field_scales={('A', 'x'): Fraction(1, 10), ('B', 'y'): Fraction(1, 100)},
            )
