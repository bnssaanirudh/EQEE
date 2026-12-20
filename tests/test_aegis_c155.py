"""C155: Independent oracle counterexample verification for security invariants."""
from fractions import Fraction
from math import comb
import unittest

from eqee.aegis_audit import upper_disagreements
from eqee.aegis_constraints import Constraint, Term, classify, constraint_bounds
from eqee.aegis_types import DecisionStatus, Interval


class AegisSecurityOracleTests(unittest.TestCase):
    def test_independent_counterexample_oracles(self):
        # Independent naive hypergeometric check confirming zero violation across prime N.
        for n in (7, 11, 13):
            for m in (1, n // 2, n):
                for alpha in (Fraction(1, 10), Fraction(1, 4)):
                    for d in range(n + 1):
                        tail = Fraction(0)
                        for x in range(max(0, m - (n - d)), min(m, d) + 1):
                            if upper_disagreements(n, m, x, alpha) < d:
                                tail += Fraction(comb(d, x) * comb(n - d, m - x), comb(n, m))
                        self.assertLessEqual(tail, alpha)

        # Counterexample: naive sign-agnostic bound [lo,hi] would miss negative coefficient inversion.
        c = Constraint('mix', (Term('A', 'x', 2), Term('B', 'y', -3)), 1)
        b = constraint_bounds(c, {('A', 'x'): Interval(1, 4), ('B', 'y'): Interval(0, 5)})
        # True min: 1 + 2*1 - 3*5 = -12; True max: 1 + 2*4 - 3*0 = 9.
        self.assertEqual(b, Interval(-12, 9))
        self.assertEqual(classify({'mix': b}), DecisionStatus.ABSTAIN)
