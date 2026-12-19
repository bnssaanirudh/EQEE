"""C34: Multi-constraint three-way robust evaluation."""
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_reserve import FailureUnit, robust_evaluate
from eqee.aegis_types import DecisionStatus, Interval


class AegisMultiConstraintRobustTests(unittest.TestCase):
    def test_one_violated_fails_uncertain_abstains_all_pass_passes(self):
        c1 = Constraint('c1', (Term('A', 'x', -1), Term('B', 'x', -1)), 10)
        c2 = Constraint('c2', (Term('A', 'x', -1),), 2)
        hard = {('A', 'x'): Interval(0, 10), ('B', 'x'): Interval(0, 10)}
        units = (FailureUnit('u0', ('A',)), FailureUnit('u1', ('B',)))

        # c1 robust uncertain [-10, 0] (with k=0), c2 strictly violated [1, 1] -> FAIL
        r_fail = robust_evaluate(
            (c1, c2),
            {('A', 'x'): Interval(1, 1), ('B', 'x'): Interval(9, 9)},
            hard, units, k=0,
        )
        self.assertEqual(r_fail.robust_status, DecisionStatus.FAIL)
        # c1 passes nominally, fails robust under k=1 withdrawal; c2 passes -> ABSTAIN
        r_abs = robust_evaluate(
            (c1, c2),
            {('A', 'x'): Interval(6, 6), ('B', 'x'): Interval(6, 6)},
            hard, units, k=1,
        )
        self.assertEqual(r_abs.nominal_status, DecisionStatus.PASS)
        self.assertEqual(r_abs.robust_status, DecisionStatus.ABSTAIN)
        # With k=0 both pass -> PASS
        r_pass = robust_evaluate(
            (c1, c2),
            {('A', 'x'): Interval(6, 6), ('B', 'x'): Interval(6, 6)},
            hard, units, k=0,
        )
        self.assertEqual(r_pass.robust_status, DecisionStatus.PASS)
