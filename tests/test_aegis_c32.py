"""C32: Grouping all fields per independent failure unit; no double-counting missing."""
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_reserve import FailureUnit, robust_constraint_bound
from eqee.aegis_types import Interval


class AegisReserveGroupingTests(unittest.TestCase):
    def test_unit_grouping_missing_and_k_bounds(self):
        # Single unit u0 owns BOTH field f1 and f2 on shard A (opposing signs!)
        c = Constraint('g', (Term('A', 'f1', 2), Term('A', 'f2', -3), Term('B', 'f1', 1)), 0)
        hard = {('A', 'f1'): Interval(0, 4), ('A', 'f2'): Interval(0, 4), ('B', 'f1'): Interval(0, 4)}
        cells = {('A', 'f1'): Interval(2, 2), ('A', 'f2'): Interval(2, 2), ('B', 'f1'): Interval(2, 2)}
        units = (FailureUnit('u0', ('A',)), FailureUnit('u1', ('B',)))
        # k=0 equals nominal exactly
        r0 = robust_constraint_bound(c, cells, hard, units, k=0)
        self.assertEqual(r0.robust, r0.nominal)
        # k=1 withdraws u0 (both f1 & f2 together: D_u0 = [-12, 8], N_u0 = [-2, -2] => d-=10, d+=10)
        # vs u1 (D_u1 = [0, 4], N_u1 = [2, 2] => d-=2, d+=2). Must pick u0 ONCE, not double-count f1 & f2!
        r1 = robust_constraint_bound(c, cells, hard, units, k=1)
        self.assertEqual(r1.nominal, Interval(0, 0))
        self.assertEqual(r1.robust, Interval(-10, 10))
        # Already-missing unit u0 has zero additional exposure
        cells_missing = {('A', 'f1'): Interval(0, 4), ('A', 'f2'): Interval(0, 4), ('B', 'f1'): Interval(2, 2)}
        rm = robust_constraint_bound(c, cells_missing, hard, units, k=1)
        # Only u1 can widen further (d-=2, d+=2)
        self.assertEqual(rm.robust, Interval(rm.nominal.lo - 2, rm.nominal.hi + 2))
        # k < 0 rejected; duplicate shard ownership rejected
        with self.assertRaises(ValueError):
            robust_constraint_bound(c, cells, hard, units, k=-1)
        with self.assertRaises(ValueError):
            robust_constraint_bound(c, cells, hard, (FailureUnit('x', ('A',)), FailureUnit('y', ('A',))), k=1)
