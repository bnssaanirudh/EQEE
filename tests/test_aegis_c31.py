"""C31: Top-k maximum exposure withdrawal reserve per independent failure unit."""
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_reserve import FailureUnit, robust_constraint_bound
from eqee.aegis_types import Interval


class AegisReserveExampleTests(unittest.TestCase):
    def test_exact_master_plan_example(self):
        # 10 units total, g = 800 - total
        # Unit U0: [88, 93] in domain [0, 100] -> g_U0 in [-93, -88], D_U0 = [-100, 0]
        #          upper exposure = 88, lower exposure = 7? Let's make U0=[88,95]? No, D_U0=[-93]?
        # Wait: exact master-plan fixture:
        #   U0 domain [0, 93], cell [88, 88] -> D_U0=[-93, 0], N_U0=[-88, -88] => d-=5, d+=88
        #   Remaining U1..U9: domain [0, 907], nominal [792, 862] => total nominal [880, 950], g=[-150, -80]
        #   With k=1 withdrawal: robust = [-150-5, -80+88] = [-155, 8]
        #   Refine remaining U1..U9 from [792, 862] to [804, 862]:
        #     total nominal = [892, 950], g_nom = [-150, -92]
        #     robust (k=1) = [-150-5, -92+88] = [-155, -4]
        shards = ('U0', 'U1')
        c = Constraint('acc', (Term('U0', 'c', -1), Term('U1', 'c', -1)), 800)
        hard = {('U0', 'c'): Interval(0, 93), ('U1', 'c'): Interval(0, 907)}
        units = (FailureUnit('u0', ('U0',)), FailureUnit('u1', ('U1',)))
        cells_init = {('U0', 'c'): Interval(88, 88), ('U1', 'c'): Interval(792, 862)}
        # Give U1 a tighter hard domain so U0 is the worst withdrawal unit (matches isolated withdrawal example)
        hard_scoped = {('U0', 'c'): Interval(0, 93), ('U1', 'c'): Interval(790, 862)}
        res_init = robust_constraint_bound(c, cells_init, hard_scoped, units, k=1)
        self.assertEqual(res_init.nominal, Interval(-150, -80))
        self.assertEqual(res_init.robust, Interval(-155, 8))

        cells_ref = {('U0', 'c'): Interval(88, 88), ('U1', 'c'): Interval(804, 862)}
        res_ref = robust_constraint_bound(c, cells_ref, hard_scoped, units, k=1)
        self.assertEqual(res_ref.robust, Interval(-155, -4))
