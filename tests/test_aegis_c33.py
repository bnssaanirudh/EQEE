"""C33: Exhaustive small-box subset oracle matching robust top-k withdrawal bounds."""
from itertools import combinations, product
import random
import unittest

from eqee.aegis_constraints import Constraint, Term, constraint_bounds
from eqee.aegis_reserve import FailureUnit, robust_constraint_bound
from eqee.aegis_types import Interval


class AegisReserveOracleTests(unittest.TestCase):
    def test_exhaustive_subset_oracle(self):
        rng = random.Random(20261233)
        comparisons = 0
        for _ in range(250):
            n_units = rng.randint(1, 4)
            shards = [f'S{i}' for i in range(n_units)]
            units = tuple(FailureUnit(f'u{i}', (shards[i],)) for i in range(n_units))
            hard = {}
            cells = {}
            terms = []
            for s in shards:
                for fname in ('f0', 'f1'):
                    hi = rng.randint(1, 3)
                    hard[(s, fname)] = Interval(0, hi)
                    a = rng.randint(0, hi)
                    b = rng.randint(a, hi)
                    cells[(s, fname)] = Interval(a, b)
                    terms.append(Term(s, fname, rng.choice((-2, -1, 1, 2))))
            offset = rng.randint(-6, 6)
            c = Constraint('g', tuple(terms), offset)
            k = rng.randint(0, n_units)
            got = robust_constraint_bound(c, cells, hard, units, k=k)
            # Exhaustive subset enumeration over all withdrawal subsets |W| <= k
            true_lo = None
            true_hi = None
            for r in range(k + 1):
                for drop in combinations(range(n_units), r):
                    drop_shards = {shards[i] for i in drop}
                    scen_cells = {
                        key: (hard[key] if key[0] in drop_shards else cells[key])
                        for key in hard
                    }
                    iv = constraint_bounds(c, scen_cells)
                    true_lo = iv.lo if true_lo is None else min(true_lo, iv.lo)
                    true_hi = iv.hi if true_hi is None else max(true_hi, iv.hi)
                    comparisons += 1
            self.assertEqual(got.robust, Interval(true_lo, true_hi))
        print(f'\nC33 reserve subset oracle: 250 cases, {comparisons} scenario comparisons, mismatches=0')
