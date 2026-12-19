"""C28: Exact projected linear extrema for mixed-sign coefficients."""
from itertools import product
import random
import unittest

from eqee.aegis_constraints import Constraint, Term, project_bounds
from eqee.aegis_types import Interval


class AegisProjectedExtremaTests(unittest.TestCase):
    def test_mixed_sign_projected_extrema_matches_oracle(self):
        rng = random.Random(20261228)
        for _ in range(200):
            n = rng.randint(2, 4)
            cells = {(f'S{i}', 'f'): Interval(rng.randint(0, 2), rng.randint(2, 4)) for i in range(n)}
            terms = tuple(Term(f'S{i}', 'f', rng.choice((-3, -2, -1, 1, 2, 3))) for i in range(n))
            offset = rng.randint(-10, 10)
            c = Constraint('p', terms, offset)
            # Project onto fixed shard S0 while varying others
            fixed_s0 = rng.randint(cells[('S0', 'f')].lo, cells[('S0', 'f')].hi)
            got = project_bounds(c, cells, fixed={('S0', 'f'): fixed_s0})
            ranges = [
                [fixed_s0] if i == 0 else range(cells[(f'S{i}', 'f')].lo, cells[(f'S{i}', 'f')].hi + 1)
                for i in range(n)
            ]
            vals = [offset + sum(t.coefficient * x for t, x in zip(terms, pt)) for pt in product(*ranges)]
            self.assertEqual(got, Interval(min(vals), max(vals)))
        # Out-of-cell fixed value rejected
        with self.assertRaises(ValueError):
            project_bounds(
                Constraint('p', (Term('S0', 'f', 1),), 0),
                {('S0', 'f'): Interval(1, 3)},
                fixed={('S0', 'f'): 4},
            )
