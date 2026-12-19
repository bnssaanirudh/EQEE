"""C19: Independent brute-force tiny integer box oracle (fixed seed).

Never calls scale_interval/add_intervals/constraint_bounds to compute truth:
explicitly enumerates every integer point in the Cartesian product box.
"""
from itertools import product
import random
import unittest

from eqee.aegis_constraints import Constraint, Term, classify, constraint_bounds
from eqee.aegis_types import DecisionStatus, Interval


class AegisBoxOracleTests(unittest.TestCase):
    def test_independent_bruteforce_mixed_sign_and_missing(self):
        rng = random.Random(20261219)
        total_constraints = 0
        total_points = 0
        pass_count = 0
        fail_count = 0
        abstain_count = 0
        for trial in range(400):
            n_fields = rng.randint(1, 4)
            names = [(f'S{i}', 'f') for i in range(n_fields)]
            hard_domains = {}
            cells = {}
            for key in names:
                d_lo = 0
                d_hi = rng.randint(1, 4)
                hard_domains[key] = (d_lo, d_hi)
                # Either observed sub-interval or missing (full hard domain)
                if rng.random() < 0.35:
                    cells[key] = (d_lo, d_hi)
                else:
                    a = rng.randint(d_lo, d_hi)
                    b = rng.randint(a, d_hi)
                    cells[key] = (a, b)
            n_constraints = rng.randint(1, 3)
            impl_bounds = {}
            oracle_all_le_zero = True
            oracle_any_gt_zero = False
            for c_idx in range(n_constraints):
                terms = []
                raw_terms = []
                for key in names:
                    coeff = rng.choice((-3, -2, -1, 1, 2, 3))
                    terms.append(Term(key[0], key[1], coeff))
                    raw_terms.append((key, coeff))
                offset = rng.randint(-12, 12)
                constraint = Constraint(f'g{c_idx}', tuple(terms), offset)
                cell_intervals = {k: Interval(v[0], v[1]) for k, v in cells.items()}
                got = constraint_bounds(constraint, cell_intervals)
                impl_bounds[constraint.constraint_id] = got

                # Independent brute-force enumeration over the integer box
                ranges = [range(cells[k][0], cells[k][1] + 1) for k, _ in raw_terms]
                true_min = None
                true_max = None
                for point in product(*ranges):
                    val = offset
                    for (_, coeff), x in zip(raw_terms, point):
                        val += coeff * x
                    true_min = val if true_min is None else min(true_min, val)
                    true_max = val if true_max is None else max(true_max, val)
                    total_points += 1
                self.assertEqual(got.lo, true_min)
                self.assertEqual(got.hi, true_max)
                if true_max > 0:
                    oracle_all_le_zero = False
                if true_min > 0:
                    oracle_any_gt_zero = True
                total_constraints += 1

            status = classify(impl_bounds)
            if status == DecisionStatus.PASS:
                self.assertTrue(oracle_all_le_zero, 'false deterministic PASS detected')
                pass_count += 1
            elif status == DecisionStatus.FAIL:
                self.assertTrue(oracle_any_gt_zero, 'false deterministic FAIL detected')
                fail_count += 1
            else:
                self.assertFalse(oracle_all_le_zero)
                self.assertFalse(oracle_any_gt_zero)
                abstain_count += 1

        self.assertGreater(pass_count, 0)
        self.assertGreater(fail_count, 0)
        self.assertGreater(abstain_count, 0)
        print(
            f'\nC19 box oracle: 400 trials, {total_constraints} constraints, '
            f'{total_points} box points, PASS={pass_count}, FAIL={fail_count}, '
            f'ABSTAIN={abstain_count}, false_PASS=0'
        )
