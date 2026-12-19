"""C88: 300 small exact paired contingency oracle cases including infeasible cells."""
import random
import unittest

from eqee.aegis_paired import joint_paired_delta_bounds
from eqee.aegis_types import Interval


class AegisPairedOracleTests(unittest.TestCase):
    def test_300_exact_paired_cases_against_bruteforce(self):
        rng = random.Random(20261288)
        infeasible = 0
        feasible = 0
        for _ in range(300):
            N = rng.randint(2, 8)
            def rand_iv():
                a = rng.randint(0, N)
                b = rng.randint(a, N)
                return Interval(a, b)
            old_iv, new_iv, imp_iv, reg_iv = rand_iv(), rand_iv(), rand_iv(), rand_iv()
            got = joint_paired_delta_bounds(N, old_iv, new_iv, imp_iv, reg_iv)
            # Exhaustive brute-force over all valid (n00, n01, n10, n11) summing to N
            deltas = []
            for n01 in range(imp_iv.lo, imp_iv.hi + 1):
                for n10 in range(reg_iv.lo, reg_iv.hi + 1):
                    if n01 + n10 > N:
                        continue
                    for n11 in range(0, N - n01 - n10 + 1):
                        if old_iv.lo <= n10 + n11 <= old_iv.hi and new_iv.lo <= n01 + n11 <= new_iv.hi:
                            deltas.append(n01 - n10)
            if not deltas:
                self.assertIsNone(got)
                infeasible += 1
            else:
                self.assertEqual(got, Interval(min(deltas), max(deltas)))
                feasible += 1
        self.assertGreater(infeasible, 0)
        self.assertGreater(feasible, 0)
        print(f'\nC88 paired oracle: 300 cases (feasible={feasible}, infeasible={infeasible}), mismatches=0')
