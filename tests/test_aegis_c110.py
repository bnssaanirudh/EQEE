"""C110: Exhaustive arithmetic oracle reproducing the Aegis reference suite."""
from fractions import Fraction
from itertools import combinations, product
from math import comb
import unittest

from eqee.aegis_audit import audit_interval, upper_disagreements


class AegisExhaustiveOracleTests(unittest.TestCase):
    def test_exact_hypergeometric_coverage_5352_cases(self):
        cases = 0
        worst = Fraction(0)
        for n in range(1, 17):
            for m in range(n + 1):
                for d in range(n + 1):
                    for alpha in (Fraction(1, 20), Fraction(1, 10), Fraction(1, 4)):
                        bad = Fraction(0)
                        for x in range(max(0, m - (n - d)), min(m, d) + 1):
                            if upper_disagreements(n, m, x, alpha) < d:
                                bad += Fraction(comb(d, x) * comb(n - d, m - x), comb(n, m))
                        self.assertLessEqual(bad, alpha)
                        worst = max(worst, bad)
                        cases += 1
        self.assertEqual(cases, 5352)
        self.assertLessEqual(worst, Fraction(1, 4))

    def test_covered_world_interval_containment_36392_cases(self):
        cases = 0
        for n in range(1, 6):
            for r in product((0, 1), repeat=n):
                sum_r = sum(r)
                for t in product((0, 1), repeat=n):
                    sum_t = sum(t)
                    d = sum(a != b for a, b in zip(r, t))
                    for m in range(n + 1):
                        for indices in combinations(range(n), m):
                            sample = [(i, r[i], t[i]) for i in indices]
                            x = sum(r[i] != t[i] for i in indices)
                            alpha = Fraction(1, 4)
                            if d <= upper_disagreements(n, m, x, alpha):
                                iv = audit_interval(n, sum_r, sample, alpha)
                                self.assertLessEqual(iv.lo, sum_t)
                                self.assertLessEqual(sum_t, iv.hi)
                                cases += 1
        self.assertEqual(cases, 36392)
