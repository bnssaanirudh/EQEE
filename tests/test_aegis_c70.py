"""C70: 1,000 independent randomized scenario oracle cases."""
from itertools import combinations
import random
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_paths import EvidencePath
from eqee.aegis_scenarios import ScenarioFamily, evaluate_scenarios
from eqee.aegis_types import Interval


class AegisScenarioOracleTests(unittest.TestCase):
    def test_1000_independent_scenario_cases(self):
        rng = random.Random(20261270)
        dom_pool = ('R', 'Q', 'W', 'Z')
        lin = '1' * 64
        for case_idx in range(1000):
            n_doms = rng.randint(2, 4)
            doms = dom_pool[:n_doms]
            k = rng.randint(0, min(2, n_doms))
            n_shards = rng.randint(2, 3)
            shards = [f'S{i}' for i in range(n_shards)]
            hard = {(s, 'f'): Interval(0, 10) for s in shards}
            paths_by_shard = {}
            for s in shards:
                p_list = []
                for p_idx in range(rng.randint(1, 2)):
                    a = rng.randint(0, 10)
                    b = rng.randint(a, 10)
                    deps = frozenset(rng.sample(doms, rng.randint(1, 2)))
                    p_list.append(EvidencePath(f'{s}_p{p_idx}', s, 1, {'f': Interval(a, b)}, deps, f'prov-{p_idx}', lin))
                paths_by_shard[s] = p_list
            c = Constraint('sum', tuple(Term(s, 'f', 1) for s in shards), 0)
            fam = ScenarioFamily(frozenset(doms), max_failures=k)
            got = evaluate_scenarios((c,), paths_by_shard, hard, fam)

            # Independent naive enumeration
            contradicted = False
            exp_lo = None
            exp_hi = None
            for r in range(k + 1):
                for fail_tuple in combinations(doms, r):
                    F = frozenset(fail_tuple)
                    s_lo = s_hi = 0
                    for s in shards:
                        surv = [p.cells['f'] for p in paths_by_shard[s] if not (p.requires & F)]
                        lo = max([0] + [iv.lo for iv in surv])
                        hi = min([10] + [iv.hi for iv in surv])
                        if lo > hi:
                            contradicted = True
                            break
                        s_lo += lo
                        s_hi += hi
                    if contradicted:
                        break
                    exp_lo = s_lo if exp_lo is None else min(exp_lo, s_lo)
                    exp_hi = s_hi if exp_hi is None else max(exp_hi, s_hi)
                if contradicted:
                    break
            if contradicted:
                self.assertEqual(got.reason, 'path_contradiction')
            else:
                self.assertEqual(got.robust['sum'], Interval(exp_lo, exp_hi))
        print('\nC70 scenario oracle: 1000 independent cases, mismatches=0')
