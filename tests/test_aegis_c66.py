"""C66-C69: Bounded scenario enumeration, cap overflow ABSTAIN, pruning, solver safety."""
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_paths import EvidencePath
from eqee.aegis_scenarios import (
    ScenarioFamily,
    evaluate_scenarios,
    prune_maximal_monotone,
    safe_solver_lower_bound,
)
from eqee.aegis_types import DecisionStatus, Interval, Limits


class AegisScenariosTests(unittest.TestCase):
    def _three_shard_fixture(self, *, with_backup_w=False):
        lin = {'A': '1' * 64, 'B': '2' * 64, 'C': '3' * 64}
        hard = {
            ('A', 'correct_count'): Interval(0, 100),
            ('B', 'correct_count'): Interval(0, 100),
            ('C', 'correct_count'): Interval(0, 100),
        }
        paths = {
            'A': [EvidencePath('pA', 'A', 1, {'correct_count': Interval(92, 94)}, frozenset({'R'}), 'run-r', lin['A'])],
            'B': [EvidencePath('pB', 'B', 1, {'correct_count': Interval(93, 95)}, frozenset({'R'}), 'run-r', lin['B'])],
            'C': [EvidencePath('pC', 'C', 1, {'correct_count': Interval(94, 96)}, frozenset({'Q'}), 'run-q', lin['C'])],
        }
        if with_backup_w:
            paths['A'].append(EvidencePath('pAW', 'A', 1, {'correct_count': Interval(91, 95)}, frozenset({'W'}), 'run-w', lin['A']))
        c = Constraint('acc_180', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1), Term('C', 'correct_count', -1)), 180)
        return (c,), paths, hard

    def test_before_94_after_185_291_over_unique_300(self):
        c, paths_before, hard = self._three_shard_fixture(with_backup_w=False)
        fam = ScenarioFamily(frozenset({'R', 'Q', 'W'}), max_failures=1)
        res_before = evaluate_scenarios(c, paths_before, hard, fam)
        # Sum constraint directly for exact count interval [94, 296]
        sum_c = (Constraint('sum', (Term('A', 'correct_count', 1), Term('B', 'correct_count', 1), Term('C', 'correct_count', 1)), 0),)
        sum_before = evaluate_scenarios(sum_c, paths_before, hard, fam)
        self.assertEqual(sum_before.robust['sum'].lo, 94)
        self.assertEqual(res_before.status, DecisionStatus.ABSTAIN)

        _, paths_after, _ = self._three_shard_fixture(with_backup_w=True)
        res_after = evaluate_scenarios(c, paths_after, hard, fam)
        sum_after = evaluate_scenarios(sum_c, paths_after, hard, fam)
        self.assertEqual(sum_after.robust['sum'], Interval(185, 291))
        self.assertEqual(res_after.status, DecisionStatus.PASS)

        # Monotone pruning matches full enumeration exactly
        pruned = evaluate_scenarios(sum_c, paths_after, hard, fam, use_monotone_pruning=True)
        self.assertEqual(pruned.robust, sum_after.robust)
        # Non-monotone policy does NOT prune subsets
        nonmono = prune_maximal_monotone((frozenset(), frozenset({'R'})), monotone=False)
        self.assertEqual(len(nonmono), 2)

    def test_cap_overflow_abstains_and_solver_direction_safety(self):
        c, paths, hard = self._three_shard_fixture()
        big = ScenarioFamily(frozenset({'R', 'Q', 'W'}), max_failures=2)
        res = evaluate_scenarios(c, paths, hard, big, limits=Limits(max_scenarios=2))
        self.assertEqual(res.status, DecisionStatus.ABSTAIN)
        self.assertEqual(res.reason, 'scenario_cap_exceeded')
        # Timeout incumbent cannot certify lower bound
        self.assertEqual(safe_solver_lower_bound(185, solver_status='TIMEOUT'), (None, 'unproven_bound_abstain'))
        self.assertEqual(safe_solver_lower_bound(185, solver_status='OPTIMAL'), (185, 'certified'))
