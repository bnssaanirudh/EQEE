"""C71-C75, C79: Deficit map, dependency-aware gain, exact vs greedy cover, admission gate."""
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_paths import EvidencePath
from eqee.aegis_scenarios import (
    CoverCandidate,
    ScenarioFamily,
    admit_verified_only,
    critical_deficit_map,
    dependency_aware_gain,
    evaluate_scenarios,
    exact_min_cost_cover,
    greedy_scenario_cover,
)
from eqee.aegis_types import Interval


class AegisDeficitAndCoverTests(unittest.TestCase):
    def test_deficit_map_attributes_shared_r_not_unrelated_c(self):
        hard = {(s, 'f'): Interval(0, 100) for s in ('A', 'B', 'C')}
        paths = {
            'A': [EvidencePath('pA', 'A', 1, {'f': Interval(92, 94)}, frozenset({'R'}), 'r', '1' * 64)],
            'B': [EvidencePath('pB', 'B', 1, {'f': Interval(92, 94)}, frozenset({'R'}), 'r', '2' * 64)],
            'C': [EvidencePath('pC', 'C', 1, {'f': Interval(94, 96)}, frozenset({'Q'}), 'q', '3' * 64)],
        }
        c = (Constraint('acc_180', (Term('A', 'f', -1), Term('B', 'f', -1), Term('C', 'f', -1)), 180),)
        res = evaluate_scenarios(c, paths, hard, ScenarioFamily(frozenset({'R', 'Q'}), max_failures=1))
        dmap = critical_deficit_map(res, paths)
        self.assertEqual(dmap[('R',)], ['A', 'B'])
        # Same failed R yields zero direct gain in R; W yields full base gain
        self.assertEqual(dependency_aware_gain(frozenset({'R'}), frozenset({'R'}), 50), 0)
        self.assertEqual(dependency_aware_gain(frozenset({'W'}), frozenset({'R'}), 50), 50)

    def test_exact_and_greedy_cover_ties_and_admission_gate(self):
        req = frozenset({('R',), ('Q',)})
        cands = (
            CoverCandidate('c_r', 10, frozenset({('R',)})),
            CoverCandidate('c_q', 10, frozenset({('Q',)})),
            CoverCandidate('c_both', 18, frozenset({('R',), ('Q',)})),
        )
        exact = exact_min_cost_cover(req, cands, budget=25)
        self.assertEqual([c.candidate_id for c in exact], ['c_both'])
        greedy = greedy_scenario_cover(req, cands, budget=25)
        self.assertIsNotNone(greedy)
        self.assertEqual(frozenset().union(*(c.covers for c in greedy)), req)
        self.assertIsNone(exact_min_cost_cover(req, cands, budget=10))
        self.assertIsNone(greedy_scenario_cover(req, cands, budget=10))
        # Projected path cannot authorize
        self.assertFalse(admit_verified_only(verified=False))
        self.assertTrue(admit_verified_only(verified=True))
