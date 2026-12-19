"""C37: Byte, CPU, deadline, iteration, and risk budget feasibility enforcement."""
from fractions import Fraction
import unittest

from eqee.aegis_planner import CandidateAction, CostRecord, choose_action


class AegisPlannerFeasibilityTests(unittest.TestCase):
    def test_infeasible_budgets_return_none_and_cost_record_tracks_actuals(self):
        act = CandidateAction('a1', 'OPEN_PLANE', 'S1', 1, ('S1',), 200, 8, Fraction(1, 40), cpu_seconds=0.5, latency_seconds=2.0)
        # Tight on each individual axis -> None
        self.assertIsNone(choose_action((act,), byte_budget=199, cpu_budget=1.0, seconds_left=5.0, iterations_left=2, risk_budget=Fraction(1, 20)))
        self.assertIsNone(choose_action((act,), byte_budget=500, cpu_budget=0.4, seconds_left=5.0, iterations_left=2, risk_budget=Fraction(1, 20)))
        self.assertIsNone(choose_action((act,), byte_budget=500, cpu_budget=1.0, seconds_left=1.9, iterations_left=2, risk_budget=Fraction(1, 20)))
        self.assertIsNone(choose_action((act,), byte_budget=500, cpu_budget=1.0, seconds_left=5.0, iterations_left=0, risk_budget=Fraction(1, 20)))
        self.assertIsNone(choose_action((act,), byte_budget=500, cpu_budget=1.0, seconds_left=5.0, iterations_left=2, risk_budget=Fraction(1, 80)))
        # Feasible across every axis
        self.assertEqual(
            choose_action((act,), byte_budget=200, cpu_budget=0.5, seconds_left=2.0, iterations_left=1, risk_budget=Fraction(1, 40)),
            act,
        )
        rec = CostRecord(estimated_bytes=200, measured_bytes=216, estimated_cpu=0.5, measured_cpu=0.6)
        self.assertEqual(rec.byte_error, 16)
