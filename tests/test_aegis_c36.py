"""C36: Conservative worst-case child width score and deterministic tie-breaking."""
from fractions import Fraction
import unittest

from eqee.aegis_planner import CandidateAction, choose_action, worst_case_child_width_gain


class AegisPlannerScoringTests(unittest.TestCase):
    def test_worst_case_gain_no_oracle_and_deterministic_tie_break(self):
        # Splitting a width-16 interval by 1 MSB plane guarantees worst-case child width <= 8 -> gain >= 8
        self.assertEqual(worst_case_child_width_gain(16, planes=1), 8)
        self.assertEqual(worst_case_child_width_gain(1, planes=1), 1)  # [a, b] width=1 -> exact width=0
        a1 = CandidateAction('act-b', 'OPEN_PLANE', 'S1', 1, ('S1',), 100, 8, Fraction(0), cpu_seconds=0.1, latency_seconds=0.1)
        a2 = CandidateAction('act-a', 'OPEN_PLANE', 'S2', 1, ('S2',), 100, 8, Fraction(0), cpu_seconds=0.1, latency_seconds=0.1)
        zero = CandidateAction('act-z', 'OPEN_PLANE', 'S3', 1, ('S3',), 1, 0, Fraction(0), cpu_seconds=0.01, latency_seconds=0.01)
        picked = choose_action(
            (a1, a2, zero),
            byte_budget=1000, cpu_budget=1.0, seconds_left=1.0, iterations_left=5,
        )
        # Tie broken deterministically by action_id ('act-a' < 'act-b'); zero-gain never picked
        self.assertEqual(picked, a2)
        # Only zero-gain candidate -> None (no zero-evidence certification)
        self.assertIsNone(choose_action((zero,), byte_budget=1000, cpu_budget=1.0, seconds_left=1.0, iterations_left=5))
