import unittest
from eqee.planner import Candidate, choose


class PlannerTests(unittest.TestCase):
    def test_budget_and_uncertainty_cause(self):
        precision = Candidate('p', 'PRECISION_UPGRADE', 1, ('loss_sum',), 'codec', .2, 100, .1, .1)
        recompute = Candidate('r', 'REEVALUATE_FIELDS', 1, ('loss_sum',), 'runtime', .3, 200, 2., 2.)
        self.assertIsNone(choose([precision, recompute], cause='codec', source_version=1, byte_budget=0, cpu_budget=10, seconds_left=10))
        self.assertEqual(choose([precision, recompute], cause='codec', source_version=1, byte_budget=100, cpu_budget=1, seconds_left=1), precision)
        self.assertIsNone(choose([precision], cause='missingness', source_version=1, byte_budget=1000, cpu_budget=10, seconds_left=10))

    def test_stale_and_deadline(self):
        action = Candidate('p', 'PRECISION_UPGRADE', 2, ('loss_sum',), 'codec', .2, 100, .1, 2.)
        self.assertIsNone(choose([action], cause='codec', source_version=1, byte_budget=100, cpu_budget=1, seconds_left=10))
        self.assertIsNone(choose([action], cause='codec', source_version=2, byte_budget=100, cpu_budget=1, seconds_left=1))

    def test_invalid_estimates(self):
        for reduction in (float('nan'), float('inf'), -1, True):
            with self.assertRaises(ValueError):
                Candidate('p', 'PRECISION_UPGRADE', 1, ('loss_sum',), 'codec', reduction, 100, .1, .1)

    def test_zero_cost_does_not_evade_exhausted_budget(self):
        action = Candidate('p','PRECISION_UPGRADE',1,('loss_sum',),'codec',1.,0,0.,0.)
        self.assertIsNone(choose([action],cause='codec',source_version=1,byte_budget=0,cpu_budget=1,seconds_left=1))
