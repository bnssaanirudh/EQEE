"""C17: Missing shards retain declared hard domains under fixed exact denominator."""
from fractions import Fraction
import unittest

from eqee.aegis_constraints import Constraint, Term, cells_with_missing, constraint_bounds
from eqee.aegis_contract import EvaluationContractV1, FieldSpec, ShardSpec
from eqee.aegis_types import Interval


class AegisMissingCellsTests(unittest.TestCase):
    def test_missing_shard_uses_hard_domain_no_reweight(self):
        s_obs = ShardSpec('OBS', tuple(f'o{i}' for i in range(900)),
                          (FieldSpec('correct_count', Interval(0, 900), Fraction(1), True),))
        s_mis = ShardSpec('MIS', tuple(f'm{i}' for i in range(100)),
                          (FieldSpec('correct_count', Interval(0, 100), Fraction(1), True),))
        c = Constraint('acc', (Term('OBS', 'correct_count', -1), Term('MIS', 'correct_count', -1)), 800)
        contract = EvaluationContractV1(
            tenant_id='t', round_id='r', generation=1,
            baseline_digest='0' * 64, model_digest='1' * 64,
            dataset_manifest_digest='2' * 64, evaluator_digest='3' * 64,
            preprocessing_digest='4' * 64, shards=(s_obs, s_mis),
            expected_members=s_obs.members + s_mis.members,
            constraints=(c,), failure_policy='none', risk_horizon='h1',
            risk_budget=Fraction(0), issued_at=1, expires_at=100,
        )
        # Observed 810/900 exact; missing 100 gets [0, 100] -> total correct [810, 910] over N=1000
        filled = cells_with_missing(contract, {('OBS', 'correct_count'): Interval(810, 810)})
        self.assertEqual(filled[('MIS', 'correct_count')], Interval(0, 100))
        total_correct = constraint_bounds(
            Constraint('sum', (Term('OBS', 'correct_count', 1), Term('MIS', 'correct_count', 1)), 0),
            filled,
        )
        self.assertEqual(total_correct, Interval(810, 910))
        # Out-of-domain or unknown shard cell rejected
        with self.assertRaises(ValueError):
            cells_with_missing(contract, {('OBS', 'correct_count'): Interval(0, 901)})
        with self.assertRaises(ValueError):
            cells_with_missing(contract, {('UNKNOWN', 'correct_count'): Interval(0, 1)})
