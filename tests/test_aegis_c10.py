"""C10: Immutable EvaluationContractV1 and canonical context-bound contract_id."""
from dataclasses import FrozenInstanceError, replace
from fractions import Fraction
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_contract import EvaluationContractV1, FieldSpec, ShardSpec
from eqee.aegis_types import Interval


def make_contract(**overrides):
    shards = (
        ShardSpec('A', ('m1', 'm2'), (FieldSpec('correct_count', Interval(0, 2), Fraction(1), True),)),
        ShardSpec('B', ('m3',), (FieldSpec('correct_count', Interval(0, 1), Fraction(1), True),)),
    )
    constraints = (Constraint('acc', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1)), 2),)
    defaults = dict(
        tenant_id='tenant-1',
        round_id='round-1',
        generation=1,
        baseline_digest='0' * 64,
        model_digest='1' * 64,
        dataset_manifest_digest='2' * 64,
        evaluator_digest='3' * 64,
        preprocessing_digest='4' * 64,
        shards=shards,
        expected_members=('m1', 'm2', 'm3'),
        constraints=constraints,
        failure_policy='none',
        risk_horizon='horizon-2026q4',
        risk_budget=Fraction(0),
        issued_at=100,
        expires_at=200,
    )
    defaults.update(overrides)
    return EvaluationContractV1(**defaults)


class AegisContractV1Tests(unittest.TestCase):
    def test_canonical_id_stability_and_sensitivity(self):
        c1 = make_contract()
        # Reordered shards, members, and terms produce identical contract_id
        c2 = make_contract(
            shards=tuple(reversed(c1.shards)),
            expected_members=('m3', 'm1', 'm2'),
            constraints=(Constraint('acc', (Term('B', 'correct_count', -1), Term('A', 'correct_count', -1)), 2),),
        )
        self.assertEqual(c1.contract_id, c2.contract_id)
        self.assertEqual(c1.total_support, 3)
        self.assertEqual(EvaluationContractV1.from_dict(c1.to_dict()).contract_id, c1.contract_id)
        # Immutability
        with self.assertRaises(FrozenInstanceError):
            c1.generation = 2
        # Changing model, membership, threshold, horizon, or generation changes ID
        c_model = make_contract(model_digest='f' * 64)
        c_thresh = make_contract(constraints=(Constraint('acc', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1)), 1),))
        c_horizon = make_contract(risk_horizon='horizon-2027q1')
        c_gen = make_contract(generation=2)
        c_members = make_contract(
            shards=(
                ShardSpec('A', ('m1', 'm2'), (FieldSpec('correct_count', Interval(0, 2), Fraction(1), True),)),
                ShardSpec('B', ('m4',), (FieldSpec('correct_count', Interval(0, 1), Fraction(1), True),)),
            ),
            expected_members=('m1', 'm2', 'm4'),
        )
        for other in (c_model, c_thresh, c_horizon, c_gen, c_members):
            self.assertNotEqual(c1.contract_id, other.contract_id)

    def test_invalid_version_expiry_and_risk_budget_rejected(self):
        with self.assertRaises(ValueError):
            make_contract(protocol_version='eqee-aegis/99')
        with self.assertRaises(ValueError):
            make_contract(issued_at=200, expires_at=200)
        with self.assertRaises(ValueError):
            make_contract(issued_at=250, expires_at=200)
        with self.assertRaises(ValueError):
            make_contract(risk_budget=Fraction(1))
        with self.assertRaises(ValueError):
            make_contract(trust_mode='deploy_trusted')
        c = make_contract()
        self.assertFalse(c.is_expired(199))
        self.assertTrue(c.is_expired(200))
