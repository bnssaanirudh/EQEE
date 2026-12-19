"""C38: In-memory CertController trusted-fixture math loop and tamper safety."""
from dataclasses import replace
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_contract import EvaluationContractV1, FieldSpec, ShardSpec
from eqee.aegis_controller import CertController
from eqee.aegis_reserve import FailureUnit
from eqee.aegis_types import DecisionStatus, Interval


class AegisCertControllerTests(unittest.TestCase):
    def _fixture(self):
        # 2 shards, support 15 each (N=30), values 14 and 14 (4-bit blocks), threshold 18
        # k=1 withdrawal: need each remaining shard >= 18? Wait: use 4 shards of 32 (total 128),
        # true values 26 each (104 total), threshold 70 -> any 1 dropped leaves 78 >= 70 (PASS!)
        shards = tuple(
            ShardSpec(f'S{i}', tuple(f'm{i}_{j}' for j in range(32)),
                      (FieldSpec('correct_count', Interval(0, 32), Fraction(1), True),))
            for i in range(4)
        )
        c = Constraint('acc_70', tuple(Term(f'S{i}', 'correct_count', -1) for i in range(4)), 70)
        contract = EvaluationContractV1(
            tenant_id='t', round_id='r', generation=1,
            baseline_digest='0' * 64, model_digest='1' * 64,
            dataset_manifest_digest='2' * 64, evaluator_digest='3' * 64,
            preprocessing_digest='4' * 64, shards=shards,
            expected_members=tuple(m for s in shards for m in s.members),
            constraints=(c,), failure_policy='single_unit', risk_horizon='h1',
            risk_budget=Fraction(0), issued_at=1, expires_at=100,
        )
        units = tuple(FailureUnit(f'u{i}', (f'S{i}',)) for i in range(4))
        comms = {}
        for i in range(4):
            desc = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context=f'cert:{i}:v1')
            comms[f'S{i}'] = commit_block(desc, (26,), lambda p, idx=i: bytes([idx + 1, p + 1]) + b'\x55' * 14)
        return contract, units, comms

    def test_progressive_loop_tamper_invariance_and_no_deploy(self):
        contract, units, comms = self._fixture()
        ctrl = CertController(contract, units, k=1, field_names=('correct_count',))
        for sid, comm in comms.items():
            ctrl.register_root(sid, version=1, descriptor=comm.descriptor, root=comm.root)
        # Initially all widths are [0, 32] -> ABSTAIN
        ev0 = ctrl.evaluate()
        self.assertEqual(ev0.robust_status, DecisionStatus.ABSTAIN)
        self.assertFalse(ev0.deploy_authorized)

        # Tampered chunk leaves state completely unchanged
        before = ctrl.cells()
        bad = replace(comms['S0'].chunks[0], bits=bytes([comms['S0'].chunks[0].bits[0] ^ 0x80]))
        with self.assertRaises(ValueError):
            ctrl.apply_opening('S0', expected_version=1, chunks=(bad,))
        self.assertEqual(ctrl.cells(), before)

        # Planner drives progressive plane opening until robust PASS (deploy_authorized still False!)
        steps = 0
        while True:
            ev = ctrl.evaluate()
            if ev.robust_status != DecisionStatus.ABSTAIN:
                break
            action = ctrl.plan_next(byte_budget=100_000, cpu_budget=10.0, seconds_left=10.0, iterations_left=50)
            self.assertIsNotNone(action)
            sid = action.shard_id
            plane = ctrl.registry.frontier(sid).opened_planes
            ctrl.apply_opening(sid, expected_version=1, chunks=(comms[sid].chunks[plane],))
            steps += 1
        final = ctrl.evaluate()
        self.assertEqual(final.robust_status, DecisionStatus.PASS)
        self.assertFalse(final.deploy_authorized)
        self.assertEqual(final.trust_mode, 'research_fixture')
        self.assertGreater(steps, 0)
