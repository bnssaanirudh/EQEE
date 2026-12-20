"""C150: Distributed fault qualification (disconnect, delay, tamper, crash, partition, revoke, >k)."""
from fractions import Fraction
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_admission import AdmissionStore, RegistryController, issue_admission_token
from eqee.aegis_canonical import digest
from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_distributed import WorkerRegistry
from eqee.aegis_domains import DomainRegistry, DomainSpec
from eqee.aegis_paths import EvidencePath
from eqee.aegis_promotion import AuditReceipt, evaluate_joint_risk_scenarios, sign_audit_receipt
from eqee.aegis_report import build_binary_score_report, verify_report_consistency
from eqee.aegis_types import DecisionStatus, Interval
from eqee.signing import Ed25519PrivateKey, KeyRegistry


class AegisDistributedFaultsTests(unittest.TestCase):
    def _tmp_db(self) -> Path:
        rt = Path('tests/runtime'); rt.mkdir(exist_ok=True)
        return rt / f'c150-{uuid.uuid4().hex}.db'

    def test_disconnect_delay_tamper_partition_stale_revoke_and_gt_k(self):
        # 1. Worker disconnect & delay timeout.
        wr = WorkerRegistry('tok-1234567890-abcdef', heartbeat_timeout_s=5)
        wr.register('wA', 'tok-1234567890-abcdef', failure_domain='R', now=0)
        wr.register('wB', 'tok-1234567890-abcdef', failure_domain='Q', now=0)
        wr.heartbeat('wB', now=10)
        self.assertEqual(wr.timed_out_workers(now=10), ['wA'])
        self.assertEqual(wr.active_workers(now=10), ['wB'])

        # 2. Tampered report bit fails consistency.
        rep = build_binary_score_report(
            shard_id='A', members=('m0', 'm1', 'm2', 'm3'), scores=[1, 1, 1, 0],
            contract_id=digest('c150', b'c'), model_digest=digest('c150', b'm'),
            dataset_manifest_digest=digest('c150', b'd'), evaluator_digest=digest('c150', b'e'),
            preprocessing_digest=digest('c150', b'p'), generation=0,
            runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        )
        bad = bytes([rep.packed_bits[0] ^ 1]) + rep.packed_bits[1:]
        with self.assertRaises(ValueError):
            verify_report_consistency(type(rep)(**{**rep.__dict__, 'packed_bits': bad}), ('m0', 'm1', 'm2', 'm3'))

        # 3. Simulated network partition / correlated runtime / >k failures -> ABSTAIN.
        doms = DomainRegistry((
            DomainSpec('R', 'runtime', 'h1', 'o1'), DomainSpec('Q', 'runtime', 'h2', 'o2'),
            DomainSpec('AUD_A', 'auditor', 'h3', 'o3'), DomainSpec('REF_A', 'reference_evaluator', 'h3', 'o3'),
            DomainSpec('RNG_A', 'rng', 'h3', 'o3'), DomainSpec('CMT', 'commitment', 'c', 's', 'global_trust'),
            DomainSpec('MAN', 'manifest', 'm', 's', 'global_trust'),
        ))
        lin = digest('l', b'A')
        paths = {'A': [
            EvidencePath('pA', 'A', 1, {'correct_count': Interval(92, 92)}, frozenset({'R'}), 'r', lin),
            EvidencePath('aA', 'A', 1, {'correct_count': Interval(80, 98)},
                         frozenset({'AUD_A', 'REF_A', 'RNG_A', 'CMT', 'MAN'}), 'a', lin,
                         evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='aA'),
        ]}
        from eqee.aegis_scenarios import ScenarioFamily
        acc = (Constraint('ge_70', (Term('A', 'correct_count', -1),), 70),)
        res_k1 = evaluate_joint_risk_scenarios(acc, paths, {('A', 'correct_count'): Interval(0, 100)},
                                               ScenarioFamily(frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A'}), max_failures=1),
                                               domain_registry=doms, risk_limit=Fraction(1, 20))
        res_k2 = evaluate_joint_risk_scenarios(acc, paths, {('A', 'correct_count'): Interval(0, 100)},
                                               ScenarioFamily(frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A'}), max_failures=2),
                                               domain_registry=doms, risk_limit=Fraction(1, 20))
        self.assertEqual(res_k1.robust.status, DecisionStatus.PASS)
        self.assertEqual(res_k2.robust.status, DecisionStatus.ABSTAIN)

        # 4. Real coordinator subprocess crash during invalidation rolls back cleanly; key revoke denies stale token.
        db = self._tmp_db()
        cid = digest('c150-k', b'1')
        priv = Ed25519PrivateKey.generate()
        reg = KeyRegistry(); reg.add('k1', priv.public_key(), node='ctrl', group='g')
        rec = sign_audit_receipt(
            AuditReceipt(
                contract_id=cid, generation=0, risk_horizon='h150', risk_limit=[1, 20],
                total_risk_spent=[1, 40], unique_risk_events={'a1': [1, 40]},
                registered_denominator=100, k_failures=1, before_bounds=[0, 100],
                after_bounds=[80, 98], by_scenario={'none': [92, 92]}, decision='PASS',
                evidence_basis='hybrid_deterministic_statistical', audit_refs=(),
                trust_mode='authenticated', deploy_authorized=False,
            ),
            priv, key_id='k1', node='ctrl', group='g',
        )
        tok = issue_admission_token(
            rec, private_key=priv, key_registry=reg, key_id='k1', node='ctrl', group='g',
            model_digest=digest('m', b'1'), policy_digest=digest('p', b'1'), scope='canary',
            current_generation=0, current_receipt_hash=rec.receipt_hash, issued_at=1, expires_at=100, now=1,
        )
        with AdmissionStore(db) as st:
            st.register_head(cid, generation=0, receipt_hash=rec.receipt_hash, scope='canary')
        code = """import os, sys
from eqee.aegis_admission import AdmissionStore
db, cid = sys.argv[1], sys.argv[2]
class CS(AdmissionStore):
    def checkpoint(self, cur):
        if cur == 'head_invalidated': os._exit(23)
with CS(db) as s:
    s.invalidate_head(cid, expected_generation=0, reason='restart_test', authorized_role='off', allowed_roles=('off',))
"""
        proc = subprocess.run([sys.executable, '-c', code, str(db), cid], timeout=20, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 23)
        reg.retire('k1')
        with AdmissionStore(db) as st:
            self.assertEqual(st.head_state(cid)['generation'], 0)
            res = RegistryController(st, reg, dry_run=False).apply_admission(
                tok, expected_model_digest=digest('m', b'1'),
                expected_policy_digest=digest('p', b'1'), expected_scope='canary', now=10,
            )
            self.assertEqual(res.status, 'DENIED')
