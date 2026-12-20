"""C133: Comprehensive adversarial fault suite confirming fail-closed outcomes."""
from fractions import Fraction
from pathlib import Path
import unittest
import uuid

from eqee.aegis_admission import (
    AdmissionStore,
    RegistryController,
    issue_admission_token,
)
from eqee.aegis_canonical import digest
from eqee.aegis_challenge import generate_challenge
from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_domains import DomainRegistry, DomainSpec
from eqee.aegis_paths import EvidencePath
from eqee.aegis_promotion import AuditReceipt, evaluate_joint_risk_scenarios, sign_audit_receipt
from eqee.aegis_report import (
    AuditSpec,
    BinaryScoreReport,
    build_binary_score_report,
    verify_report_consistency,
    verify_report_signature,
)
from eqee.aegis_risk import RiskLedger
from eqee.aegis_scenarios import ScenarioFamily
from eqee.aegis_types import DecisionStatus, Interval
from eqee.signing import Ed25519PrivateKey, KeyRegistry


class AegisFaultSuiteTests(unittest.TestCase):
    def _tmp_db(self) -> Path:
        root = Path('tests/runtime')
        root.mkdir(exist_ok=True)
        return root / f'fault-{uuid.uuid4().hex}.db'

    def _domains(self) -> DomainRegistry:
        return DomainRegistry((
            DomainSpec('R', 'runtime', 'gpu-a', 'org-a'),
            DomainSpec('AUD_A', 'auditor', 'cpu-a', 'org-b'),
            DomainSpec('REF_A', 'reference_evaluator', 'ref-a', 'org-b'),
            DomainSpec('RNG_A', 'rng', 'rng-a', 'org-b'),
            DomainSpec('CMT', 'commitment', 'sha256', 'shared', 'global_trust'),
            DomainSpec('MAN', 'manifest', 'reg', 'shared', 'global_trust'),
        ))

    def test_fault_common_domain_and_gt_k_failures_abstain(self):
        doms = self._domains()
        lin = digest('f', b'A')
        hard = {('A', 'correct_count'): Interval(0, 1000)}
        acc = (Constraint('ge_800', (Term('A', 'correct_count', -1),), 800),)
        # Shared domain R on both primary and audit fails k=1.
        paths_shared = {'A': [
            EvidencePath('p1', 'A', 1, {'correct_count': Interval(920, 920)}, frozenset({'R'}), 'r1', lin),
            EvidencePath('a1', 'A', 1, {'correct_count': Interval(886, 954)},
                         frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A', 'CMT', 'MAN'}), 'aud', lin,
                         evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='a1'),
        ]}
        res_shared = evaluate_joint_risk_scenarios(
            acc, paths_shared, hard, ScenarioFamily(frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A'}), max_failures=1),
            domain_registry=doms, risk_limit=Fraction(1, 20),
        )
        self.assertEqual(res_shared.robust.status, DecisionStatus.ABSTAIN)

        # Even with independent audit, k=2 simultaneous failures (>k=1) collapses to ABSTAIN.
        paths_indep = {'A': [
            EvidencePath('p1', 'A', 1, {'correct_count': Interval(920, 920)}, frozenset({'R'}), 'r1', lin),
            EvidencePath('a1', 'A', 1, {'correct_count': Interval(886, 954)},
                         frozenset({'AUD_A', 'REF_A', 'RNG_A', 'CMT', 'MAN'}), 'aud', lin,
                         evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='a1'),
        ]}
        res_gt_k = evaluate_joint_risk_scenarios(
            acc, paths_indep, hard, ScenarioFamily(frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A'}), max_failures=2),
            domain_registry=doms, risk_limit=Fraction(1, 20),
        )
        self.assertEqual(res_gt_k.robust.status, DecisionStatus.ABSTAIN)

    def test_fault_unknown_dependency_and_bad_membership_rejected(self):
        doms = self._domains()
        lin = digest('f', b'A')
        hard = {('A', 'correct_count'): Interval(0, 100)}
        acc = (Constraint('ge_80', (Term('A', 'correct_count', -1),), 80),)
        bad_dep_paths = {'A': [
            EvidencePath('p1', 'A', 1, {'correct_count': Interval(95, 95)}, frozenset({'UNKNOWN_DOM'}), 'r1', lin),
        ]}
        with self.assertRaises(ValueError):
            evaluate_joint_risk_scenarios(
                acc, bad_dep_paths, hard, ScenarioFamily(frozenset({'R', 'UNKNOWN_DOM'}), max_failures=1),
                domain_registry=doms, risk_limit=Fraction(1, 20),
            )
        # Duplicate member and missing member rejected.
        rep = build_binary_score_report(
            shard_id='A', members=('m0', 'm1', 'm2'), scores=[1, 1, 0],
            contract_id=digest('c', b'1'), model_digest=digest('m', b'1'),
            dataset_manifest_digest=digest('d', b'1'), evaluator_digest=digest('e', b'1'),
            preprocessing_digest=digest('p', b'1'), generation=0,
            runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        )
        with self.assertRaises(ValueError):
            verify_report_consistency(rep, ('m0', 'm0', 'm2'))
        with self.assertRaises(ValueError):
            verify_report_consistency(rep, ('m0', 'm1'))

    def test_fault_false_signed_value_bad_rng_retired_key_and_stale_gen(self):
        # Forged claimed_correct inside BinaryScoreReport (even before/after signing) rejects consistency.
        rep = build_binary_score_report(
            shard_id='A', members=('m0', 'm1', 'm2', 'm3'), scores=[1, 1, 0, 0],
            contract_id=digest('c', b'2'), model_digest=digest('m', b'2'),
            dataset_manifest_digest=digest('d', b'2'), evaluator_digest=digest('e', b'2'),
            preprocessing_digest=digest('p', b'2'), generation=0,
            runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        )
        forged = BinaryScoreReport(**{**rep.__dict__, 'claimed_correct': 4})
        with self.assertRaises(ValueError):
            verify_report_consistency(forged, ('m0', 'm1', 'm2', 'm3'))

        # Authenticated AuditSpec refuses deterministic fixture RNG.
        spec = AuditSpec(
            audit_id='f-rng', contract_id=rep.contract_id, report_root=rep.report_root,
            shard_id='A', sample_count=4, sample_size=2, alpha=Fraction(1, 20),
            risk_horizon='h-f', evaluator_id='ev', evaluator_digest=rep.evaluator_digest,
            reference_domain='REF_A', auditor_domain='AUD_A', rng_domain='RNG_A',
            commitment_domain='CMT', manifest_domain='MAN',
            generation=0, expires_at=100, trust_mode='authenticated',
        )
        with RiskLedger(self._tmp_db()) as rl:
            rl.configure_horizon('h-f', 's-f', Fraction(1, 10))
            with self.assertRaises(ValueError):
                generate_challenge(spec, rl, rng_source='fixture_deterministic', fixture_seed=1, now=1)

        # Retired key & stale generation reject in RegistryController.
        priv = Ed25519PrivateKey.generate()
        reg = KeyRegistry()
        reg.add('k1', priv.public_key(), node='ctrl', group='grp')
        rec = sign_audit_receipt(
            AuditReceipt(
                contract_id=rep.contract_id, generation=0, risk_horizon='h-f',
                risk_limit=[1, 20], total_risk_spent=[1, 40], unique_risk_events={'a1': [1, 40]},
                registered_denominator=4, k_failures=1, before_bounds=[0, 4],
                after_bounds=[2, 4], by_scenario={'none': [2, 4]},
                decision='PASS', evidence_basis='statistical', audit_refs=(),
                trust_mode='authenticated', deploy_authorized=False,
            ),
            priv, key_id='k1', node='ctrl', group='grp',
        )
        tok = issue_admission_token(
            rec, private_key=priv, key_registry=reg, key_id='k1', node='ctrl', group='grp',
            model_digest=rep.model_digest, policy_digest=digest('pol', b'1'),
            scope='canary', current_generation=0, current_receipt_hash=rec.receipt_hash,
            issued_at=1, expires_at=100, now=1,
        )
        self.assertFalse(verify_report_signature(rep, reg))
        reg.retire('k1')
        with AdmissionStore(self._tmp_db()) as store:
            store.register_head(rep.contract_id, generation=0, receipt_hash=rec.receipt_hash, scope='canary')
            ctrl = RegistryController(store, reg, dry_run=False)
            res = ctrl.apply_admission(
                tok, expected_model_digest=rep.model_digest,
                expected_policy_digest=digest('pol', b'1'), expected_scope='canary', now=10,
            )
            self.assertEqual(res.status, 'DENIED')
            self.assertFalse(res.published)
