"""C116-C120: Statistical evidence promotion, joint risk scenarios, planner, receipt replay, CLI."""
from fractions import Fraction
import json
from pathlib import Path
import unittest
import uuid

from eqee.aegis_canonical import digest
from eqee.aegis_challenge import ChallengeResponse, generate_challenge, verify_challenge_responses
from eqee.aegis_cli import main as aegis_cli_main, run_aegis_demo
from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_domains import DomainRegistry, DomainSpec
from eqee.aegis_paths import EvidencePath
from eqee.aegis_promotion import (
    AuditReceipt,
    PlannerAction,
    evaluate_joint_risk_scenarios,
    promote_audit_to_path,
    replay_audit_receipt,
    sign_audit_receipt,
    unified_plan_action,
    validate_statistical_path_deps,
    verify_audit_receipt,
)
from eqee.aegis_report import AuditSpec, build_binary_score_report
from eqee.aegis_risk import RiskLedger
from eqee.aegis_scenarios import ScenarioFamily
from eqee.aegis_types import DecisionStatus, Interval
from eqee.signing import Ed25519PrivateKey, KeyRegistry


def _make_domains() -> DomainRegistry:
    return DomainRegistry((
        DomainSpec('R', 'runtime', 'gpu-primary', 'org-a'),
        DomainSpec('AUD_A', 'auditor', 'cpu-a', 'org-b'),
        DomainSpec('REF_A', 'reference_evaluator', 'ref-impl-1', 'org-b'),
        DomainSpec('RNG_A', 'rng', 'os-csprng-a', 'org-b'),
        DomainSpec('AUD_B', 'auditor', 'cpu-b', 'org-c'),
        DomainSpec('REF_B', 'reference_evaluator', 'ref-impl-2', 'org-c'),
        DomainSpec('RNG_B', 'rng', 'os-csprng-b', 'org-c'),
        DomainSpec('CMT', 'commitment', 'sha256-vec', 'org-shared', 'global_trust'),
        DomainSpec('MAN', 'manifest', 'registry-v1', 'org-shared', 'global_trust'),
    ))


class AegisPromotionAndDemoTests(unittest.TestCase):
    def _tmp_db(self) -> Path:
        root = Path('tests/runtime')
        root.mkdir(exist_ok=True)
        return root / f'promo-{uuid.uuid4().hex}.db'

    def _run_two_shard_fixture(self, db: Path):
        doms = _make_domains()
        cid = digest('c116-contract', b'joint-2000')
        md = digest('c116-model', b'm1')
        dd_a = digest('c116-data', b'shard-a')
        dd_b = digest('c116-data', b'shard-b')
        ed = digest('c116-eval', b'e1')
        pd = digest('c116-pre', b'p1')
        rep_a = build_binary_score_report(
            shard_id='A', members=tuple(f'a-{i}' for i in range(1000)),
            scores=[1] * 920 + [0] * 80, contract_id=cid, model_digest=md,
            dataset_manifest_digest=dd_a, evaluator_digest=ed, preprocessing_digest=pd,
            generation=0, runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        )
        rep_b = build_binary_score_report(
            shard_id='B', members=tuple(f'b-{i}' for i in range(1000)),
            scores=[1] * 910 + [0] * 90, contract_id=cid, model_digest=md,
            dataset_manifest_digest=dd_b, evaluator_digest=ed, preprocessing_digest=pd,
            generation=0, runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        )
        spec_a = AuditSpec(
            audit_id='auditA', contract_id=cid, report_root=rep_a.report_root,
            shard_id='A', sample_count=1000, sample_size=100, alpha=Fraction(1, 40),
            risk_horizon='h-joint', evaluator_id='ref-a', evaluator_digest=ed,
            reference_domain='REF_A', auditor_domain='AUD_A', rng_domain='RNG_A',
            commitment_domain='CMT', manifest_domain='MAN', generation=0, expires_at=1000,
        )
        spec_b = AuditSpec(
            audit_id='auditB', contract_id=cid, report_root=rep_b.report_root,
            shard_id='B', sample_count=1000, sample_size=100, alpha=Fraction(1, 40),
            risk_horizon='h-joint', evaluator_id='ref-b', evaluator_digest=ed,
            reference_domain='REF_B', auditor_domain='AUD_B', rng_domain='RNG_B',
            commitment_domain='CMT', manifest_domain='MAN', generation=0, expires_at=1000,
        )
        with RiskLedger(db) as ledger:
            ledger.configure_horizon('h-joint', 'joint-2000', Fraction(1, 20))
            tx_a = generate_challenge(spec_a, ledger, rng_source='fixture_deterministic', fixture_seed=11, now=10)
            tx_b = generate_challenge(spec_b, ledger, rng_source='fixture_deterministic', fixture_seed=22, now=10)
            bits_a, bits_b = rep_a.unpacked_bits(), rep_b.unpacked_bits()
            res_a = [ChallengeResponse(tx_a.audit_id, tx_a.transcript_digest, i, bits_a[i], bits_a[i]) for i in tx_a.indices]
            res_b = [ChallengeResponse(tx_b.audit_id, tx_b.transcript_digest, i, bits_b[i], bits_b[i]) for i in tx_b.indices]
            smp_a = verify_challenge_responses(tx_a, rep_a, res_a, now=15)
            smp_b = verify_challenge_responses(tx_b, rep_b, res_b, now=15)
            path_a, reason_a = promote_audit_to_path(
                spec_a, rep_a, smp_a, doms, ledger, data_lineage=dd_a,
                field_name='correct_count', runtime_failed=True,
                integrity_failed=False, manifest_valid=True, reference_valid=True,
            )
            path_b, reason_b = promote_audit_to_path(
                spec_b, rep_b, smp_b, doms, ledger, data_lineage=dd_b,
                field_name='correct_count', runtime_failed=True,
                integrity_failed=False, manifest_valid=True, reference_valid=True,
            )
        return doms, cid, dd_a, dd_b, rep_a, rep_b, spec_a, spec_b, smp_a, smp_b, path_a, reason_a, path_b, reason_b

    def test_c116_c117_dependency_kinds_and_joint_risk_dedup(self):
        db = self._tmp_db()
        (doms, cid, dd_a, dd_b, rep_a, rep_b, spec_a, spec_b,
         smp_a, smp_b, path_a, reason_a, path_b, reason_b) = self._run_two_shard_fixture(db)
        self.assertEqual(reason_a, 'promoted_statistical')
        self.assertEqual(reason_b, 'promoted_statistical')
        self.assertEqual(path_a.evidence_kind, 'statistical')
        self.assertEqual(path_a.cells['correct_count'].to_list(), [886, 954])
        self.assertEqual(path_b.cells['correct_count'].to_list(), [876, 944])
        validate_statistical_path_deps(path_a, doms)

        # Statistical path missing reference_evaluator/rng domain must reject.
        bad_path = EvidencePath(
            'p-bad', 'A', 1, {'correct_count': Interval(886, 954)},
            frozenset({'AUD_A', 'CMT', 'MAN'}), 'aud', dd_a,
            evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='bad-ev',
        )
        with self.assertRaises(ValueError):
            validate_statistical_path_deps(bad_path, doms)

        # Joint scenario reasoning reproduces exact [0, 2000] -> [1762, 1898].
        hard = {('A', 'correct_count'): Interval(0, 1000), ('B', 'correct_count'): Interval(0, 1000)}
        primary_paths = {
            'A': [EvidencePath('pA', 'A', 1, {'correct_count': Interval(920, 920)}, frozenset({'R'}), 'run-r', dd_a)],
            'B': [EvidencePath('pB', 'B', 1, {'correct_count': Interval(910, 910)}, frozenset({'R'}), 'run-r', dd_b)],
        }
        enhanced_paths = {
            'A': primary_paths['A'] + [path_a],
            'B': primary_paths['B'] + [path_b],
        }
        sum_c = (Constraint('total_correct', (Term('A', 'correct_count', 1), Term('B', 'correct_count', 1)), 0),)
        acc_c = (Constraint('acc_ge_1600', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1)), 1600),)
        revocable = frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A', 'AUD_B', 'REF_B', 'RNG_B'})
        fam = ScenarioFamily(revocable, max_failures=1)

        with RiskLedger(db) as ledger:
            before_sum = evaluate_joint_risk_scenarios(
                sum_c, primary_paths, hard, fam, domain_registry=doms,
                risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon='h-joint',
            )
            after_sum = evaluate_joint_risk_scenarios(
                sum_c, enhanced_paths, hard, fam, domain_registry=doms,
                risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon='h-joint',
            )
            after_acc = evaluate_joint_risk_scenarios(
                acc_c, enhanced_paths, hard, fam, domain_registry=doms,
                risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon='h-joint',
            )
        self.assertEqual(before_sum.robust.robust['total_correct'].to_list(), [0, 2000])
        self.assertEqual(before_sum.evidence_basis, 'deterministic')
        self.assertEqual(after_sum.robust.robust['total_correct'].to_list(), [1762, 1898])
        # Risk charged ONCE per unique risk_event_id across all 8 scenarios and multiple constraints!
        self.assertEqual(after_sum.risk_spent, Fraction(1, 20))
        self.assertEqual(after_sum.evidence_basis, 'hybrid_deterministic_statistical')
        self.assertEqual(after_acc.robust.status, DecisionStatus.PASS)

        # Shared risk_event_id referenced in two paths counts once (not twice), unless alpha conflicts.
        dup_same = EvidencePath(
            'p-dup-a', 'A', 1, {'correct_count': Interval(886, 954)},
            spec_a.required_domains, 'aud-a', dd_a,
            evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='auditA',
        )
        shared_res = evaluate_joint_risk_scenarios(
            sum_c, {'A': primary_paths['A'] + [path_a, dup_same], 'B': primary_paths['B'] + [path_b]},
            hard, fam, domain_registry=doms, risk_limit=Fraction(1, 20),
        )
        self.assertEqual(shared_res.risk_spent, Fraction(1, 20))

        # Invalidated historical risk in ledger must still count toward budget and reject invalidated path.
        with RiskLedger(db) as ledger:
            ledger.invalidate('auditA', reason='bad_ref')
            after_inv = evaluate_joint_risk_scenarios(
                acc_c, enhanced_paths, hard, fam, domain_registry=doms,
                risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon='h-joint',
            )
        self.assertEqual(after_inv.robust.status, DecisionStatus.ABSTAIN)
        self.assertEqual(after_inv.risk_spent, Fraction(1, 20))

        # Contradiction between primary and statistical bound fails closed (ABSTAIN).
        contradict = EvidencePath(
            'p-contra', 'A', 1, {'correct_count': Interval(500, 520)},
            spec_a.required_domains, 'aud-c', dd_a,
            evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='ev-contra',
        )
        contra_res = evaluate_joint_risk_scenarios(
            acc_c, {'A': primary_paths['A'] + [contradict], 'B': primary_paths['B']},
            hard, fam, domain_registry=doms, risk_limit=Fraction(1, 20),
        )
        self.assertEqual(contra_res.robust.status, DecisionStatus.ABSTAIN)
        self.assertEqual(contra_res.robust.reason, 'path_contradiction')

    def test_c118_c119_unified_planner_and_receipt_replay(self):
        # High discrepancy or compute limit triggers EXACT_FALLBACK.
        plan_hi = unified_plan_action(
            DecisionStatus.ABSTAIN,
            critical_scenarios=(('R',),),
            candidates=(
                PlannerAction('audit-1', 'AUDIT_SAMPLE', 200, Fraction(1, 40), frozenset({('R',)}), frozenset({'AUD_A'})),
            ),
            remaining_alpha=Fraction(1, 20),
            remaining_bytes=1000,
            high_discrepancy_detected=True,
        )
        self.assertEqual(plan_hi.action_kind, 'EXACT_FALLBACK')
        self.assertFalse(plan_hi.projected_gain_is_verified)
        self.assertFalse(plan_hi.deploy_authorized)

        # Exhausted alpha falls back to EXACT_FALLBACK rather than dropping audit.
        plan_no_alpha = unified_plan_action(
            DecisionStatus.ABSTAIN,
            critical_scenarios=(('R',),),
            candidates=(
                PlannerAction('audit-1', 'AUDIT_SAMPLE', 200, Fraction(1, 40), frozenset({('R',)}), frozenset({'AUD_A'})),
            ),
            remaining_alpha=Fraction(0),
            remaining_bytes=1000,
        )
        self.assertEqual(plan_no_alpha.action_kind, 'EXACT_FALLBACK')

        # Choose feasible cheaper AUDIT_SAMPLE when progressive plane is not cheaper/available.
        plan_ok = unified_plan_action(
            DecisionStatus.ABSTAIN,
            critical_scenarios=(('R',),),
            candidates=(
                PlannerAction('alt-1', 'ALT_PATH', 800, Fraction(0), frozenset({('R',)}), frozenset({'W'})),
                PlannerAction('audit-1', 'AUDIT_SAMPLE', 200, Fraction(1, 40), frozenset({('R',)}), frozenset({'AUD_A'})),
            ),
            remaining_alpha=Fraction(1, 20),
            remaining_bytes=1000,
        )
        self.assertEqual(plan_ok.action_kind, 'AUDIT_SAMPLE')
        self.assertEqual(plan_ok.action_id, 'audit-1')
        self.assertFalse(plan_ok.projected_gain_is_verified)

        # Cannot set deploy_authorized=True on AuditReceipt in Phase 06.
        with self.assertRaises(ValueError):
            AuditReceipt(
                contract_id=digest('c', b'1'), generation=0, risk_horizon='h',
                risk_limit=[1, 20], total_risk_spent=[1, 20], unique_risk_events={'a': [1, 20]},
                registered_denominator=2000, k_failures=1, before_bounds=[0, 2000],
                after_bounds=[1762, 1898], by_scenario={'none': [1830, 1830]},
                decision='PASS', evidence_basis='hybrid_deterministic_statistical',
                audit_refs=(), trust_mode='research_fixture', deploy_authorized=True,
            )

    def test_c120_aegis_demo_cli_and_signed_receipt_replay(self):
        out = run_aegis_demo(fixture_seed=20261219)
        self.assertEqual(out['N'], 2000)
        self.assertEqual(out['threshold'], 1600)
        self.assertEqual(out['before_bounds'], [0, 2000])
        self.assertEqual(out['after_bounds'], [1762, 1898])
        self.assertEqual(out['per_cohort_upper_disagreements'], 34)
        self.assertEqual(out['audit_intervals'], [[886, 954], [876, 944]])
        self.assertEqual(out['risk_budget'], '1/20')
        self.assertEqual(out['risk_spent'], '1/20')
        self.assertEqual(out['decision'], 'PASS')
        self.assertEqual(out['trust_mode'], 'research_fixture')
        self.assertFalse(out['deploy_authorized'])

        # Replay independently using the returned receipt data and check signing if backend present.
        db = self._tmp_db()
        (doms, cid, dd_a, dd_b, rep_a, rep_b, spec_a, spec_b,
         smp_a, smp_b, path_a, _, path_b, _) = self._run_two_shard_fixture(db)
        hard = {('A', 'correct_count'): Interval(0, 1000), ('B', 'correct_count'): Interval(0, 1000)}
        primary_paths = {
            'A': [EvidencePath('pA', 'A', 1, {'correct_count': Interval(920, 920)}, frozenset({'R'}), 'run-r', dd_a)],
            'B': [EvidencePath('pB', 'B', 1, {'correct_count': Interval(910, 910)}, frozenset({'R'}), 'run-r', dd_b)],
        }
        fam = ScenarioFamily(frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A', 'AUD_B', 'REF_B', 'RNG_B'}), max_failures=1)
        receipt = AuditReceipt(
            contract_id=cid, generation=0, risk_horizon='h-joint',
            risk_limit=[1, 20], total_risk_spent=[1, 20],
            unique_risk_events={'auditA': [1, 40], 'auditB': [1, 40]},
            registered_denominator=2000, k_failures=1,
            before_bounds=[0, 2000], after_bounds=[1762, 1898],
            by_scenario={
                'none': [1830, 1830],
                'R': [1762, 1898],
                'AUD_A': [1830, 1830], 'REF_A': [1830, 1830], 'RNG_A': [1830, 1830],
                'AUD_B': [1830, 1830], 'REF_B': [1830, 1830], 'RNG_B': [1830, 1830],
            },
            decision='PASS', evidence_basis='hybrid_deterministic_statistical',
            audit_refs=(
                {'audit_id': 'auditA', 'report_root': rep_a.report_root, 'shard_id': 'A',
                 'sample_size': 100, 'observed_disagreements': 0, 'upper_disagreements': 34,
                 'alpha': [1, 40], 'interval': [886, 954], 'is_fixture_rng': True},
                {'audit_id': 'auditB', 'report_root': rep_b.report_root, 'shard_id': 'B',
                 'sample_size': 100, 'observed_disagreements': 0, 'upper_disagreements': 34,
                 'alpha': [1, 40], 'interval': [876, 944], 'is_fixture_rng': True},
            ),
            trust_mode='research_fixture', deploy_authorized=False,
        )
        acc_c = (Constraint('acc_ge_1600', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1)), 1600),)
        sum_c = (Constraint('total_correct', (Term('A', 'correct_count', 1), Term('B', 'correct_count', 1)), 0),)
        self.assertTrue(replay_audit_receipt(
            receipt,
            sum_constraint=sum_c[0],
            decision_constraint=acc_c[0],
            primary_paths=primary_paths,
            hard_domains=hard,
            family=fam,
            domain_registry=doms,
            audit_inputs=[(spec_a, rep_a, smp_a, dd_a), (spec_b, rep_b, smp_b, dd_b)],
        ))
        # Forged after_bounds fails independent replay.
        forged = AuditReceipt(**{**receipt.body_dict(), 'after_bounds': [1800, 1898]})
        self.assertFalse(replay_audit_receipt(
            forged,
            sum_constraint=sum_c[0],
            decision_constraint=acc_c[0],
            primary_paths=primary_paths,
            hard_domains=hard,
            family=fam,
            domain_registry=doms,
            audit_inputs=[(spec_a, rep_a, smp_a, dd_a), (spec_b, rep_b, smp_b, dd_b)],
        ))
        if Ed25519PrivateKey is not None:
            priv = Ed25519PrivateKey.generate()
            reg = KeyRegistry()
            reg.add('k1', priv.public_key(), node='auditor-1', group='verifiers')
            signed = sign_audit_receipt(receipt, priv, key_id='k1', node='auditor-1', group='verifiers')
            self.assertTrue(verify_audit_receipt(signed, reg))
            self.assertFalse(verify_audit_receipt(signed, KeyRegistry()))

    def test_read_only_console_audit_endpoint(self):
        import urllib.request
        from eqee.web import make_server
        import threading
        db = self._tmp_db()
        out = run_aegis_demo(persist_db=str(db), fixture_seed=20261219)
        self.assertEqual(out['persisted_hash'], out['receipt_hash'])
        with make_server(0, aegis_audit_db=db) as srv:
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                url = f'http://127.0.0.1:{srv.server_port}/api/aegis/audits'
                with urllib.request.urlopen(url, timeout=5) as resp:
                    payload = json.loads(resp.read().decode('utf-8'))
                self.assertTrue(payload['configured'])
                self.assertEqual(len(payload['audits']), 1)
                self.assertEqual(payload['audits'][0]['after_bounds'], [1762, 1898])
                self.assertFalse(payload['audits'][0]['deploy_authorized'])
            finally:
                srv.shutdown()
                t.join(timeout=5)
