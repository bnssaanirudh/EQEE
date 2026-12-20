"""C121-C125: Verification providers, exact reference executor, attestation, proof, and privacy gates."""
from fractions import Fraction
import unittest

from eqee.aegis_canonical import digest
from eqee.aegis_report import build_binary_score_report
from eqee.aegis_types import Interval
from eqee.aegis_verification import (
    AttestationEvidence,
    AttestationVerifier,
    DisclosureRequest,
    FixtureMockProvider,
    LocalExactReferenceExecutor,
    PrivacyPolicy,
    ProofStatement,
    UnavailableProofBackend,
    evaluate_disclosure,
    select_provider_route,
)


def _sample_report(scores=(1, 1, 0, 1, 1, 1, 0, 1, 1, 1)):
    n = len(scores)
    return build_binary_score_report(
        shard_id='S0',
        members=tuple(f'm-{i:02d}' for i in range(n)),
        scores=list(scores),
        contract_id=digest('c121-c', b'1'),
        model_digest=digest('c121-m', b'1'),
        dataset_manifest_digest=digest('c121-d', b'1'),
        evaluator_digest=digest('c121-e', b'1'),
        preprocessing_digest=digest('c121-p', b'1'),
        generation=0,
        runtime_domain='R',
        commitment_domain='CMT',
        manifest_domain='MAN',
    )


class AegisVerificationTests(unittest.TestCase):
    def test_c121_mock_provider_cannot_certify_deployment(self):
        mock = FixtureMockProvider('mock-1', 'S0', Interval(8, 8))
        res = mock.verify_route(require_deployment_trust=True)
        self.assertEqual(res.status, 'UNSUPPORTED')
        self.assertFalse(res.trusted_for_deployment)
        self.assertEqual(res.trust_mode, 'research_fixture')

        # Fixture mode returns explicit untrusted route, never deployment-trusted.
        fix = mock.verify_route(require_deployment_trust=False)
        self.assertEqual(fix.status, 'VERIFIED_FIXTURE')
        self.assertFalse(fix.trusted_for_deployment)

        # Selecting among providers skips mock when deployment trust is required.
        picked = select_provider_route([mock], require_deployment_trust=True)
        self.assertEqual(picked.status, 'UNSUPPORTED')
        self.assertFalse(picked.trusted_for_deployment)

    def test_c122_local_exact_reference_executor(self):
        rep = _sample_report([1, 1, 0, 1, 1, 1, 0, 1, 1, 1])  # 8/10
        members = tuple(f'm-{i:02d}' for i in range(10))
        labels = {f'm-{i:02d}': 1 for i in range(10)}
        preds = {f'm-{i:02d}': (1 if i not in (2, 6) else 0) for i in range(10)}
        exec_ = LocalExactReferenceExecutor(
            provider_id='local-ref-1',
            evaluator_digest=rep.evaluator_digest,
            authorized=True,
        )
        res = exec_.execute_exact(rep, members=members, labels=labels, predictions=preds)
        self.assertEqual(res.status, 'VERIFIED_LOCAL_EXACT')
        self.assertEqual(res.interval, Interval(8, 8))
        self.assertEqual(res.evaluated_count, 10)
        self.assertEqual(res.observed_disagreements, 0)
        self.assertFalse(res.is_external_framework_run)

        # Detect disagreement accurately against tampered prediction / oracle.
        preds_bad = dict(preds)
        preds_bad['m-00'] = 0  # disagrees with committed bit 1
        res_bad = exec_.execute_exact(rep, members=members, labels=labels, predictions=preds_bad)
        self.assertEqual(res_bad.interval, Interval(7, 7))
        self.assertEqual(res_bad.observed_disagreements, 1)

        # Unauthorized executor and mismatched/missing member sets fail closed.
        unauth = LocalExactReferenceExecutor('u1', rep.evaluator_digest, authorized=False)
        res_u = unauth.execute_exact(rep, members=members, labels=labels, predictions=preds)
        self.assertEqual(res_u.status, 'UNSUPPORTED')
        self.assertFalse(res_u.trusted_for_deployment)

        with self.assertRaises(ValueError):
            exec_.execute_exact(rep, members=members[:-1], labels=labels, predictions=preds)

        wrong_eval = LocalExactReferenceExecutor('bad-e', digest('other', b'x'), authorized=True)
        with self.assertRaises(ValueError):
            wrong_eval.execute_exact(rep, members=members, labels=labels, predictions=preds)

    def test_c123_attestation_adapter_mock_and_fail_closed(self):
        verifier = AttestationVerifier(
            trusted_measurements=frozenset({digest('fw', b'v1')}),
            trusted_evaluator_digests=frozenset({digest('eval', b'v1')}),
            hardware_root_enabled=False,
        )
        att_mock = AttestationEvidence(
            quote_id='q1', nonce='nonce-1',
            firmware_measurement=digest('fw', b'v1'),
            evaluator_digest=digest('eval', b'v1'),
            issued_at=10, expires_at=100,
            quote_bytes=b'mock-quote',
            is_mock=True,
        )
        # Mock attestation is explicitly labeled and NEVER grants trusted hardware chain status.
        r_mock = verifier.verify(att_mock, expected_nonce='nonce-1', expected_evaluator=digest('eval', b'v1'), now=20)
        self.assertEqual(r_mock.status, 'MOCK_UNTRUSTED')
        self.assertFalse(r_mock.trusted_hardware_chain)
        self.assertFalse(r_mock.proves_metric_truth)

        # Non-mock attestation fails closed when hardware root-of-trust verifier is absent.
        att_real = AttestationEvidence(
            quote_id='q2', nonce='nonce-2',
            firmware_measurement=digest('fw', b'v1'),
            evaluator_digest=digest('eval', b'v1'),
            issued_at=10, expires_at=100,
            quote_bytes=b'opaque-quote',
            is_mock=False,
        )
        r_unavail = verifier.verify(att_real, expected_nonce='nonce-2', expected_evaluator=digest('eval', b'v1'), now=20)
        self.assertEqual(r_unavail.status, 'UNSUPPORTED_NO_HARDWARE_ROOT')
        self.assertFalse(r_unavail.trusted_hardware_chain)

        # Wrong nonce, expired quote, or untrusted firmware always fail closed.
        for bad_kwargs in (
            dict(expected_nonce='wrong', expected_evaluator=digest('eval', b'v1'), now=20),
            dict(expected_nonce='nonce-1', expected_evaluator=digest('eval', b'wrong'), now=20),
            dict(expected_nonce='nonce-1', expected_evaluator=digest('eval', b'v1'), now=100),
        ):
            rb = verifier.verify(att_mock, **bad_kwargs)
            self.assertEqual(rb.status, 'REJECTED')
            self.assertFalse(rb.trusted_hardware_chain)

    def test_c124_proof_backend_absent_or_invalid_fails_closed(self):
        rep = _sample_report()
        stmt = ProofStatement(
            contract_id=rep.contract_id,
            model_digest=rep.model_digest,
            report_root=rep.report_root,
            claimed_correct=rep.claimed_correct,
            sample_count=rep.sample_count,
        )
        backend = UnavailableProofBackend()
        res = backend.verify(stmt, b'fake-proof')
        self.assertEqual(res.status, 'UNSUPPORTED_NO_PROOF_BACKEND')
        self.assertFalse(res.verified)
        self.assertIsNotNone(res.elapsed_ns)
        # Empty proof bytes explicitly rejected.
        res_empty = backend.verify(stmt, b'')
        self.assertEqual(res_empty.status, 'REJECTED_EMPTY_PROOF')
        self.assertFalse(res_empty.verified)

    def test_c125_privacy_policy_denies_unapproved_disclosure_and_no_fake_dp(self):
        policy = PrivacyPolicy(
            policy_id='priv-v1',
            allow_raw_sample_disclosure=False,
            allow_group_membership_disclosure=False,
            max_audit_sample_fraction=Fraction(1, 5),
            approved_recipients=frozenset({'auditor-1'}),
            dp_mechanism=None,
        )
        self.assertFalse(policy.dp_enabled)
        # Claiming DP without a real mechanism must raise.
        with self.assertRaises(ValueError):
            PrivacyPolicy('bad-dp', False, False, Fraction(1, 5), frozenset(), dp_mechanism='gaussian_unverified')

        # Raw sample disclosure denied.
        d_raw = evaluate_disclosure(
            policy,
            DisclosureRequest('auditor-1', 'raw_sample', sample_count=100, population_count=1000, contains_group_ids=False),
        )
        self.assertFalse(d_raw.approved)
        self.assertEqual(d_raw.reason, 'raw_sample_disclosure_denied')

        # Group membership disclosure denied.
        d_grp = evaluate_disclosure(
            policy,
            DisclosureRequest('auditor-1', 'aggregate_counts', sample_count=10, population_count=1000, contains_group_ids=True),
        )
        self.assertFalse(d_grp.approved)
        self.assertEqual(d_grp.reason, 'group_membership_disclosure_denied')

        # Oversized audit sample fraction denied.
        d_big = evaluate_disclosure(
            policy,
            DisclosureRequest('auditor-1', 'binary_score_subset', sample_count=300, population_count=1000, contains_group_ids=False),
        )
        self.assertFalse(d_big.approved)
        self.assertEqual(d_big.reason, 'sample_fraction_exceeds_policy')

        # Unapproved recipient denied.
        d_who = evaluate_disclosure(
            policy,
            DisclosureRequest('external-unknown', 'aggregate_counts', sample_count=10, population_count=1000, contains_group_ids=False),
        )
        self.assertFalse(d_who.approved)
        self.assertEqual(d_who.reason, 'recipient_not_approved')

        # Authorized bounded aggregate disclosure approved with explicit dp_enabled=False.
        d_ok = evaluate_disclosure(
            policy,
            DisclosureRequest('auditor-1', 'binary_score_subset', sample_count=100, population_count=1000, contains_group_ids=False),
        )
        self.assertTrue(d_ok.approved)
        self.assertFalse(d_ok.dp_enabled)
        self.assertIn('no_dp_guarantee', d_ok.leakage_notes)
