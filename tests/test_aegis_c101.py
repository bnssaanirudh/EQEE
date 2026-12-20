"""C101-C105: Authenticated binary score vectors, consistency, runtime/integrity split, AuditSpec."""
from dataclasses import replace
from fractions import Fraction
import unittest

from eqee.aegis_commitment import pack_plane_bits
from eqee.aegis_report import (
    AuditSpec,
    BinaryScoreReport,
    build_binary_score_report,
    evaluate_audit_eligibility,
    sign_report,
    verify_report_consistency,
    verify_report_signature,
)
from eqee.signing import KeyRegistry, generate_private_key


class AegisReportTests(unittest.TestCase):
    def _fixture(self, bits=(1, 1, 1, 1, 1, 1, 1, 0, 0, 0)):
        members = tuple(f'm{i:02d}' for i in range(len(bits)))
        report = build_binary_score_report(
            shard_id='A',
            members=members,
            scores=bits,
            contract_id='a' * 64,
            model_digest='1' * 64,
            dataset_manifest_digest='2' * 64,
            evaluator_digest='3' * 64,
            preprocessing_digest='4' * 64,
            generation=1,
            runtime_domain='R',
            commitment_domain='C_ROOT',
            manifest_domain='M_DATA',
        )
        return members, report

    def test_c101_c102_valid_vector_and_tamper_rejections(self):
        members, report = self._fixture()
        self.assertEqual(report.sample_count, 10)
        self.assertEqual(report.claimed_correct, 7)
        verify_report_consistency(
            report, members,
            expected_contract_id='a' * 64,
            expected_model_digest='1' * 64,
            expected_dataset_digest='2' * 64,
            expected_evaluator_digest='3' * 64,
            expected_generation=1,
        )
        # Claimed aggregate 8 with only 7 ones MUST fail
        with self.assertRaises(ValueError):
            verify_report_consistency(replace(report, claimed_correct=8), members)
        # Changed single bit fails root/count check
        flipped = bytes([report.packed_bits[0] ^ 0x80]) + report.packed_bits[1:]
        with self.assertRaises(ValueError):
            verify_report_consistency(replace(report, packed_bits=flipped), members)
        # Non-zero canonical padding bit (N=10 -> low 6 bits of byte 1 must be 0) fails
        bad_pad = report.packed_bits[:1] + bytes([report.packed_bits[1] | 0x01])
        with self.assertRaises(ValueError):
            verify_report_consistency(replace(report, packed_bits=bad_pad), members)
        # Omitted or duplicate member index rejected
        with self.assertRaises(ValueError):
            verify_report_consistency(report, members[:-1])
        with self.assertRaises(ValueError):
            verify_report_consistency(report, members[:-1] + (members[0],))
        # Context mismatch rejected
        with self.assertRaises(ValueError):
            verify_report_consistency(report, members, expected_model_digest='f' * 64)
        with self.assertRaises(ValueError):
            verify_report_consistency(report, members, expected_generation=2)

    def test_c103_signing_and_no_unproved_sum_proof_claim(self):
        members, report = self._fixture()
        key = generate_private_key()
        reg = KeyRegistry(); reg.add('k1', key.public_key(), node='A', group='g0')
        signed = sign_report(report, key, key_id='k1', node='A', group='g0')
        self.assertTrue(verify_report_signature(signed, reg))
        self.assertFalse(verify_report_signature(replace(signed, claimed_correct=8), reg))
        self.assertEqual(signed.sum_proof_mode, 'full_vector_verified')
        self.assertFalse(signed.uses_zk_sum_proof)

    def test_c104_runtime_vs_integrity_separation(self):
        # Runtime semantic failure alone keeps independent audit eligible
        ok, reason = evaluate_audit_eligibility(
            runtime_failed=True, integrity_failed=False, manifest_valid=True, reference_valid=True
        )
        self.assertTrue(ok)
        self.assertEqual(reason, 'audit_eligible_runtime_disqualified')
        # Integrity, manifest, or reference failure blocks audit promotion
        for kwargs in (
            dict(runtime_failed=False, integrity_failed=True, manifest_valid=True, reference_valid=True),
            dict(runtime_failed=False, integrity_failed=False, manifest_valid=False, reference_valid=True),
            dict(runtime_failed=False, integrity_failed=False, manifest_valid=True, reference_valid=False),
        ):
            eligible, _ = evaluate_audit_eligibility(**kwargs)
            self.assertFalse(eligible)

    def test_c105_audit_spec_binding_and_rejections(self):
        members, report = self._fixture()
        spec = AuditSpec(
            audit_id='aud-1',
            contract_id=report.contract_id,
            report_root=report.report_root,
            shard_id=report.shard_id,
            sample_count=10,
            sample_size=4,
            alpha=Fraction(1, 40),
            risk_horizon='h-2026',
            evaluator_id='ref-eval-v1',
            evaluator_digest=report.evaluator_digest,
            reference_domain='W',
            auditor_domain='AUD_1',
            rng_domain='RNG_1',
            commitment_domain='C_ROOT',
            manifest_domain='M_DATA',
            generation=1,
            expires_at=500,
        )
        spec.validate_against_report(report)
        # Wrong report root / evaluator / sample_size / alpha rejected
        with self.assertRaises(ValueError):
            spec.validate_against_report(replace(report, evaluator_digest='f' * 64))
        with self.assertRaises(ValueError):
            replace(spec, sample_size=11)
        with self.assertRaises(ValueError):
            replace(spec, alpha=Fraction(0))
        with self.assertRaises(ValueError):
            replace(spec, sampling_policy='cherry_picked')
