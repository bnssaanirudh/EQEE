"""C153: Privacy minimization, HMAC pseudonyms, redaction, leakage analysis, Laplace DP."""
import unittest

from eqee.aegis_privacy import (
    LaplaceDPLedger,
    analyze_metadata_leakage,
    minimize_report_fields,
    pseudonymize_identity,
    redact_receipt,
)


class AegisPrivacyTests(unittest.TestCase):
    def test_pseudonym_minimization_redaction_and_laplace_dp(self):
        k1 = b'\x11' * 32
        k2 = b'\x22' * 32
        p1 = pseudonymize_identity('writer-f0000', k1, scope='r1')
        self.assertEqual(p1, pseudonymize_identity('writer-f0000', k1, scope='r1'))
        self.assertNotEqual(p1, pseudonymize_identity('writer-f0000', k2, scope='r1'))
        self.assertNotEqual(p1, pseudonymize_identity('writer-f0000', k1, scope='r2'))
        self.assertNotIn('f0000', p1)

        minimized = minimize_report_fields({'contract_id': 'c', 'members': ['secret'], 'packed_bits': b'\x01', 'sample_count': 8})
        self.assertNotIn('members', minimized)
        self.assertNotIn('packed_bits', minimized)

        red = redact_receipt({'contract_id': 'c', 'decision': 'PASS', 'audit_refs': [{'shard_id': 'secret-hospital', 'sample_size': 100, 'alpha': [1, 40]}]})
        self.assertTrue(red['redacted'])
        self.assertNotIn('secret-hospital', str(red))

        leak = analyze_metadata_leakage(400, 1000, exposes_shard_counts=True, exposes_timing=True, exposes_raw_bits=True)
        self.assertFalse(leak['dp_protection_active'])
        self.assertEqual(len(leak['risk_items']), 4)

        dp = LaplaceDPLedger(epsilon_budget=1.0)
        rel = dp.release_count(500, epsilon=0.5, beta=0.05)
        self.assertTrue(rel.dp_noisy)
        self.assertTrue(rel.affects_exact_guarantee)
        self.assertAlmostEqual(dp.remaining, 0.5)
        dp.release_count(500, epsilon=0.5)
        with self.assertRaises(ValueError):
            dp.release_count(500, epsilon=0.1)
