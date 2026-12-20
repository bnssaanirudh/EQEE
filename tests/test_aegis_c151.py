"""C151: Expanded TDX/SEV-SNP/CCA attestation engine, replay & no-mock tests."""
import unittest

from eqee.aegis_attestation import (
    HardwareAttestationEngine,
    PlatformAttestationPolicy,
    PlatformAttestationQuote,
)
from eqee.aegis_canonical import digest


class AegisHardwareAttestationTests(unittest.TestCase):
    def test_policies_replay_and_fail_closed(self):
        fw = digest('fw', b'tdx-v1')
        rt = digest('rt', b'eval-v1')
        md = digest('md', b'm1')
        with self.assertRaises(ValueError):
            PlatformAttestationPolicy('bad', frozenset({'intel_tdx'}), frozenset({fw}), frozenset({rt}), allow_mock_for_deployment=True)
        pol = PlatformAttestationPolicy('p1', frozenset({'intel_tdx', 'amd_sev_snp'}), frozenset({fw}), frozenset({rt}))
        eng = HardwareAttestationEngine(pol)
        q_mock = PlatformAttestationQuote('intel_tdx', 'q1', 'n1', fw, md, rt, 10, 100, b'quote', is_mock=True)
        r1 = eng.verify_quote(q_mock, expected_nonce='n1', expected_model_digest=md, now=20)
        self.assertEqual(r1.status, 'MOCK_UNTRUSTED')
        self.assertFalse(r1.deploy_authorized)
        self.assertFalse(r1.trusted_hardware_chain)
        # Replayed nonce rejected.
        self.assertEqual(eng.verify_quote(q_mock, expected_nonce='n1', expected_model_digest=md, now=20).status, 'REJECTED')
        # Non-mock quote fails closed (no hardware root-of-trust chain on this host).
        q_real = PlatformAttestationQuote('amd_sev_snp', 'q2', 'n2', fw, md, rt, 10, 100, b'real-bytes', is_mock=False)
        r2 = eng.verify_quote(q_real, expected_nonce='n2', expected_model_digest=md, now=20)
        self.assertEqual(r2.status, 'UNSUPPORTED_NO_HARDWARE_ROOT')
        self.assertFalse(r2.deploy_authorized)
        # Disallowed platform rejected.
        q_cca = PlatformAttestationQuote('arm_cca', 'q3', 'n3', fw, md, rt, 10, 100, b'cca', is_mock=False)
        self.assertEqual(eng.verify_quote(q_cca, expected_nonce='n3', expected_model_digest=md, now=20).status, 'REJECTED')
