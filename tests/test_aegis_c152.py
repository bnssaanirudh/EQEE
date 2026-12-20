"""C152/C124: Genuine NIST P-256 Pedersen + CDS94 HVZK binary-sum proof tests."""
import importlib.util
import unittest

from eqee.aegis_canonical import digest

HAS_ECDSA = importlib.util.find_spec('ecdsa') is not None


@unittest.skipUnless(HAS_ECDSA, 'ecdsa extra ([zk]) required for Pedersen+CDS94 proof test')
class AegisPedersenCDS94Tests(unittest.TestCase):
    def test_valid_proof_and_tamper_rejections(self):
        from eqee.aegis_zk_sum import BinarySumProof, prove_binary_sum, verify_binary_sum
        cid = digest('zk-c', b'1'); md = digest('zk-m', b'1'); root = digest('zk-r', b'1')
        bits = [1, 0, 1, 1, 0, 1, 0, 1, 1, 1]  # N=10, R=7
        proof, gen_ms = prove_binary_sum(bits, contract_id=cid, model_digest=md, report_root=root)
        self.assertEqual(proof.sample_count, 10)
        self.assertEqual(proof.claimed_correct, 7)
        self.assertEqual(proof.scheme, 'nistp256_pedersen_cds94_hvzk')
        ok, rsn, ver_ms = verify_binary_sum(
            proof, expected_contract_id=cid, expected_model_digest=md,
            expected_report_root=root, expected_claimed_correct=7,
        )
        self.assertTrue(ok, rsn)
        # Compare proof bytes honestly vs packed raw bits (2 bytes for 10 bits).
        self.assertGreater(proof.serialized_bytes(), 1000)
        print(f'C152 N=10 proof_bytes={proof.serialized_bytes()} (vs 2 B raw), gen_ms={gen_ms:.2f}, ver_ms={ver_ms:.2f}')

        # Wrong claimed_correct rejects.
        self.assertFalse(verify_binary_sum(proof, expected_contract_id=cid, expected_model_digest=md, expected_report_root=root, expected_claimed_correct=8)[0])
        forged_r = BinarySumProof(**{**proof.__dict__, 'claimed_correct': 8})
        self.assertFalse(verify_binary_sum(forged_r, expected_contract_id=cid, expected_model_digest=md, expected_report_root=root)[0])
        # Wrong context rejects.
        self.assertFalse(verify_binary_sum(proof, expected_contract_id=digest('other', b'x'), expected_model_digest=md, expected_report_root=root)[0])
        # Mutated bit-proof scalar rejects.
        bp = list(proof.bit_proofs)
        a0, a1, e0, s0, s1 = bp[0]
        bp[0] = (a0, a1, (e0 + 1) % 100000, s0, s1)
        forged_bp = BinarySumProof(**{**proof.__dict__, 'bit_proofs': tuple(bp)})
        self.assertFalse(verify_binary_sum(forged_bp, expected_contract_id=cid, expected_model_digest=md, expected_report_root=root)[0])
        # Non-binary input rejected at proving time.
        with self.assertRaises(ValueError):
            prove_binary_sum([0, 2, 1], contract_id=cid, model_digest=md, report_root=root)
