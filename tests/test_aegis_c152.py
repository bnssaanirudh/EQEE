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

    def test_report_root_binds_committed_vector_preventing_substitution(self):
        from eqee.aegis_report import BinaryScoreReport, build_binary_score_report, sign_report
        from eqee.aegis_zk_sum import (
            prove_binary_sum,
            prove_binary_sum_for_report,
            verify_binary_sum_against_report,
            verify_vector_matches_commitments,
        )
        from eqee.signing import Ed25519PrivateKey, KeyRegistry

        priv = Ed25519PrivateKey.generate()
        reg = KeyRegistry()
        reg.add('k-zk', priv.public_key(), node='client-0', group='clients')
        members = tuple(f'm-{i}' for i in range(6))
        cid = digest('zk-c2', b'1'); md = digest('zk-m2', b'1')
        dd = digest('zk-d2', b'1'); ed = digest('zk-e2', b'1'); pd = digest('zk-p2', b'1')
        honest_bits = [0, 0, 1, 0, 0, 1]  # R=2

        proof, report, blindings, _ = prove_binary_sum_for_report(
            honest_bits, shard_id='S0', members=members,
            contract_id=cid, model_digest=md, dataset_manifest_digest=dd,
            evaluator_digest=ed, preprocessing_digest=pd, generation=0,
            runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
            private_key=priv, key_id='k-zk', node='client-0', group='clients',
        )
        ok, rsn, _ = verify_binary_sum_against_report(proof, report, reg, expected_members=members)
        self.assertTrue(ok, rsn)
        self.assertTrue(verify_vector_matches_commitments(honest_bits, blindings, proof))

        # Critical exploit test: prover generates a valid CDS94 proof for a DIFFERENT vector
        # ([1,1,1,1,1,1], R=6) while reusing the honest report_root -> MUST BE REJECTED!
        swap_proof, _ = prove_binary_sum(
            [1, 1, 1, 1, 1, 1],
            contract_id=report.contract_id, model_digest=report.model_digest,
            report_root=report.report_root,
        )
        ok_swap, rsn_swap, _ = verify_binary_sum_against_report(swap_proof, report, reg, expected_members=members)
        self.assertFalse(ok_swap)
        self.assertEqual(rsn_swap, 'proof_vector_not_bound_to_report_root')

        # Opening audit against wrong vector also fails.
        self.assertFalse(verify_vector_matches_commitments([1, 1, 1, 1, 1, 1], blindings, proof))

        # Full-vector (non-ZK-bound) report cannot be accepted by ZK verifier.
        full_rep = sign_report(
            build_binary_score_report(
                shard_id='S0', members=members, scores=honest_bits,
                contract_id=cid, model_digest=md, dataset_manifest_digest=dd,
                evaluator_digest=ed, preprocessing_digest=pd, generation=0,
                runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
            ),
            priv, key_id='k-zk', node='client-0', group='clients',
        )
        ok_full, rsn_full, _ = verify_binary_sum_against_report(proof, full_rep, reg, expected_members=members)
        self.assertFalse(ok_full)
        self.assertEqual(rsn_full, 'report_not_zk_bound')

        # Embedded plaintext bits in a ZK-bound report are rejected.
        leaked = BinaryScoreReport(**{**report.__dict__, 'packed_bits': b'\x01'})
        ok_leak, rsn_leak, _ = verify_binary_sum_against_report(proof, leaked, reg, expected_members=members)
        self.assertFalse(ok_leak)
        self.assertEqual(rsn_leak, 'zk_report_must_not_embed_plaintext_bits')

        # Tampered commitments_root (even with valid signature removed/re-signed mismatch) rejects.
        tampered_root_rep = BinaryScoreReport(**{**report.__dict__, 'commitments_root': digest('bad', b'1')})
        self.assertFalse(verify_binary_sum_against_report(proof, tampered_root_rep, reg, expected_members=members)[0])

        # Unsigned or retired signer fails closed.
        reg.retire('k-zk')
        self.assertFalse(verify_binary_sum_against_report(proof, report, reg, expected_members=members)[0])
