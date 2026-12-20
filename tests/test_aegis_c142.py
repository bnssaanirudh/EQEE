"""C142: Compact canonical binary evidence protocol AEG2 roundtrip & tamper tests."""
import unittest

from eqee.aegis_binary import (
    decode_challenge_bin,
    decode_opening_bin,
    decode_receipt_bin,
    decode_recovery_bin,
    decode_report_bin,
    decode_response_bin,
    encode_challenge_bin,
    encode_opening_bin,
    encode_receipt_bin,
    encode_recovery_bin,
    encode_report_bin,
    encode_response_bin,
)
from eqee.aegis_canonical import canonical_bytes, digest
from eqee.aegis_report import build_binary_score_report, sign_report
from eqee.aegis_types import Limits
from eqee.signing import Ed25519PrivateKey


class AegisBinaryCodecTests(unittest.TestCase):
    def test_all_six_message_types_roundtrip_and_shrink_vs_json(self):
        priv = Ed25519PrivateKey.generate()
        rep = build_binary_score_report(
            shard_id='S0', members=tuple(f'm-{i}' for i in range(1000)),
            scores=[1] * 920 + [0] * 80, contract_id=digest('c', b'1'),
            model_digest=digest('m', b'1'), dataset_manifest_digest=digest('d', b'1'),
            evaluator_digest=digest('e', b'1'), preprocessing_digest=digest('p', b'1'),
            generation=2, runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        )
        rep = sign_report(rep, priv, key_id='k1', node='n1', group='g1')
        rep_dict = {
            'shard_id': rep.shard_id, 'contract_id': rep.contract_id, 'model_digest': rep.model_digest,
            'dataset_manifest_digest': rep.dataset_manifest_digest, 'evaluator_digest': rep.evaluator_digest,
            'preprocessing_digest': rep.preprocessing_digest, 'members_hash': rep.members_hash,
            'report_root': rep.report_root, 'generation': rep.generation, 'sample_count': rep.sample_count,
            'claimed_correct': rep.claimed_correct, 'packed_bits': rep.packed_bits,
            'signature': rep.signature, 'key_id': rep.key_id,
        }
        w_rep = encode_report_bin(rep_dict)
        dec_rep = decode_report_bin(w_rep)
        self.assertEqual(dec_rep['report_root'], rep.report_root)
        self.assertEqual(dec_rep['packed_bits'], rep.packed_bits)
        self.assertEqual(dec_rep['signature'], rep.signature)
        json_rep_len = len(canonical_bytes({**rep_dict, 'packed_bits': rep.packed_bits.hex()}))
        self.assertLess(len(w_rep), json_rep_len)

        # With shared context_id, eliminates 5x32 B digests -> even smaller!
        w_rep_ctx = encode_report_bin(rep_dict, context_id=digest('ctx', b'1'))
        self.assertEqual(len(w_rep) - len(w_rep_ctx), 128)  # 5*32 - 1*32 = 128 B exact savings!

        # Opening
        w_op = encode_opening_bin('S0', 3, 128, b'\xaa' * 16, b'\xbb' * 32, b'\x0f' * 16)
        self.assertEqual(decode_opening_bin(w_op)['plane'], 3)

        # Challenge & Response
        tdig = digest('t', b'1')
        w_ch = encode_challenge_bin('aud1', tdig, rep.report_root, 2, 1000, (b'\x11' * 32).hex(), [0, 5, 99])
        self.assertEqual(decode_challenge_bin(w_ch)['indices'], (0, 5, 99))
        sample = [(i, i % 2, (i + 1) % 2) for i in range(100)]
        w_rs = encode_response_bin(tdig, sample)
        d_tdig, d_smp = decode_response_bin(w_rs)
        self.assertEqual(d_tdig, tdig)
        self.assertEqual(d_smp, tuple(sample))
        json_rs_len = len(canonical_bytes([{'i': i, 'r': r, 't': t} for i, r, t in sample]))
        self.assertLess(len(w_rs), json_rs_len)

        # Receipt & Recovery
        rec_d = {
            'contract_id': rep.contract_id, 'generation': 0, 'registered_denominator': 2000,
            'k_failures': 1, 'risk_limit': [1, 20], 'total_risk_spent': [1, 20],
            'before_bounds': [0, 2000], 'after_bounds': [1762, 1898],
            'decision': 'PASS', 'trust_mode': 'authenticated', 'deploy_authorized': False,
            'signature': rep.signature, 'key_id': 'k1',
        }
        w_rc = encode_receipt_bin(rec_d)
        self.assertEqual(decode_receipt_bin(w_rc)['after_bounds'], [1762, 1898])
        w_rv = encode_recovery_bin('EXACT_FALLBACK', rep.contract_id, 1, 'S0', 'high_discrepancy')
        self.assertEqual(decode_recovery_bin(w_rv)['action'], 'EXACT_FALLBACK')

        # Strict trailing-byte, truncation, wrong-type, and cap rejections.
        with self.assertRaises(ValueError):
            decode_report_bin(w_rep + b'\x00')
        with self.assertRaises(ValueError):
            decode_report_bin(w_rep[:-1])
        with self.assertRaises(ValueError):
            decode_opening_bin(w_rep)
        with self.assertRaises(ValueError):
            encode_report_bin(rep_dict, limits=Limits(max_wire_bytes=64))
