"""C143: Shared context dictionaries, batched report envelopes, replay & isolation."""
import unittest

from eqee.aegis_batched import (
    ContextDictionary,
    ContextRegistry,
    decode_batched_reports,
    encode_batched_reports,
)
from eqee.aegis_canonical import digest
from eqee.aegis_types import Limits
from eqee.signing import Ed25519PrivateKey, KeyRegistry


class AegisBatchedContextTests(unittest.TestCase):
    def test_shared_context_batch_roundtrip_replay_isolation_and_caps(self):
        ctx = ContextDictionary(
            contract_id=digest('c', b'1'), model_digest=digest('m', b'1'),
            dataset_manifest_digest=digest('d', b'1'), evaluator_digest=digest('e', b'1'),
            preprocessing_digest=digest('p', b'1'), generation=0,
            commitment_domain='CMT', manifest_domain='MAN', runtime_domain='R',
        )
        creg = ContextRegistry()
        creg.register(ctx)
        priv = Ed25519PrivateKey.generate()
        kreg = KeyRegistry()
        kreg.add('agg-1', priv.public_key(), node='cohort-a', group='aggs')

        entries = [(f'S{i:03d}', 100, 90, b'\xff' * 13) for i in range(100)]
        wire = encode_batched_reports(ctx, entries, batch_nonce=b'\x01' * 16, private_key=priv, key_id='agg-1')
        seen = set()
        r_ctx, dec, sig_ok = decode_batched_reports(
            wire, creg, key_registry=kreg, expected_node='cohort-a', expected_group='aggs', seen_nonces=seen,
        )
        self.assertEqual(r_ctx, ctx)
        self.assertEqual(len(dec), 100)
        self.assertTrue(sig_ok)
        # Massive savings: 100 reports share ONE 32 B context_id + ONE 64 B Ed25519 sig.
        self.assertLess(len(wire), 2800)

        # Replay rejected.
        with self.assertRaises(ValueError):
            decode_batched_reports(wire, creg, key_registry=kreg, expected_node='cohort-a', expected_group='aggs', seen_nonces=seen)
        # Unknown context rejected (context isolation).
        with self.assertRaises(ValueError):
            decode_batched_reports(wire, ContextRegistry(), key_registry=kreg, expected_node='cohort-a', expected_group='aggs')
        # Duplicate shard_id rejected.
        with self.assertRaises(ValueError):
            encode_batched_reports(ctx, [entries[0], entries[0]], batch_nonce=b'\x02' * 16)
        # Retired signer rejected.
        kreg.retire('agg-1')
        with self.assertRaises(ValueError):
            decode_batched_reports(wire, creg, key_registry=kreg, expected_node='cohort-a', expected_group='aggs')
        # Oversized cap rejected before decode.
        with self.assertRaises(ValueError):
            encode_batched_reports(ctx, entries, batch_nonce=b'\x03' * 16, limits=Limits(max_wire_bytes=256))
