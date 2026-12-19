"""C14: Domain-separated Ed25519 envelope verification adapting KeyRegistry."""
from dataclasses import replace
import unittest

from eqee.aegis_canonical import digest
from eqee.aegis_frames import (
    FRAME_PAYLOAD_DOMAIN,
    FrameHeader,
    PROTOCOL_VERSION,
    UnsignedFixtureEnvelope,
    sign_envelope,
    signing_bytes,
    verify_envelope,
)
from eqee.signing import KeyRegistry, generate_private_key


class AegisSignedEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_private_key()
        self.registry = KeyRegistry()
        self.registry.add('k1', self.key.public_key(), node='shard-a', group='g1')
        self.header = FrameHeader(
            protocol=PROTOCOL_VERSION, kind='ROOT',
            contract_id='c' * 64, source_id='shard-a', source_version=4,
            challenge='chal-9', request_id='req-9', sequence=2, generation=3,
        )
        self.payload = b'{"root":"ok"}'

    def test_valid_signed_envelope_and_context_bindings(self):
        env = sign_envelope(self.header, self.payload, self.key, key_id='k1', node='shard-a', group='g1')
        self.assertTrue(verify_envelope(
            env, self.registry,
            expected_contract_id='c' * 64,
            expected_challenge='chal-9',
            expected_generation=3,
            min_source_version=4,
        ))
        self.assertNotEqual(
            signing_bytes(self.header, env.payload_digest),
            digest('eqee-legacy', self.payload),
        )

    def test_tampering_context_and_signer_failures(self):
        env = sign_envelope(self.header, self.payload, self.key, key_id='k1', node='shard-a', group='g1')
        # Tampered payload
        self.assertFalse(verify_envelope(replace(env, payload=b'{"root":"evil"}'), self.registry))
        # Tampered header fields (version, challenge, sequence, generation, contract_id)
        for change in (
            {'source_version': 5},
            {'challenge': 'chal-other'},
            {'sequence': 9},
            {'generation': 4},
            {'contract_id': 'd' * 64},
        ):
            tampered = replace(env, header=replace(self.header, **change))
            self.assertFalse(verify_envelope(tampered, self.registry))
        # Wrong expected context rejected even with valid signature
        self.assertFalse(verify_envelope(env, self.registry, expected_challenge='wrong'))
        self.assertFalse(verify_envelope(env, self.registry, expected_generation=99))
        self.assertFalse(verify_envelope(env, self.registry, min_source_version=5))
        # Unknown key ID rejected
        unknown_key = generate_private_key()
        env_unknown = sign_envelope(self.header, self.payload, unknown_key, key_id='unknown', node='shard-a', group='g1')
        self.assertFalse(verify_envelope(env_unknown, self.registry))
        # Retired signer rejected
        self.registry.retire('k1')
        self.assertFalse(verify_envelope(env, self.registry))

    def test_unsigned_fixture_cannot_certify_or_deploy(self):
        fixture = UnsignedFixtureEnvelope(
            header=self.header,
            payload=self.payload,
            payload_digest=digest(FRAME_PAYLOAD_DOMAIN, self.payload),
        )
        self.assertEqual(fixture.trust_mode, 'research_fixture')
        self.assertFalse(fixture.deploy_authorized)
        self.assertFalse(verify_envelope(fixture, self.registry))
