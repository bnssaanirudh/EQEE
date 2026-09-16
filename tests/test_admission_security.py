"""Adversarial admission checks beyond signature integrity."""

from dataclasses import replace
from pathlib import Path
import unittest
import uuid

from eqee.evidence import Gate, witness
from eqee.locality import DecisionRule
from eqee.pipeline import RoundController, Submission
from eqee.replay import SQLiteReplayWindow
from eqee.signing import (KeyRegistry, SQLiteKeyRegistry, generate_private_key,
                           sign_capsule)
from tests.test_pipeline import submission


class IdentityTests(unittest.TestCase):
    def test_registered_key_cannot_impersonate_node_or_group(self):
        key = generate_private_key()
        registry = KeyRegistry()
        registry.add('key', key.public_key(), node='alice', group='lab-a')
        original = submission('alice', 'lab-a').capsule
        self.assertTrue(registry.verify(sign_capsule(original, key, 'key')))
        for changes in ({'node': 'bob'}, {'group': 'lab-b'}):
            forged = sign_capsule(replace(original, **changes), key, 'key')
            self.assertFalse(registry.verify(forged))

    def test_key_rotation_preserves_identity_and_retirement(self):
        registry = KeyRegistry()
        old, new = generate_private_key(), generate_private_key()
        registry.add('old', old.public_key(), node='alice', group='lab-a')
        registry.add('new', new.public_key(), node='alice', group='lab-a')
        capsule = submission('alice', 'lab-a').capsule
        registry.retire('old')
        self.assertFalse(registry.verify(sign_capsule(capsule, old, 'old')))
        self.assertTrue(registry.verify(sign_capsule(capsule, new, 'new')))
        with self.assertRaises(ValueError):
            registry.add('alias', new.public_key(), node='bob', group='lab-b')
        with self.assertRaises(ValueError):
            registry.add('changed-group', generate_private_key().public_key(),
                         node='alice', group='lab-b')

    def test_malformed_signatures_return_false(self):
        key = generate_private_key()
        registry = KeyRegistry()
        registry.add('key', key.public_key(), node='alice', group='lab-a')
        original = sign_capsule(submission('alice', 'lab-a').capsule, key, 'key')
        for changes in ({'key_id': []}, {'signature': []}, {'signature': 12},
                        {'signature': 'ff' * 65}, {'node': []}, {'group': {}}):
            with self.subTest(changes=changes):
                self.assertFalse(registry.verify(replace(original, **changes)))

    def test_sqlite_registry_survives_restart_and_retirement(self):
        path = Path(__file__).parent / 'runtime' / f'keys-{uuid.uuid4().hex}.sqlite3'
        self.addCleanup(lambda: [
            Path(str(path) + suffix).unlink(missing_ok=True)
            for suffix in ('', '-wal', '-shm')
        ])
        private_key = generate_private_key()
        capsule = submission('alice', 'lab-a').capsule
        registry = SQLiteKeyRegistry(path)
        registry.add('key', private_key.public_key(), node='alice', group='lab-a')
        signed = sign_capsule(capsule, private_key, 'key')
        self.assertTrue(registry.verify(signed))
        registry.close()

        reopened = SQLiteKeyRegistry(path)
        self.assertTrue(reopened.verify(signed))
        reopened.retire('key')
        self.assertFalse(reopened.verify(signed))
        reopened.close()
        final = SQLiteKeyRegistry(path)
        self.assertFalse(final.verify(signed))
        final.close()


class AdmissionBoundaryTests(unittest.TestCase):
    def test_gate_rejects_malformed_capsules_without_crashing(self):
        original = submission('alice', 'lab-a').capsule
        changes = ({'node': []}, {'group': []}, {'quality': 'high'},
                   {'timestamp': None}, {'witness': None}, {'witness': ([],)},
                   {'round_id': True}, {'quality': True})
        for change in changes:
            with self.subTest(change=change):
                gate = Gate(1, 'challenge', 'model', 'config', witness(9))
                self.assertFalse(gate.admit(replace(original, **change), 10))

    def test_gate_rejects_invalid_reference_configuration(self):
        for reference in ((), (float('nan'),), ('bad',)):
            with self.subTest(reference=reference), self.assertRaises(ValueError):
                Gate(1, 'challenge', 'model', 'config', reference)

    def test_replayed_report_does_not_mask_later_fresh_sequence(self):
        path = Path(__file__).parent / 'runtime' / f'security-{uuid.uuid4().hex}.sqlite3'
        replay = SQLiteReplayWindow(path)
        def cleanup():
            replay.close()
            for suffix in ('', '-wal', '-shm'):
                Path(str(path) + suffix).unlink(missing_ok=True)
        self.addCleanup(cleanup)
        replay.admit('alice', round_id=1, sequence=1, now=9)
        stale = submission('alice', 'lab-a')
        fresh = Submission(replace(stale.capsule, seq=2), stale.payload)
        reports = [stale, fresh, submission('bob', 'lab-b'),
                   submission('carol', 'lab-c')]
        controller = RoundController(
            round_id=1, challenge='challenge', model='model', config='config',
            reference_witness=witness(9),
            decision_rule=DecisionRule('accuracy', 'ge', 0.65), replay_window=replay,
        )
        result = controller.evaluate(reports, now=10, expected_total_support=30)
        self.assertEqual(result.decision, 'accept')
        self.assertEqual(result.admitted_nodes, ('alice', 'bob', 'carol'))
        self.assertEqual(result.rejected_nodes, ('alice',))


if __name__ == '__main__':
    unittest.main()
