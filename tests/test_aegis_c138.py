"""C138: Independent standalone receipt verifier tests (library and CLI)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_canonical import canonical_bytes, digest
from eqee.aegis_promotion import AuditReceipt, sign_audit_receipt
from eqee.aegis_verifier import verify_receipt_file
from eqee.signing import Ed25519PrivateKey, KeyRegistry


class AegisVerifierTests(unittest.TestCase):
    def _tmp_dir(self) -> Path:
        root = Path('tests/runtime') / f'ver-{uuid.uuid4().hex}'
        root.mkdir(parents=True, exist_ok=True)
        return root

    def test_verify_receipt_signed_tampered_retired_and_cli(self):
        td = self._tmp_dir()
        priv = Ed25519PrivateKey.generate()
        reg = KeyRegistry()
        reg.add('k-aud', priv.public_key(), node='aud-1', group='verifiers')
        rec = sign_audit_receipt(
            AuditReceipt(
                contract_id=digest('v-c', b'1'), generation=0, risk_horizon='h-v',
                risk_limit=[1, 20], total_risk_spent=[1, 20],
                unique_risk_events={'auditA': [1, 40], 'auditB': [1, 40]},
                registered_denominator=2000, k_failures=1,
                before_bounds=[0, 2000], after_bounds=[1762, 1898],
                by_scenario={'none': [1830, 1830], 'R': [1762, 1898]},
                decision='PASS', evidence_basis='hybrid_deterministic_statistical',
                audit_refs=(), trust_mode='authenticated', deploy_authorized=False,
            ),
            priv, key_id='k-aud', node='aud-1', group='verifiers',
        )
        rec_path = td / 'receipt.json'
        keys_path = td / 'pubkeys.json'
        doc = rec.to_dict()
        doc['receipt_hash'] = rec.receipt_hash
        rec_path.write_bytes(canonical_bytes(doc))
        keys_path.write_bytes(canonical_bytes([{
            'group': 'verifiers',
            'key_id': 'k-aud',
            'node': 'aud-1',
            'public_key_hex': priv.public_key().public_bytes_raw().hex(),
            'retired': False,
        }]))

        res = verify_receipt_file(rec_path, keys_path=keys_path, require_signature=True)
        self.assertTrue(res['ok'])
        self.assertTrue(res['signature_verified'])
        self.assertFalse(res['deploy_authorized'])

        # CLI succeeds on valid signed receipt.
        proc_ok = subprocess.run(
            [sys.executable, '-m', 'eqee.aegis_cli', 'verify-receipt',
             '--receipt', str(rec_path), '--keys', str(keys_path), '--require-signature'],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        self.assertTrue(json.loads(proc_ok.stdout)['ok'])

        # Tampered after_bounds fails both hash and signature checks with nonzero exit.
        tampered = dict(doc)
        tampered['after_bounds'] = [1800, 1898]
        t_path = td / 'tampered.json'
        t_path.write_bytes(canonical_bytes(tampered))
        proc_bad = subprocess.run(
            [sys.executable, '-m', 'eqee.aegis_cli', 'verify-receipt',
             '--receipt', str(t_path), '--keys', str(keys_path), '--require-signature'],
            capture_output=True, text=True, timeout=15,
        )
        self.assertNotEqual(proc_bad.returncode, 0)
        self.assertFalse(json.loads(proc_bad.stdout)['ok'])

        # Retired key fails closed.
        keys_ret = td / 'pubkeys_ret.json'
        keys_ret.write_bytes(canonical_bytes([{
            'group': 'verifiers',
            'key_id': 'k-aud',
            'node': 'aud-1',
            'public_key_hex': priv.public_key().public_bytes_raw().hex(),
            'retired': True,
        }]))
        res_ret = verify_receipt_file(rec_path, keys_path=keys_ret, require_signature=True)
        self.assertFalse(res_ret['ok'])
        self.assertIn('invalid_or_retired_signature', res_ret['errors'])

        # Refuse private-key material in public key registry JSON.
        bad_keys = td / 'priv.json'
        bad_keys.write_bytes(canonical_bytes([{'key_id': 'x', 'private_key': 'secret'}]))
        with self.assertRaises(ValueError):
            verify_receipt_file(rec_path, keys_path=bad_keys)
