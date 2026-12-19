"""C55-C56: Bounded receipt export/redaction and CLI inspect-db / verify-db."""
from fractions import Fraction
import json
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frontier import Frontier, verify_opening
from eqee.aegis_receipts import build_receipt_from_frontiers, sign_receipt
from eqee.aegis_reserve import FailureUnit
from eqee.aegis_store import AegisStore, read_receipts_ro
from eqee.signing import generate_private_key
from test_aegis_c41 import make_phase03_contract

ROOT = Path(__file__).resolve().parents[1]


class AegisCliDbTests(unittest.TestCase):
    def test_inspect_and_verify_db_redacted_and_invalid_exits_nonzero(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        db = root / f'cli-{uuid.uuid4().hex}.db'
        contract = make_phase03_contract(shard_count=2, support_each=32)
        units = (FailureUnit('u0', ('S0',)), FailureUnit('u1', ('S1',)))
        key = generate_private_key()
        frontiers = {}
        for i in range(2):
            d = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context=f'c:{i}')
            c = commit_block(d, (24,), lambda p, idx=i: bytes([idx + 1, p + 1]) + b'\x55' * 14)
            frontiers[f'S{i}'] = verify_opening(Frontier.initial(d, c.root), c.chunks)
        r0 = sign_receipt(
            build_receipt_from_frontiers(contract, frontiers, units, ('correct_count',),
                                         generation=0, parent_hash=None, k_reserve=1,
                                         issued_at=1, expires_at=500, trust_mode='authenticated'),
            key, key_id='k1', node='coord', group='g0',
        )
        with AegisStore(db) as store:
            store.open_round(contract, budget_bytes=10_000, k_reserve=1)
            store.save_receipt(contract.contract_id, generation=0, receipt_hash=r0.receipt_hash,
                               parent_hash=None, payload=r0.canonical_payload(), issued_at=1, expires_at=500)

        # Redacted summary must not expose raw signature or key material
        rows = read_receipts_ro(db)
        self.assertEqual(len(rows), 1)
        self.assertNotIn('signature', rows[0])
        self.assertNotIn('key_id', rows[0])
        self.assertTrue(rows[0]['is_current_head'])

        insp = subprocess.run([sys.executable, '-m', 'eqee.aegis_cli', 'inspect-db', '--db', str(db)],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(insp.returncode, 0, insp.stderr)
        self.assertEqual(json.loads(insp.stdout)['count'], 1)

        ver = subprocess.run([sys.executable, '-m', 'eqee.aegis_cli', 'verify-db', '--db', str(db), '--contract-id', contract.contract_id],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertTrue(json.loads(ver.stdout)['ok'])

        bad = subprocess.run([sys.executable, '-m', 'eqee.aegis_cli', 'verify-db', '--db', str(db), '--contract-id', 'not-a-hash'],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)
        missing = subprocess.run([sys.executable, '-m', 'eqee.aegis_cli', 'inspect-db', '--db', str(db) + '.missing'],
                                 cwd=ROOT, capture_output=True, text=True)
        self.assertNotEqual(missing.returncode, 0)
