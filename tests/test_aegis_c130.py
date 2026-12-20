"""C130: Real subprocess crash, concurrent CAS, duplicate, and revocation race tests."""
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_admission import AdmissionStore
from eqee.aegis_canonical import digest


class AegisAdmissionCrashAndRaceTests(unittest.TestCase):
    def _tmp_db(self) -> Path:
        root = Path('tests/runtime')
        root.mkdir(exist_ok=True)
        return root / f'adm-c130-{uuid.uuid4().hex}.db'

    def test_subprocess_crash_boundaries_roll_back_cleanly(self):
        cid = digest('c130', b'contract')
        rh0 = digest('c130', b'rh0')
        for stage in ('head_invalidated', 'transcript_consumed'):
            db = self._tmp_db()
            with AdmissionStore(db) as store:
                store.register_head(cid, generation=0, receipt_hash=rh0, scope='canary')
            script = """import os, sys
from eqee.aegis_admission import AdmissionStore
from eqee.aegis_canonical import digest
db, stage, cid = sys.argv[1], sys.argv[2], sys.argv[3]
class CrashStore(AdmissionStore):
    def checkpoint(self, cur):
        if cur == stage:
            os._exit(23)
with CrashStore(db) as s:
    if stage == 'head_invalidated':
        s.invalidate_head(cid, expected_generation=0, reason='crash_test',
                          authorized_role='officer', allowed_roles=('officer',))
    else:
        s.consume_transcript(digest('tx', b'1'), audit_id='a1', contract_id=cid, expires_at=500)
"""
            proc = subprocess.run(
                [sys.executable, '-c', script, str(db), stage, cid],
                timeout=20, capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 23, f'{stage} stderr: {proc.stderr}')
            with AdmissionStore(db) as store:
                if stage == 'head_invalidated':
                    self.assertEqual(store.head_state(cid)['generation'], 0)
                    self.assertFalse(store.head_state(cid)['invalidated'])
                else:
                    self.assertFalse(store.is_transcript_consumed(digest('tx', b'1')))

    def test_concurrent_transcript_consume_and_revocation_race(self):
        db = self._tmp_db()
        cid = digest('c130', b'race')
        rh0 = digest('c130', b'rh0')
        t_dig = digest('c130-tx', b'single')
        with AdmissionStore(db) as store:
            store.register_head(cid, generation=0, receipt_hash=rh0, scope='canary')

        # 4 processes race to consume the exact same transcript digest: exactly 1 succeeds.
        code_tx = """import sys
from eqee.aegis_admission import AdmissionStore
db, tdig, cid = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with AdmissionStore(db) as s:
        s.consume_transcript(tdig, audit_id='a1', contract_id=cid, expires_at=999)
    print('OK')
except ValueError:
    print('REJECT')
"""
        procs = [
            subprocess.Popen([sys.executable, '-c', code_tx, str(db), t_dig, cid],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for _ in range(4)
        ]
        outs = [p.communicate(timeout=30)[0].strip() for p in procs]
        self.assertEqual(outs.count('OK'), 1, f'expected exactly 1 transcript consumer, got {outs}')
        self.assertEqual(outs.count('REJECT'), 3, f'expected 3 replay rejections, got {outs}')

        # 4 processes race to invalidate generation 0: exactly 1 CAS wins.
        code_inv = """import sys
from eqee.aegis_admission import AdmissionStore
db, cid = sys.argv[1], sys.argv[2]
try:
    with AdmissionStore(db) as s:
        s.invalidate_head(cid, expected_generation=0, reason='race_revoke',
                          authorized_role='officer', allowed_roles=('officer',))
    print('OK')
except ValueError:
    print('REJECT')
"""
        procs2 = [
            subprocess.Popen([sys.executable, '-c', code_inv, str(db), cid],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for _ in range(4)
        ]
        outs2 = [p.communicate(timeout=30)[0].strip() for p in procs2]
        self.assertEqual(outs2.count('OK'), 1, f'expected exactly 1 invalidation winner, got {outs2}')
        self.assertEqual(outs2.count('REJECT'), 3, f'expected 3 stale CAS rejections, got {outs2}')
        with AdmissionStore(db) as store:
            self.assertEqual(store.head_state(cid)['generation'], 1)
            self.assertTrue(store.head_state(cid)['invalidated'])
