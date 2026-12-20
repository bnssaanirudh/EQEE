"""C144: Generation-bound incremental evidence delta protocol & crash recovery."""
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_canonical import digest
from eqee.aegis_delta import (
    DeltaStore,
    EvidenceSnapshot,
    ShardEntry,
    apply_delta,
    compute_delta,
)
from eqee.signing import Ed25519PrivateKey, KeyRegistry


class AegisDeltaProtocolTests(unittest.TestCase):
    def test_partial_replacement_verification_fallback_and_crash_recovery(self):
        cid = digest('d-c', b'1')
        base_entries = {
            f'S{i:03d}': ShardEntry(f'S{i:03d}', digest('r0', str(i).encode()), 100, 90)
            for i in range(100)
        }
        new_entries = dict(base_entries)
        new_entries['S007'] = ShardEntry('S007', digest('r1', b'7'), 100, 72)
        new_entries['S042'] = ShardEntry('S042', digest('r1', b'42'), 100, 85)
        base = EvidenceSnapshot(cid, 0, base_entries)
        target = EvidenceSnapshot(cid, 1, new_entries)

        priv = Ed25519PrivateKey.generate()
        reg = KeyRegistry()
        reg.add('k-d', priv.public_key(), node='coord', group='coords')
        delta = compute_delta(base, target, private_key=priv, key_id='k-d', node='coord', group='coords')
        self.assertEqual(set(delta.updated), {'S007', 'S042'})
        self.assertLess(delta.wire_bytes(), base.full_wire_bytes() // 10)

        rebuilt, status = apply_delta(base, delta, key_registry=reg, require_signature=True)
        self.assertEqual(status, 'delta_applied')
        self.assertEqual(rebuilt.state_hash, target.state_hash)
        self.assertEqual(rebuilt.total_r, target.total_r)
        self.assertEqual(rebuilt.total_n, target.total_n)

        # Missing base, wrong generation, and wrong signature trigger fail-closed / exact fallback.
        self.assertEqual(apply_delta(None, delta)[1], 'fallback_missing_base')
        stale = EvidenceSnapshot(cid, 5, base_entries)
        self.assertEqual(apply_delta(stale, delta)[1], 'fallback_base_generation_mismatch')
        self.assertEqual(apply_delta(base, delta, key_registry=KeyRegistry(), require_signature=True)[1], 'rejected_invalid_delta_signature')

        # Subprocess crash recovery on DeltaStore keeps old intact snapshot cleanly.
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        db = root / f'delta-{uuid.uuid4().hex}.db'
        with DeltaStore(db) as store:
            store.save(base)
        code = """import os, sys
from eqee.aegis_canonical import digest
from eqee.aegis_delta import DeltaStore, EvidenceSnapshot, ShardEntry
db, cid = sys.argv[1], sys.argv[2]
class CrashDelta(DeltaStore):
    def checkpoint(self, cur):
        if cur == 'delta_saved': os._exit(23)
with CrashDelta(db) as st:
    st.save(EvidenceSnapshot(cid, 1, {'S000': ShardEntry('S000', digest('x', b'1'), 10, 5)}))
"""
        proc = subprocess.run([sys.executable, '-c', code, str(db), cid], timeout=20, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 23, proc.stderr)
        with DeltaStore(db) as store:
            loaded = store.load(cid)
            self.assertEqual(loaded.state_hash, base.state_hash)
            self.assertEqual(loaded.generation, 0)
