"""C02: Verify private Aegis task register (C01-C140) and source manifest hashes."""
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOP = ROOT.parent


class AegisTaskRegisterTests(unittest.TestCase):
    def test_manifest_register(self):
        register = ROOT / 'docs' / 'AEGIS_TASK_REGISTER.md'
        history = ROOT / 'docs' / 'AEGIS_HISTORY.md'
        manifest_path = ROOT / 'runs' / 'aegis-phase01' / 'source_manifest.json'
        self.assertTrue(register.is_file(), 'missing docs/AEGIS_TASK_REGISTER.md')
        self.assertTrue(history.is_file(), 'missing docs/AEGIS_HISTORY.md')

        text = register.read_text(encoding='utf-8')
        ids = re.findall(r'^\|\s*(C\d{2,3})\s*\|', text, flags=re.MULTILINE)
        expected = [f'C{i:02d}' if i < 100 else f'C{i}' for i in range(1, 141)]
        self.assertEqual(ids, expected, 'register must contain unique C01-C140 in order')

        rows = {}
        for line in text.splitlines():
            match = re.match(r'^\|\s*(C\d{2,3})\s*\|\s*([A-Z_]+)\s*\|', line)
            if match:
                rows[match.group(1)] = match.group(2)
        self.assertEqual(len(rows), 140)
        valid_states = {'OPEN', 'IN_PROGRESS', 'VERIFIED_EXISTING', 'DONE', 'PARTIAL', 'BLOCKED', 'DEFERRED'}
        for cid, state in rows.items():
            self.assertIn(state, valid_states)
        for i in range(121, 141):
            cid = f'C{i:02d}' if i < 100 else f'C{i}'
            self.assertNotEqual(rows[cid], 'OPEN', f'{cid} should be recorded in phase 07 register')

        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            self.assertEqual(len(manifest['original_head']), 40)
            for name, expected_hash in manifest['inputs_sha256'].items():
                target = TOP / name
                if target.is_file():
                    actual_hash = hashlib.sha256(target.read_bytes()).hexdigest()
                    self.assertEqual(actual_hash, expected_hash, f'hash mismatch for {name}')
            self.assertIn('specs/EQEE_CERT_Invention_Disclosure.md', manifest['missing_inputs'])
            self.assertIn('specs/EQEE_X_Invention_Expansion.md', manifest['missing_inputs'])
