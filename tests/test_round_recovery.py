import json
from pathlib import Path
import subprocess
import sys
import unittest
import uuid
from eqee.round_store import RoundStore


class RoundRecoveryTests(unittest.TestCase):
    def path(self):
        root=Path('tests/runtime'); root.mkdir(exist_ok=True)
        return root / (uuid.uuid4().hex+'.db')

    def test_idempotency_budget_and_restart(self):
        path=self.path()
        with RoundStore(path) as store:
            store.open_round('contract',100)
            self.assertTrue(store.accept('contract','a',0,1,b'payload','action',b'request',30))
            self.assertFalse(store.accept('contract','a',0,1,b'payload','action',b'request',30))
            with self.assertRaises(ValueError):
                store.accept('contract','a',1,2,b'changed','action2',b'request',80)
            self.assertEqual(store.snapshot('contract')['spent'],30)
        with RoundStore(path) as store:
            self.assertEqual(len(store.pending('contract')),1)
            store.delivered('contract','action')
            store.close_round('contract')
            with self.assertRaises(ValueError):
                store.accept('contract','a',1,2,b'changed','action2',b'request',1)

    def test_process_exit_midtransaction_rolls_back(self):
        path=self.path()
        with RoundStore(path) as store:
            store.open_round('contract',100)
        code="""import os,sys
from eqee.round_store import RoundStore
class Crash(RoundStore):
 def checkpoint(self,stage):
  if stage=='reserved': os._exit(23)
with Crash(sys.argv[1]) as store:
 store.accept('contract','a',0,1,b'payload','action',b'request',30)
"""
        result=subprocess.run([sys.executable,'-c',code,str(path)],timeout=20,capture_output=True)
        self.assertEqual(result.returncode,23,result.stderr)
        with RoundStore(path) as store:
            self.assertEqual(store.snapshot('contract')['spent'],0)
            self.assertEqual(store.pending('contract'),[])
            self.assertTrue(store.accept('contract','a',0,1,b'payload','action',b'request',30))
