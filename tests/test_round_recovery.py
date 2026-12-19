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

    def test_schedule_complete_reconcile_and_cancel(self):
        path=self.path()
        with RoundStore(path) as store:
            store.open_round('c1',200)
            self.assertEqual(store.round_state('c1')['state'],'OPEN')
            self.assertIsNone(store.contribution('c1','a'))
            self.assertTrue(store.accept('c1','a',0,1,b'v1','ing-1',b'',40))
            self.assertEqual(store.contribution('c1','a'),(1,b'v1'))
            self.assertEqual(store.round_state('c1')['state'],'COLLECTING')
            # Stale source version rejected
            with self.assertRaises(ValueError):
                store.schedule_action('c1','act-stale','PRECISION_UPGRADE','a',99,('loss_sum',),'codec',b'req',50)
            # Schedule reserves worst-case bytes and transitions to REFINING
            self.assertTrue(store.schedule_action('c1','act-1','PRECISION_UPGRADE','a',1,('loss_sum',),'codec',b'req123',100))
            # Exact retry is idempotent and does not double-spend
            self.assertFalse(store.schedule_action('c1','act-1','PRECISION_UPGRADE','a',1,('loss_sum',),'codec',b'req123',100))
            self.assertEqual(store.snapshot('c1')['spent'],140)
            self.assertEqual(store.round_state('c1')['state'],'REFINING')
            self.assertEqual(len(store.pending_actions('c1')),1)
            # Completing with response exceeding reservation rolls back cleanly
            with self.assertRaises(ValueError):
                store.complete_action_report('c1','act-1','a',1,2,b'v2',95)
            self.assertEqual(store.snapshot('c1')['spent'],140)
            # Completing within reservation refunds unused bytes (100 - (6+20) = 74)
            self.assertTrue(store.complete_action_report('c1','act-1','a',1,2,b'v2-upgraded',20))
            self.assertEqual(store.snapshot('c1')['spent'],66)
            self.assertEqual(store.contribution('c1','a'),(2,b'v2-upgraded'))
            self.assertEqual(store.pending_actions('c1'),[])
            # Exact replay is idempotent
            self.assertFalse(store.complete_action_report('c1','act-1','a',1,2,b'v2-upgraded',20))
            self.assertEqual(store.snapshot('c1')['spent'],66)
            # Conflicting replay rejected
            with self.assertRaises(ValueError):
                store.complete_action_report('c1','act-1','a',1,2,b'other',20)
            # Finalize marks DECIDED and blocks cancel
            store.finalize('c1',b'{}',{'a':2},terminal_state='DECIDED',reason='ok',now=5.)
            self.assertEqual(store.round_state('c1')['state'],'DECIDED')
            with self.assertRaises(ValueError):
                store.cancel_round('c1','too_late',now=6.)
        # Separate round cancellation fences pending actions
        path2=self.path()
        with RoundStore(path2) as store:
            store.open_round('c2',200)
            store.accept('c2','a',0,1,b'v1','ing-1',b'',20)
            store.schedule_action('c2','act-2','REEVALUATE_FIELDS','a',1,('loss_sum',),'runtime',b'req',50)
            self.assertTrue(store.cancel_round('c2','operator_stop',now=9.))
            self.assertEqual(store.round_state('c2')['state'],'CANCELLED')
            self.assertEqual(store.pending_actions('c2'),[])
            self.assertEqual(store.action_records('c2')[0]['status'],'CANCELLED')
            with self.assertRaises(ValueError):
                store.complete_action_report('c2','act-2','a',1,2,b'v2',10)

    def test_action_crash_boundaries_roll_back(self):
        for stage in ('action_reserved','action_completed'):
            path=self.path()
            with RoundStore(path) as store:
                store.open_round('c',200)
                store.accept('c','a',0,1,b'v1','ing',b'',20)
                if stage=='action_completed':
                    store.schedule_action('c','act','PRECISION_UPGRADE','a',1,('loss_sum',),'codec',b'req',60)
            code="""import os,sys
from eqee.round_store import RoundStore
stage=sys.argv[2]
class Crash(RoundStore):
 def checkpoint(self,current):
  if current==stage: os._exit(23)
with Crash(sys.argv[1]) as store:
 if stage=='action_reserved':
  store.schedule_action('c','act','PRECISION_UPGRADE','a',1,('loss_sum',),'codec',b'req',60)
 else:
  store.complete_action_report('c','act','a',1,2,b'v2',10)
"""
            res=subprocess.run([sys.executable,'-c',code,str(path),stage],timeout=20,capture_output=True)
            self.assertEqual(res.returncode,23,res.stderr)
            with RoundStore(path) as store:
                if stage=='action_reserved':
                    self.assertEqual(store.snapshot('c')['spent'],20)
                    self.assertEqual(store.pending_actions('c'),[])
                else:
                    self.assertEqual(store.snapshot('c')['spent'],80)
                    self.assertEqual(len(store.pending_actions('c')),1)
                    self.assertEqual(store.contribution('c','a'),(1,b'v1'))
