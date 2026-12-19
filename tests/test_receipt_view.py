import json
from pathlib import Path
import sqlite3
import unittest
import uuid
from eqee.receipt_view import read_receipts
from eqee.receipts import DecisionReceipt
from eqee.round_store import RoundStore
from eqee.uncertainty import Interval, evaluate_evidence
from test_contracts import contract


class ReceiptViewTests(unittest.TestCase):
    def test_reads_committed_receipt_without_writing(self):
        root=Path('tests/runtime'); root.mkdir(exist_ok=True)
        path=root/(uuid.uuid4().hex+'.db')
        c=contract()
        receipt=DecisionReceipt.from_evidence(c,evaluate_evidence(c,Interval(.9,.9,'combined'),admitted_support={'a':30,'b':10},now=10))
        with RoundStore(path) as store:
            store.open_round(c.contract_hash,1000)
            store.finalize(c.contract_hash,json.dumps(receipt.to_dict()).encode(),{})
        result=read_receipts(path)
        self.assertEqual(result[0]['decision'],'accept')
        self.assertEqual(result[0]['population'],'registered')
        self.assertEqual(result[0]['contract_hash'],c.contract_hash)
        self.assertEqual(result[0]['tenant_id'],c.tenant_id)
        self.assertEqual(result[0]['round_state'],'DECIDED')
        self.assertEqual(result[0]['exclusion_count'],0)
        self.assertIn('uncertainty',result[0])
        self.assertEqual(result[0]['recovery_actions']['total'],0)
        self.assertNotIn('exclusions',result[0])

    def test_reads_legacy_v1_schema_and_action_counts(self):
        root=Path('tests/runtime'); root.mkdir(exist_ok=True)
        # Legacy DB without round_meta or action_meta
        v1=root/(uuid.uuid4().hex+'.db')
        c=contract()
        receipt=DecisionReceipt.from_evidence(c,evaluate_evidence(c,Interval(.9,.9,'codec'),admitted_support={'a':30,'b':10},now=10),exclusions=('x',))
        conn=sqlite3.connect(v1)
        conn.execute('CREATE TABLE receipts(contract TEXT PRIMARY KEY,payload BLOB NOT NULL)')
        conn.execute('INSERT INTO receipts VALUES(?,?)',(c.contract_hash,json.dumps(receipt.to_dict()).encode()))
        conn.commit(); conn.close()
        res=read_receipts(v1)
        self.assertEqual(res[0]['round_state'],'DECIDED')
        self.assertEqual(res[0]['exclusion_count'],1)
        self.assertEqual(res[0]['recovery_actions']['total'],0)
        # v2 DB with scheduled and completed recovery action
        v2=root/(uuid.uuid4().hex+'.db')
        with RoundStore(v2) as store:
            store.open_round(c.contract_hash,1000)
            store.accept(c.contract_hash,'a',0,1,b'v1','ing',b'',10)
            store.schedule_action(c.contract_hash,'act1','PRECISION_UPGRADE','a',1,('loss_sum',),'codec',b'req',50)
            store.complete_action_report(c.contract_hash,'act1','a',1,2,b'v2',10)
            store.finalize(c.contract_hash,json.dumps(receipt.to_dict()).encode(),{'a':2},terminal_state='DECIDED',reason='ok',now=10)
        res2=read_receipts(v2)
        self.assertEqual(res2[0]['recovery_actions']['completed'],1)
        self.assertEqual(res2[0]['recovery_actions']['precision_upgrades'],1)

    def test_missing_file_is_not_created(self):
        path=Path('tests/runtime')/(uuid.uuid4().hex+'.db')
        with self.assertRaises((ValueError,sqlite3.Error)): read_receipts(path)
        self.assertFalse(path.exists())
