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
        self.assertNotIn('exclusions',result[0])

    def test_missing_file_is_not_created(self):
        path=Path('tests/runtime')/(uuid.uuid4().hex+'.db')
        with self.assertRaises((ValueError,sqlite3.Error)): read_receipts(path)
        self.assertFalse(path.exists())
