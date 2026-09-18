import dataclasses
from pathlib import Path
import unittest
import uuid

from eqee.contracts import ClientSupport
from eqee.evidence import witness
from eqee.orchestrator import DurableRound
from eqee.pipeline import Submission
from eqee.round_store import RoundStore
from eqee.signing import KeyRegistry, generate_private_key, sign_capsule
from test_contracts import contract
from test_pipeline import submission


class DurableRoundTests(unittest.TestCase):
    def setUp(self):
        root=Path('tests/runtime'); root.mkdir(exist_ok=True)
        self.path=root/(uuid.uuid4().hex+'.db')
        self.contract=contract(threshold=.65,expected_support=tuple(ClientSupport(str(i),str(i%2),10) for i in range(4)),byte_limit=100000)
        self.registry=KeyRegistry(); self.keys={}
        for i in range(4):
            key=generate_private_key(); self.keys[str(i)]=key
            self.registry.add(str(i),key.public_key(),node=str(i),group=str(i%2))

    def report(self,node,seq=1):
        report=submission(node,str(int(node)%2))
        capsule=dataclasses.replace(report.capsule,seq=seq,model=self.contract.model_digest,config=self.contract.contract_hash)
        return Submission(sign_capsule(capsule,self.keys[node],node),report.payload)

    def runner(self,store):
        return DurableRound(store,self.contract,key_registry=self.registry,round_number=1,challenge='challenge',reference_witness=witness(9))

    def test_authenticated_restart_and_immutable_receipt(self):
        with RoundStore(self.path) as store:
            runner=self.runner(store)
            for i in range(4): self.assertTrue(runner.ingest(self.report(str(i)),now=10))
            spent=store.snapshot(self.contract.contract_hash)['spent']
            self.assertFalse(runner.ingest(self.report('0'),now=10))
            self.assertEqual(store.snapshot(self.contract.contract_hash)['spent'],spent)
        with RoundStore(self.path) as store:
            runner=self.runner(store)
            receipt=runner.finish(now=11)
            self.assertEqual(receipt.decision,'accept')
            self.assertEqual(receipt.actual_bytes,spent)
        with RoundStore(self.path) as store:
            runner=self.runner(store)
            self.assertEqual(runner.finish(now=999).to_dict(),receipt.to_dict())
            with self.assertRaises(ValueError): runner.ingest(self.report('0',2),now=12)

    def test_invalid_signature_does_not_spend_or_advance(self):
        with RoundStore(self.path) as store:
            runner=self.runner(store); good=self.report('0')
            bad=dataclasses.replace(good,capsule=dataclasses.replace(good.capsule,signature='00'*64))
            with self.assertRaises(ValueError): runner.ingest(bad,now=10)
            self.assertEqual(store.snapshot(self.contract.contract_hash)['spent'],0)
            self.assertTrue(runner.ingest(good,now=10))

    def test_replacement_and_stale_report(self):
        with RoundStore(self.path) as store:
            runner=self.runner(store)
            runner.ingest(self.report('0'),now=10)
            runner.ingest(self.report('0',2),now=10)
            with self.assertRaises(ValueError): runner.ingest(self.report('0'),now=10)
            self.assertEqual(len(store.contributions(self.contract.contract_hash)),1)

    def test_restart_rejects_changed_runtime_binding(self):
        with RoundStore(self.path) as store:
            self.runner(store)
            with self.assertRaises(ValueError):
                DurableRound(store,self.contract,key_registry=self.registry,round_number=1,challenge='different',reference_witness=(1.,2.))

    def test_aged_reports_and_deadlines_abstain(self):
        for now in (41,101):
            path=self.path.with_name(uuid.uuid4().hex+'.db')
            with RoundStore(path) as store:
                runner=self.runner(store)
                for i in range(4): runner.ingest(self.report(str(i)),now=10)
            with RoundStore(path) as store:
                receipt=self.runner(store).finish(now=now)
                self.assertEqual(receipt.decision,'abstain')

    def test_out_of_range_contract_is_rejected_before_writes(self):
        for changes in ({'byte_limit':2**63},{'expected_support':(ClientSupport('a','g',10**1000),)}):
            bad=dataclasses.replace(self.contract,**changes)
            with RoundStore(self.path) as store:
                with self.assertRaises(ValueError):
                    DurableRound(store,bad,key_registry=self.registry,round_number=1,challenge='challenge',reference_witness=witness(9))
                self.assertEqual(store.db.execute('SELECT count(*) FROM rounds').fetchone()[0],0)
