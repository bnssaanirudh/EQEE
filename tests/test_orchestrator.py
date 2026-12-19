import dataclasses
import math
from pathlib import Path
import unittest
import uuid

from eqee.codec import encode
from eqee.contracts import ClientSupport
from eqee.evidence import Capsule, witness
from eqee.locality import FailureLocalityGraph
from eqee.orchestrator import DurableRound
from eqee.pipeline import Submission
from eqee.precision import FieldPolicy, LOSSY_FIELDS, encode_state
from eqee.round_store import RoundStore
from eqee.schema import payload_digest
from eqee.signing import KeyRegistry, generate_private_key, sign_capsule
from eqee.state import EvaluationState
from eqee.transport import pack_transport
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

    def _framed_report(self, node, contract_obj, loss_sum, mode, seq=1, probe=None):
        st=EvaluationState(1,loss_sum,64,48,((24,8),(8,24)),(32,32),(32,32),(24.,24.),(24,24),8.)
        policies={f:FieldPolicy(1,0,0,0) for f in LOSSY_FIELDS}
        enc=encode_state(st,policies,budget=10000)
        pkts=dict(enc.packets)
        pkts['loss_sum']=encode([st.loss_sum],mode)
        enc=dataclasses.replace(enc,packets=pkts,modes={**enc.modes,'loss_sum':mode})
        payload=pack_transport(enc)
        cap=Capsule(node,1,seq,'challenge',contract_obj.model_digest,contract_obj.contract_hash,
                    10.,64,1.,str(int(node)%2),witness(9) if probe is None else probe,True,payload_digest(payload))
        return Submission(sign_capsule(cap,self.keys[node],node),payload)

    def test_precision_upgrade_lifecycle_with_restart_and_reconciliation(self):
        loss_sum=32.02
        threshold=0.5004
        c=contract(metric='mean_loss',comparator='le',threshold=threshold,value_range=None,
                   expected_support=tuple(ClientSupport(str(i),str(i%2),64) for i in range(4)),
                   byte_limit=100000)
        graph=FailureLocalityGraph(1,LOSSY_FIELDS,{'loss_sum':('mean_loss',),'brier_sum':('brier_score',),'calibration_confidence_sum':('expected_calibration_error',)})
        with RoundStore(self.path) as store:
            runner=DurableRound(store,c,key_registry=self.registry,round_number=1,challenge='challenge',reference_witness=witness(9))
            for i in range(4):
                runner.ingest(self._framed_report(str(i),c,loss_sum,'f16',seq=1),now=10)
            ev,info=runner.evaluate_current(now=10)
            self.assertEqual(ev.decision,'abstain')
            self.assertEqual(ev.reason,'threshold_overlap')
            self.assertGreater(info['codec_error'],0)
            # Plan one durable PRECISION_UPGRADE action
            action=runner.plan_recovery(now=10,graph=graph)
            self.assertIsNotNone(action)
            self.assertEqual(action['kind'],'PRECISION_UPGRADE')
            self.assertEqual(action['fields'],('loss_sum',))
            # Duplicate plan skips node already pending, picks another node
            action2=runner.plan_recovery(now=10,graph=graph)
            self.assertIsNotNone(action2)
            self.assertNotEqual(action2['node'],action['node'])
        # Restart and complete remaining precision upgrades until decided
        with RoundStore(self.path) as store:
            runner=DurableRound(store,c,key_registry=self.registry,round_number=1,challenge='challenge',reference_witness=witness(9))
            for pending in store.pending_actions(c.contract_hash):
                upgraded=self._framed_report(pending['node'],c,loss_sum,'f64',seq=pending['source_version']+1)
                self.assertTrue(runner.apply_recovery_response(upgraded,action_id=pending['action_id'],now=11))
                # Idempotent replay does not double-spend
                self.assertFalse(runner.apply_recovery_response(upgraded,action_id=pending['action_id'],now=11))
            while True:
                act=runner.plan_recovery(now=11,graph=graph)
                if act is None: break
                upgraded=self._framed_report(act['node'],c,loss_sum,'f64',seq=act['source_version']+1)
                self.assertTrue(runner.apply_recovery_response(upgraded,action_id=act['action_id'],now=11))
            receipt=runner.finish(now=11)
            self.assertEqual(receipt.decision,'accept')
            self.assertEqual(store.round_state(c.contract_hash)['state'],'DECIDED')
            self.assertGreater(receipt.actual_bytes,0)
            self.assertLess(receipt.actual_bytes,c.byte_limit)
            # All scheduled actions completed and refunded unused reservations
            records=store.action_records(c.contract_hash)
            self.assertTrue(records and all(r['status']=='COMPLETED' for r in records))
            self.assertLess(records[0]['actual_bytes'],records[0]['reserved_bytes'])

    def test_runtime_fault_quarantine_triggers_scoped_reevaluation(self):
        c=contract(metric='mean_loss',comparator='le',threshold=0.6,value_range=None,
                   expected_support=tuple(ClientSupport(str(i),str(i%2),64) for i in range(4)),
                   byte_limit=100000)
        graph=FailureLocalityGraph(1,LOSSY_FIELDS,{'loss_sum':('mean_loss',),'brier_sum':('brier_score',),'calibration_confidence_sum':('expected_calibration_error',)})
        bad_probe=tuple(v+0.1 for v in witness(9))
        with RoundStore(self.path) as store:
            runner=DurableRound(store,c,key_registry=self.registry,round_number=1,challenge='challenge',reference_witness=witness(9))
            runner.ingest(self._framed_report('0',c,60.0,'f64',seq=1,probe=bad_probe),now=10,quarantine_witness_mismatch=True)
            for i in range(1,4):
                runner.ingest(self._framed_report(str(i),c,32.0,'f64',seq=1),now=10)
            ev,info=runner.evaluate_current(now=10)
            self.assertEqual(ev.decision,'abstain')
            self.assertEqual(info['quarantined'],('0',))
            # Quarantined client never contaminates admitted support
            self.assertEqual(ev.admitted_support,192)
            action=runner.plan_recovery(now=10,graph=graph)
            self.assertEqual(action['kind'],'REEVALUATE_FIELDS')
            self.assertEqual(action['node'],'0')
            self.assertEqual(action['fields'],('loss_sum',))
            fixed=self._framed_report('0',c,32.0,'f64',seq=2)
            self.assertTrue(runner.apply_recovery_response(fixed,action_id=action['action_id'],now=11))
            receipt=runner.finish(now=11)
            self.assertEqual(receipt.decision,'accept')
            self.assertEqual(receipt.evidence.admitted_support,256)
            self.assertEqual(receipt.exclusions,())

    def test_missingness_never_plans_precision_or_reevaluation(self):
        c=contract(metric='mean_loss',comparator='le',threshold=0.6,value_range=None,
                   expected_support=tuple(ClientSupport(str(i),str(i%2),64) for i in range(4)),
                   byte_limit=100000)
        with RoundStore(self.path) as store:
            runner=DurableRound(store,c,key_registry=self.registry,round_number=1,challenge='challenge',reference_witness=witness(9))
            for i in range(3):
                runner.ingest(self._framed_report(str(i),c,32.0,'f16',seq=1),now=10)
            ev,_=runner.evaluate_current(now=10)
            self.assertEqual(ev.reason,'unbounded_missingness')
            self.assertIsNone(runner.plan_recovery(now=10))
            receipt=runner.finish(now=11)
            self.assertEqual(receipt.decision,'abstain')
            self.assertEqual(store.round_state(c.contract_hash)['state'],'ABSTAINED')
            self.assertEqual(receipt.exclusions,('3',))

    def test_cancel_round_blocks_further_work(self):
        with RoundStore(self.path) as store:
            runner=self.runner(store)
            runner.ingest(self.report('0'),now=10)
            self.assertTrue(runner.cancel(reason='operator_abort',now=11))
            self.assertEqual(store.round_state(self.contract.contract_hash)['state'],'CANCELLED')
            with self.assertRaises(ValueError):
                runner.ingest(self.report('1'),now=12)
            self.assertIsNone(runner.plan_recovery(now=12))
