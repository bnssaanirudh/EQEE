"""Authenticated durable laboratory rounds with immutable final receipts.

Single coordinator ownership is required. This integrates admission and restart
recovery, not remote worker execution or a cumulative hard CPU sandbox. Freshness
is rechecked on finalization; evidence that ages out causes explicit abstention.
"""
import base64
from dataclasses import asdict, replace
import hashlib
import json

from .contract_pipeline import evaluate_contract
from .contracts import DecisionContract, finite
from .evidence import Capsule, Gate
from .locality import DecisionRule
from .pipeline import RoundController, Submission
from .receipts import DecisionReceipt
from .round_store import RoundStore, integer
from .signing import KeyRegistry


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def encode_submission(report):
    return canonical({'capsule':asdict(report.capsule),'payload':base64.b64encode(report.payload).decode('ascii')})


def decode_submission(data):
    value=json.loads(data)
    capsule=value['capsule']; capsule['witness']=tuple(capsule['witness'])
    return Submission(Capsule(**capsule),base64.b64decode(value['payload'],validate=True))


class DurableRound:
    def __init__(self,store,contract,*,key_registry,round_number,challenge,reference_witness):
        if not isinstance(store,RoundStore) or type(contract) is not DecisionContract or not isinstance(key_registry,KeyRegistry):
            raise ValueError('store, contract and enrolled key registry required')
        integer(contract.byte_limit)
        integer(contract.expected_total)
        if contract.metric=='mean_loss' and contract.value_range is not None:
            raise ValueError('bounded loss requires a producer-enforced clipping adapter')
        self.store,self.contract,self.registry=store,contract,key_registry
        self.round_number,self.challenge,self.reference=round_number,challenge,tuple(reference_witness)
        Gate(round_number,challenge,contract.model_digest,contract.contract_hash,self.reference)
        self.controller=RoundController(round_id=round_number,challenge=challenge,
            model=contract.model_digest,config=contract.contract_hash,reference_witness=self.reference,
            decision_rule=DecisionRule(contract.metric,contract.comparator,contract.threshold),
            require_signature=True,key_registry=key_registry,max_reports=1,max_round_bytes=max(1,contract.byte_limit))
        self.members={c.node_id:c for c in contract.expected_support}
        if len(self.members)>10000: raise ValueError('registered client limit exceeded')
        context=canonical({'contract':contract.to_dict(),'round_number':round_number,
            'challenge':challenge,'reference_witness':self.reference,'freshness_seconds':30})
        self.store.open_round(contract.contract_hash,contract.byte_limit)
        self.store.bind_context(contract.contract_hash,context)

    def ingest(self,report,*,now):
        now=finite(now,'now')
        key=self.contract.contract_hash
        if now>=self.contract.deadline or self.store.snapshot(key)['closed']:
            raise ValueError('closed or expired round')
        if type(report) is not Submission: raise ValueError('Submission required')
        capsule=report.capsule
        if type(capsule.node) is not str or capsule.node not in self.members:
            raise ValueError('unregistered identity')
        member=self.members[capsule.node]
        if type(capsule.support) is not int or not 0<capsule.support<=member.support or capsule.group!=member.group:
            raise ValueError('registered support/group mismatch')
        result=self.controller.evaluate([report],now=now,expected_total_support=self.contract.expected_total)
        if result.admitted_nodes!=(capsule.node,):
            raise ValueError('report failed authenticated admission')
        encoded=encode_submission(report)
        previous={node:(version,payload) for node,version,payload in self.store.contributions(key)}
        version,old=previous.get(capsule.node,(0,None))
        action_id=hashlib.sha256(canonical([capsule.node,capsule.seq])).hexdigest()
        if capsule.seq==version:
            if old!=encoded: raise ValueError('conflicting report sequence')
            self.store.delivered(key,action_id)
            return False
        if capsule.seq<version: raise ValueError('stale report sequence')
        accepted=self.store.accept(key,capsule.node,version,capsule.seq,encoded,
            action_id,b'',len(encoded))
        # No outgoing remote action is scheduled by ingestion; this entry is
        # the durable acknowledgment identity, safe to mark after commit.
        self.store.delivered(key,action_id)
        return accepted

    def finish(self,*,now):
        key=self.contract.contract_hash
        previous=self.store.receipt(key)
        if previous is not None: return DecisionReceipt.from_dict(json.loads(previous))
        rows=self.store.contributions(key)
        reports=[decode_submission(data) for _,_,data in rows]
        receipt=evaluate_contract(self.contract,reports,round_number=self.round_number,
            challenge=self.challenge,reference_witness=self.reference,now=now,
            key_registry=self.registry,require_signature=True)
        receipt=replace(receipt,actual_bytes=self.store.snapshot(key)['spent'])
        saved=self.store.finalize(key,canonical(receipt.to_dict()),{node:version for node,version,_ in rows})
        return DecisionReceipt.from_dict(json.loads(saved))
