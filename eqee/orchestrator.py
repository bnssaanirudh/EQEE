"""Authenticated durable laboratory rounds with incremental reduction, planning, and immutable receipts.

Single coordinator ownership is required. This integrates authenticated admission,
incremental versioned aggregation, cost-aware durable action planning, and restart
recovery, not remote worker execution or a cumulative hard CPU sandbox. Freshness
is rechecked on finalization; evidence that ages out causes explicit abstention.
"""
import base64
from dataclasses import asdict, replace
import hashlib
import json
import math
import time

from .contracts import DecisionContract, finite
from .evidence import Capsule, Gate, _finite_number
from .incremental import ContributionTree
from .locality import DecisionRule, FailureLocalityGraph
from .pipeline import RoundController, Submission
from .planner import Candidate, choose
from .precision import LOSSY_FIELDS, decode_state
from .receipts import DecisionReceipt
from .round_store import RoundStore, integer
from .schema import state_from_payload, verify_payload
from .signing import KeyRegistry
from .transport import MAGIC, metric_error_bound, unpack_transport
from .uncertainty import Interval, evaluate_evidence


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def encode_submission(report):
    return canonical({'capsule':asdict(report.capsule),'payload':base64.b64encode(report.payload).decode('ascii')})


def decode_submission(data):
    value=json.loads(data)
    capsule=value['capsule']; capsule['witness']=tuple(capsule['witness'])
    return Submission(Capsule(**capsule),base64.b64decode(value['payload'],validate=True))


def _decode_state_and_error(payload, metric, max_bytes):
    if payload.startswith(MAGIC):
        encoded=unpack_transport(payload,max_bytes=max_bytes,max_decoded_bytes=max_bytes)
        state=decode_state(encoded)
        error=metric_error_bound(encoded,metric)
    else:
        state,error=state_from_payload(payload,max_bytes=max_bytes),0.0
    if not math.isfinite(error) or error < 0:
        raise ValueError('derived codec bound must be finite and nonnegative')
    return state,error


class DurableRound:
    def __init__(self,store,contract,*,key_registry,round_number,challenge,reference_witness,
                 max_age=30.0,response_reserve_bytes=4096):
        if not isinstance(store,RoundStore) or type(contract) is not DecisionContract or not isinstance(key_registry,KeyRegistry):
            raise ValueError('store, contract and enrolled key registry required')
        integer(contract.byte_limit)
        integer(contract.expected_total)
        integer(response_reserve_bytes)
        max_age=finite(max_age,'max_age')
        if max_age < 0:
            raise ValueError('max_age must be nonnegative')
        if contract.metric=='mean_loss' and contract.value_range is not None:
            raise ValueError('bounded loss requires a producer-enforced clipping adapter')
        self.store,self.contract,self.registry=store,contract,key_registry
        self.round_number,self.challenge,self.reference=round_number,challenge,tuple(reference_witness)
        self.max_age=max_age
        self.response_reserve_bytes=response_reserve_bytes
        Gate(round_number,challenge,contract.model_digest,contract.contract_hash,self.reference,max_age=max_age)
        self.controller=RoundController(round_id=round_number,challenge=challenge,
            model=contract.model_digest,config=contract.contract_hash,reference_witness=self.reference,
            decision_rule=DecisionRule(contract.metric,contract.comparator,contract.threshold),
            require_signature=True,key_registry=key_registry,max_reports=1,max_round_bytes=max(1,contract.byte_limit))
        self.members={c.node_id:c for c in contract.expected_support}
        if len(self.members)>10000: raise ValueError('registered client limit exceeded')
        freshness_ctx=int(max_age) if max_age==int(max_age) else max_age
        context=canonical({'contract':contract.to_dict(),'round_number':round_number,
            'challenge':challenge,'reference_witness':self.reference,'freshness_seconds':freshness_ctx})
        self.store.open_round(contract.contract_hash,contract.byte_limit)
        self.store.bind_context(contract.contract_hash,context)
        self.tree=ContributionTree(tuple(sorted(self.members)))
        self._node_meta={}       # node -> (seq, timestamp, support, group, quality)
        self._quarantined={}     # node -> (seq, timestamp, affected_cause)
        self._persisted_versions={}
        self._cpu_seconds=0.0
        self._hydrate()

    def _hydrate(self):
        key=self.contract.contract_hash
        for node,version,data in self.store.contributions(key):
            if node not in self.members:
                raise ValueError('persisted contribution for unregistered node')
            report=decode_submission(data)
            capsule=report.capsule
            member=self.members[node]
            if (capsule.node!=node or capsule.seq!=version or capsule.group!=member.group
                    or not 0<capsule.support<=member.support):
                raise ValueError('persisted contribution violates contract binding')
            if not self.registry.verify(capsule) or not verify_payload(report.payload,capsule.payload_digest):
                raise ValueError('persisted contribution failed integrity check')
            state,error=_decode_state_and_error(report.payload,self.contract.metric,self.controller.max_payload_bytes)
            if state.sample_count!=capsule.support:
                raise ValueError('persisted contribution support mismatch')
            self._persisted_versions[node]=version
            witness_ok=(isinstance(capsule.witness,(tuple,list))
                        and len(capsule.witness)==len(self.reference)
                        and all(math.isfinite(a) and abs(a-b)<=1e-9 for a,b in zip(capsule.witness,self.reference)))
            if witness_ok:
                self.tree.replace(node,0,version,state,codec_error=error)
                self._node_meta[node]=(version,capsule.timestamp,capsule.support,capsule.group,capsule.quality)
            else:
                self._quarantined[node]=(version,capsule.timestamp,'runtime')

    def _verify_authenticated(self,report,*,now,allow_witness_mismatch=False):
        if type(report) is not Submission: raise ValueError('Submission required')
        capsule=report.capsule
        for field in ('node','group','challenge','model','config','payload_digest','key_id','signature'):
            val=getattr(capsule,field)
            if type(val) is str and len(val)>256:
                raise ValueError('capsule string limit exceeded')
        if isinstance(capsule.witness,(tuple,list)) and len(capsule.witness)>1024:
            raise ValueError('capsule witness limit exceeded')
        if type(capsule.node) is not str or capsule.node not in self.members:
            raise ValueError('unregistered identity')
        member=self.members[capsule.node]
        if type(capsule.support) is not int or not 0<capsule.support<=member.support or capsule.group!=member.group:
            raise ValueError('registered support/group mismatch')
        if not self.registry.verify(capsule):
            raise ValueError('report failed authenticated admission')
        if (len(report.payload)>self.controller.max_payload_bytes
                or not capsule.payload_digest
                or not verify_payload(report.payload,capsule.payload_digest)):
            raise ValueError('report failed authenticated admission')
        if (capsule.round_id,capsule.challenge,capsule.model,capsule.config)!=(
            self.round_number,self.challenge,self.contract.model_digest,self.contract.contract_hash):
            raise ValueError('report failed authenticated admission')
        if type(capsule.seq) is not int or capsule.seq<1 or type(capsule.valid) is not bool:
            raise ValueError('report failed authenticated admission')
        if not (_finite_number(capsule.timestamp) and 0<=now-capsule.timestamp<=self.max_age):
            raise ValueError('report failed authenticated admission')
        if not (_finite_number(capsule.quality) and 0<=capsule.quality<=1):
            raise ValueError('report failed authenticated admission')
        if not isinstance(capsule.witness,(tuple,list)) or len(capsule.witness)!=len(self.reference):
            raise ValueError('report failed authenticated admission')
        witness_ok=all(_finite_number(a) and abs(a-b)<=1e-9 for a,b in zip(capsule.witness,self.reference))
        if not witness_ok and not allow_witness_mismatch:
            raise ValueError('report failed authenticated admission')
        state,error=_decode_state_and_error(report.payload,self.contract.metric,self.controller.max_payload_bytes)
        if state.sample_count!=capsule.support:
            raise ValueError('report failed authenticated admission')
        return state,error,witness_ok

    def _update_memory_after_accept(self,capsule,state,error,witness_ok):
        node=capsule.node
        self._persisted_versions[node]=capsule.seq
        tree_ver=self.tree.node_version(node)
        if witness_ok:
            if capsule.seq>tree_ver:
                self.tree.replace(node,tree_ver,capsule.seq,state,codec_error=error)
            self._node_meta[node]=(capsule.seq,capsule.timestamp,capsule.support,capsule.group,capsule.quality)
            self._quarantined.pop(node,None)
        else:
            if self.tree.node_state(node) is not None and capsule.seq>tree_ver:
                self.tree.replace(node,tree_ver,capsule.seq,None)
            self._node_meta.pop(node,None)
            self._quarantined[node]=(capsule.seq,capsule.timestamp,'runtime')

    def ingest(self,report,*,now,quarantine_witness_mismatch=False):
        started=time.process_time()
        try:
            now=finite(now,'now')
            key=self.contract.contract_hash
            if now>=self.contract.deadline or self.store.snapshot(key)['closed']:
                raise ValueError('closed or expired round')
            state,error,witness_ok=self._verify_authenticated(
                report,now=now,allow_witness_mismatch=quarantine_witness_mismatch)
            capsule=report.capsule
            encoded=encode_submission(report)
            existing=self.store.contribution(key,capsule.node)
            version,old=existing if existing is not None else (0,None)
            action_id=hashlib.sha256(canonical([capsule.node,capsule.seq])).hexdigest()
            if capsule.seq==version:
                if old!=encoded: raise ValueError('conflicting report sequence')
                self.store.delivered(key,action_id)
                return False
            if capsule.seq<version: raise ValueError('stale report sequence')
            accepted=self.store.accept(key,capsule.node,version,capsule.seq,encoded,
                action_id,b'',len(encoded))
            self._update_memory_after_accept(capsule,state,error,witness_ok)
            # No outgoing remote action is scheduled by ingestion; this entry is
            # the durable acknowledgment identity, safe to mark after commit.
            self.store.delivered(key,action_id)
            return accepted
        finally:
            self._cpu_seconds+=time.process_time()-started

    def evaluate_current(self,*,now):
        now=finite(now,'now')
        fresh_nodes={node:meta for node,meta in self._node_meta.items()
                     if 0<=now-meta[1]<=self.max_age}
        aged_out=tuple(sorted(set(self._node_meta)-set(fresh_nodes)))
        quarantined=tuple(sorted(self._quarantined))
        admitted_support={node:meta[2] for node,meta in fresh_nodes.items()}
        codec_error=0.0
        rounding_error=0.0
        interval=None
        if admitted_support:
            if not aged_out:
                snapshot=self.tree.snapshot()
                codec_error=self.tree.codec_error_bound()
                rounding_error=self.tree.metric_rounding_bound(self.contract.metric)
            else:
                temp=ContributionTree(tuple(sorted(fresh_nodes)))
                for node in sorted(fresh_nodes):
                    temp.replace(node,0,self.tree.node_version(node),
                                 self.tree.node_state(node),
                                 codec_error=self.tree.node_codec_error(node))
                snapshot=temp.snapshot()
                codec_error=temp.codec_error_bound()
                rounding_error=temp.metric_rounding_bound(self.contract.metric)
            value=float(getattr(snapshot,self.contract.metric))
            lo=math.nextafter(value-codec_error,-math.inf) if codec_error else value
            hi=math.nextafter(value+codec_error,math.inf) if codec_error else value
            if self.contract.value_range is not None:
                a,b=self.contract.value_range
                lo,hi=max(a,lo),min(b,hi)
            interval=Interval(lo,hi,'codec')
        evidence=evaluate_evidence(self.contract,interval,admitted_support=admitted_support,
                                   rounding_error=rounding_error,now=now)
        spent=self.store.snapshot(self.contract.contract_hash)['spent']
        if spent>self.contract.byte_limit or self._cpu_seconds>self.contract.cpu_limit_seconds:
            evidence=replace(evidence,decision='abstain',reason='resource_budget_exceeded')
        return evidence,{'fresh_nodes':tuple(sorted(fresh_nodes)),'aged_out':aged_out,
                         'quarantined':quarantined,'codec_error':codec_error,
                         'rounding_error':rounding_error,'spent_bytes':spent}

    def plan_recovery(self,*,now,graph=None,affected_outputs=None,
                      cpu_budget=None,seconds_left=None,
                      estimated_cpu_per_action=0.05,estimated_latency_per_action=0.5):
        """Plan and durably reserve one cost-aware selective recovery action.

        Returns the scheduled action dictionary, or None if decided, expired,
        budget-exhausted, or uncertain for a cause actions cannot fix.
        """
        started=time.process_time()
        try:
            now=finite(now,'now')
            key=self.contract.contract_hash
            status=self.store.snapshot(key)
            if status['closed'] or now>=self.contract.deadline:
                return None
            evidence,info=self.evaluate_current(now=now)
            if evidence.decision in ('accept','reject'):
                return None
            pending_nodes={item['node'] for item in self.store.pending_actions(key)}
            remaining_bytes=max(0,status['budget']-status['spent'])
            cpu_rem=max(0.0,self.contract.cpu_limit_seconds-self._cpu_seconds) if cpu_budget is None else finite(cpu_budget,'cpu_budget')
            secs_rem=max(0.0,self.contract.deadline-now) if seconds_left is None else finite(seconds_left,'seconds_left')
            if graph is not None:
                if type(graph) is not FailureLocalityGraph:
                    raise ValueError('graph must be a FailureLocalityGraph')
                outputs=tuple(affected_outputs) if affected_outputs else (self.contract.metric,)
                scope=tuple(sorted(graph.recovery_scope(outputs)))
            else:
                metric_field={'mean_loss':'loss_sum','brier_score':'brier_sum',
                              'expected_calibration_error':'calibration_confidence_sum'}
                scope=(metric_field[self.contract.metric],) if self.contract.metric in metric_field else (self.contract.metric,)
            by_version={}
            action_meta_map={}
            if info['quarantined']:
                cause='runtime'
                total_exp=self.contract.expected_total
                for node in info['quarantined']:
                    if node in pending_nodes: continue
                    seq=self._persisted_versions[node]
                    action_id=hashlib.sha256(canonical(['REEVALUATE_FIELDS',node,seq,scope])).hexdigest()
                    req=canonical({'action_id':action_id,'kind':'REEVALUATE_FIELDS','contract_hash':key,
                                   'node':node,'source_version':seq,'fields':list(scope),'challenge':self.challenge})
                    reserve=len(req)+self.response_reserve_bytes
                    reduction=self.members[node].support/total_exp
                    cand=Candidate(action_id,'REEVALUATE_FIELDS',seq,scope,'runtime',
                                   reduction,reserve,estimated_cpu_per_action,estimated_latency_per_action)
                    by_version.setdefault(seq,[]).append(cand)
                    action_meta_map[action_id]=(node,req)
            elif evidence.reason=='threshold_overlap' and info['codec_error']>0:
                cause='codec'
                total_adm=evidence.admitted_support
                precision_scope=scope if all(f in LOSSY_FIELDS for f in scope) else (
                    {'mean_loss':'loss_sum','brier_score':'brier_sum',
                     'expected_calibration_error':'calibration_confidence_sum'}.get(self.contract.metric,'loss_sum'),)
                for node in info['fresh_nodes']:
                    if node in pending_nodes: continue
                    node_err=self.tree.node_codec_error(node)
                    if node_err<=0: continue
                    seq=self._persisted_versions[node]
                    action_id=hashlib.sha256(canonical(['PRECISION_UPGRADE',node,seq,precision_scope])).hexdigest()
                    req=canonical({'action_id':action_id,'kind':'PRECISION_UPGRADE','contract_hash':key,
                                   'node':node,'source_version':seq,'fields':list(precision_scope),'challenge':self.challenge})
                    reserve=len(req)+self.response_reserve_bytes
                    reduction=node_err*(self._node_meta[node][2]/total_adm)
                    cand=Candidate(action_id,'PRECISION_UPGRADE',seq,precision_scope,'codec',
                                   reduction,reserve,estimated_cpu_per_action,estimated_latency_per_action)
                    by_version.setdefault(seq,[]).append(cand)
                    action_meta_map[action_id]=(node,req)
            else:
                return None
            winners=[]
            for seq,cands in sorted(by_version.items()):
                picked=choose(cands,cause=cause,source_version=seq,byte_budget=remaining_bytes,
                              cpu_budget=cpu_rem,seconds_left=secs_rem)
                if picked is not None:
                    cost=(picked.reserved_bytes/max(remaining_bytes,1)
                          +picked.cpu_seconds/max(cpu_rem,1e-300)
                          +picked.latency_seconds/max(secs_rem,1e-300))
                    score=picked.ambiguity_reduction/max(cost,1e-300)
                    winners.append((-score,picked.action_id,picked))
            if not winners:
                return None
            chosen=min(winners)[2]
            target_node,req=action_meta_map[chosen.action_id]
            self.store.schedule_action(key,chosen.action_id,chosen.kind,target_node,
                                       chosen.source_version,chosen.fields,chosen.cause,
                                       req,chosen.reserved_bytes)
            return {'action_id':chosen.action_id,'kind':chosen.kind,'node':target_node,
                    'source_version':chosen.source_version,'fields':chosen.fields,
                    'cause':chosen.cause,'reserved_bytes':chosen.reserved_bytes,
                    'request_payload':req}
        finally:
            self._cpu_seconds+=time.process_time()-started

    def apply_recovery_response(self,report,*,action_id,now):
        """Authenticate, apply, and reconcile spend for a planned recovery response."""
        started=time.process_time()
        try:
            now=finite(now,'now')
            key=self.contract.contract_hash
            state,error,witness_ok=self._verify_authenticated(report,now=now,allow_witness_mismatch=False)
            capsule=report.capsule
            encoded=encode_submission(report)
            records={r['action_id']:r for r in self.store.action_records(key)}
            if action_id not in records:
                raise ValueError('unknown planned action')
            meta=records[action_id]
            if capsule.node!=meta['node'] or capsule.seq<=meta['source_version']:
                raise ValueError('recovery response does not match planned target or sequence')
            accepted=self.store.complete_action_report(
                key,action_id,capsule.node,meta['source_version'],capsule.seq,encoded,len(encoded))
            if accepted:
                self._update_memory_after_accept(capsule,state,error,witness_ok)
            return accepted
        finally:
            self._cpu_seconds+=time.process_time()-started

    def cancel(self,*,reason='cancelled',now):
        return self.store.cancel_round(self.contract.contract_hash,reason=reason,now=finite(now,'now'))

    def finish(self,*,now):
        key=self.contract.contract_hash
        previous=self.store.receipt(key)
        if previous is not None: return DecisionReceipt.from_dict(json.loads(previous))
        evidence,info=self.evaluate_current(now=now)
        exclusions=tuple(sorted(set(self.members)-set(info['fresh_nodes'])))
        receipt=DecisionReceipt.from_evidence(
            self.contract,evidence,actual_bytes=info['spent_bytes'],
            cpu_seconds=self._cpu_seconds,exclusions=exclusions)
        terminal='ABSTAINED' if receipt.decision=='abstain' else 'DECIDED'
        saved=self.store.finalize(key,canonical(receipt.to_dict()),dict(self._persisted_versions),
                                  terminal_state=terminal,reason=receipt.reason,now=now)
        return DecisionReceipt.from_dict(json.loads(saved))
