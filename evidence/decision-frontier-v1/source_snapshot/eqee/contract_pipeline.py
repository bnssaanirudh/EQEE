"""Synchronous contract adapter; not a hard-deadline or durable service."""
from dataclasses import asdict, replace
import json
import math
import time
from .contracts import DecisionContract
from .locality import DecisionRule
from .pipeline import RoundController, Submission
from .receipts import DecisionReceipt
from .uncertainty import Interval, evaluate_evidence


def evaluate_contract(contract, submissions, *, round_number, challenge,
                      reference_witness, now, key_registry=None, require_signature=True):
    if type(contract) is not DecisionContract:
        raise ValueError('DecisionContract required')
    if contract.metric == 'mean_loss' and contract.value_range is not None:
        raise ValueError('bounded loss requires a producer-enforced clipping adapter')
    controller = RoundController(round_id=round_number, challenge=challenge,
        model=contract.model_digest, config=contract.contract_hash,
        reference_witness=reference_witness,
        decision_rule=DecisionRule(contract.metric, contract.comparator, contract.threshold),
        minimum_coverage=1/contract.expected_total, key_registry=key_registry,
        require_signature=require_signature, max_reports=len(contract.expected_support),
        max_round_bytes=max(1,contract.byte_limit))
    registry = {c.node_id:c for c in contract.expected_support}
    reports=[]
    seen=set()
    for report in submissions:
        if len(reports)>=len(registry) or type(report) is not Submission:
            raise ValueError('invalid or excessive contract reports')
        capsule=report.capsule
        if type(capsule.node) is not str or capsule.node not in registry or capsule.node in seen:
            raise ValueError('unknown or duplicate contract identity')
        entry=registry[capsule.node]
        if type(capsule.support) is not int or not 0<capsule.support<=entry.support or capsule.group!=entry.group:
            raise ValueError('support or group violates registered manifest')
        reports.append(report)
        seen.add(capsule.node)
    started=time.process_time()
    result=controller.evaluate(reports,now=now,expected_total_support=contract.expected_total)
    cpu=time.process_time()-started
    admitted=set(result.admitted_nodes)
    support={r.capsule.node:r.capsule.support for r in reports if r.capsule.node in admitted}
    interval=None
    if result.metric_value is not None:
        error=result.metric_error_bound or 0.
        lower=math.nextafter(result.metric_value-error,-math.inf)
        upper=math.nextafter(result.metric_value+error,math.inf)
        if math.isfinite(lower) and math.isfinite(upper):
            interval=Interval(lower,upper,'combined')
    if interval is None and support:
        evidence=evaluate_evidence(contract,None,admitted_support={},now=now)
        evidence=replace(evidence,admitted_support=sum(support.values()),reason=result.reason)
    else:
        evidence=evaluate_evidence(contract,interval,admitted_support=support,now=now)
    # Valid accepted reports have bounded flat metadata from RoundController.
    # Rejected malformed metadata must never be recursively serialized here.
    actual=controller.last_round_bytes
    if actual>contract.byte_limit or cpu>contract.cpu_limit_seconds:
        evidence=replace(evidence,decision='abstain',reason='resource_budget_exceeded')
    return DecisionReceipt.from_evidence(contract,evidence,actual_bytes=actual,cpu_seconds=cpu,
        exclusions=tuple(str(n) for n in result.rejected_nodes))
