"""Bounded read-only summaries for a locally selected durable ledger."""
import json
from pathlib import Path
import sqlite3
from .receipts import DecisionReceipt
from .schema import _reject_constant, _unique_object


def _interval_dict(interval):
    return None if interval is None else {'lower': interval.lower, 'upper': interval.upper}


def read_receipts(path):
    target=Path(path).resolve()
    if not target.is_file(): raise ValueError('ledger does not exist')
    db=sqlite3.connect(target.as_uri()+'?mode=ro',uri=True,timeout=1)
    try:
        tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        rows=db.execute('SELECT contract,payload FROM receipts WHERE length(payload)<=262144 ORDER BY rowid DESC LIMIT 20').fetchall()
        has_meta='round_meta' in tables
        has_actions='action_meta' in tables
        summaries=[]
        for contract_key,payload in rows:
            receipt=DecisionReceipt.from_dict(json.loads(payload,parse_constant=_reject_constant,object_pairs_hook=_unique_object))
            evidence=receipt.evidence
            round_state=None
            if has_meta:
                meta_row=db.execute('SELECT state FROM round_meta WHERE contract=?',(contract_key,)).fetchone()
                round_state=meta_row[0] if meta_row is not None else None
            if round_state is None:
                round_state='ABSTAINED' if receipt.decision=='abstain' else 'DECIDED'
            recovery={'total':0,'completed':0,'pending':0,'cancelled':0,'precision_upgrades':0,'reevaluations':0}
            if has_actions:
                action_rows=db.execute(
                    'SELECT kind,status FROM action_meta WHERE contract=? LIMIT 10000',
                    (contract_key,),
                ).fetchall()
                recovery['total']=len(action_rows)
                for kind,status in action_rows:
                    if status=='COMPLETED': recovery['completed']+=1
                    elif status=='PENDING': recovery['pending']+=1
                    elif status=='CANCELLED': recovery['cancelled']+=1
                    if kind=='PRECISION_UPGRADE': recovery['precision_upgrades']+=1
                    elif kind=='REEVALUATE_FIELDS': recovery['reevaluations']+=1
            summaries.append({
                'contract_hash':receipt.contract_hash,
                'tenant_id':receipt.tenant_id,
                'round_id':receipt.round_id,
                'coordinator_epoch':receipt.coordinator_epoch,
                'model_digest':receipt.model_digest,
                'round_state':round_state,
                'decision':receipt.decision,
                'reason':receipt.reason,
                'population':receipt.population,
                'actual_bytes':receipt.actual_bytes,
                'cpu_seconds':receipt.cpu_seconds,
                'exclusion_count':len(receipt.exclusions),
                'admitted_support':evidence.admitted_support,
                'expected_support':evidence.expected_support,
                'interval':_interval_dict(evidence.interval),
                'uncertainty':{
                    'codec':_interval_dict(evidence.codec),
                    'rounding':_interval_dict(evidence.rounding),
                    'missingness':_interval_dict(evidence.missingness),
                },
                'recovery_actions':recovery,
            })
    finally:
        db.close()
    return summaries
