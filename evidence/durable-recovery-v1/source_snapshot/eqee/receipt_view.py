"""Bounded read-only summaries for a locally selected durable ledger."""
import json
from pathlib import Path
import sqlite3
from .receipts import DecisionReceipt
from .schema import _reject_constant, _unique_object


def read_receipts(path):
    target=Path(path).resolve()
    if not target.is_file(): raise ValueError('ledger does not exist')
    db=sqlite3.connect(target.as_uri()+'?mode=ro',uri=True,timeout=1)
    try:
        rows=db.execute('SELECT payload FROM receipts WHERE length(payload)<=262144 ORDER BY rowid DESC LIMIT 20').fetchall()
    finally:
        db.close()
    summaries=[]
    for (payload,) in rows:
        receipt=DecisionReceipt.from_dict(json.loads(payload,parse_constant=_reject_constant,object_pairs_hook=_unique_object))
        evidence=receipt.evidence
        summaries.append({'contract_hash':receipt.contract_hash,'decision':receipt.decision,
            'reason':receipt.reason,'population':receipt.population,'actual_bytes':receipt.actual_bytes,
            'admitted_support':evidence.admitted_support,'expected_support':evidence.expected_support,
            'interval':None if evidence.interval is None else {'lower':evidence.interval.lower,'upper':evidence.interval.upper}})
    return summaries
