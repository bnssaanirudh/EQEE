"""Single-owner durable report/version/budget/outbox transactions.

Contract IDs should be canonical hashes binding tenant and epoch. Callers must
authenticate and validate reports before acceptance. This store does not make
network delivery exactly once: receivers must deduplicate stable action IDs.
"""
import hashlib
import json
import math
import sqlite3

TERMINAL_STATES = frozenset({'DECIDED', 'ABSTAINED', 'CANCELLED'})
ROUND_STATES = frozenset({'OPEN', 'COLLECTING', 'REFINING'}) | TERMINAL_STATES
VALID_ACTION_KINDS = frozenset({'PRECISION_UPGRADE', 'REEVALUATE_FIELDS'})
VALID_ACTION_CAUSES = frozenset({'codec', 'runtime'})


def identifier(value):
    if type(value) is not str or not value or len(value)>256:
        raise ValueError('invalid identifier')


def integer(value):
    if type(value) is not int or not 0<=value<2**63:
        raise ValueError('invalid nonnegative signed64 integer')


def _timestamp(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError('invalid timestamp')
    try:
        result = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError('invalid timestamp') from exc
    if not math.isfinite(result):
        raise ValueError('invalid timestamp')
    return result


class RoundStore:
    def __init__(self,path):
        self.db=sqlite3.connect(path,timeout=5,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS rounds(contract TEXT PRIMARY KEY,budget INTEGER NOT NULL,spent INTEGER NOT NULL,closed INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS reports(contract TEXT,node TEXT,version INTEGER,payload BLOB,PRIMARY KEY(contract,node));
        CREATE TABLE IF NOT EXISTS actions(contract TEXT,id TEXT,fingerprint TEXT,payload BLOB,delivered INTEGER,PRIMARY KEY(contract,id));
        CREATE TABLE IF NOT EXISTS contexts(contract TEXT PRIMARY KEY,payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS receipts(contract TEXT PRIMARY KEY,payload BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS round_meta(contract TEXT PRIMARY KEY,state TEXT NOT NULL,reason TEXT NOT NULL,updated_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS action_meta(contract TEXT,id TEXT,kind TEXT NOT NULL,node TEXT NOT NULL,source_version INTEGER NOT NULL,fields TEXT NOT NULL,cause TEXT NOT NULL,reserved_bytes INTEGER NOT NULL,actual_bytes INTEGER,status TEXT NOT NULL,PRIMARY KEY(contract,id));
        ''')

    def __enter__(self): return self
    def __exit__(self,*args): self.db.close()
    def checkpoint(self,stage): pass

    def open_round(self,contract,budget):
        identifier(contract); integer(budget)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT budget FROM rounds WHERE contract=?',(contract,)).fetchone()
            if row is not None and row[0]!=budget:
                raise ValueError('contract budget conflict')
            self.db.execute('INSERT OR IGNORE INTO rounds VALUES(?,?,0,0)',(contract,budget))
            self.db.execute("INSERT OR IGNORE INTO round_meta VALUES(?,'OPEN','',0.0)",(contract,))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

    def round_state(self,contract):
        identifier(contract)
        status=self.snapshot(contract)
        row=self.db.execute('SELECT state,reason,updated_at FROM round_meta WHERE contract=?',(contract,)).fetchone()
        if row is not None:
            return {'state':row[0],'reason':row[1],'updated_at':row[2]}
        if status['closed']:
            return {'state':'DECIDED' if self.receipt(contract) is not None else 'CANCELLED','reason':'','updated_at':0.0}
        return {'state':'OPEN','reason':'','updated_at':0.0}

    def contribution(self,contract,node):
        identifier(contract); identifier(node)
        row=self.db.execute('SELECT version,payload FROM reports WHERE contract=? AND node=?',(contract,node)).fetchone()
        return None if row is None else (row[0],row[1])

    def accept(self,contract,node,expected_version,new_version,payload,action_id,action_payload,reserve):
        for value in (contract,node,action_id): identifier(value)
        for value in (expected_version,new_version,reserve): integer(value)
        if new_version<=expected_version:
            raise ValueError('invalid version transition')
        if any(type(v) is not bytes or len(v)>1_000_000 for v in (payload,action_payload)):
            raise ValueError('payload must be bounded bytes')
        binding=[node,expected_version,new_version,hashlib.sha256(payload).hexdigest(),hashlib.sha256(action_payload).hexdigest(),reserve]
        fingerprint=hashlib.sha256(json.dumps(binding,separators=(',',':')).encode()).hexdigest()
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT budget,spent,closed FROM rounds WHERE contract=?',(contract,)).fetchone()
            if row is None: raise ValueError('unknown contract')
            old=self.db.execute('SELECT fingerprint FROM actions WHERE contract=? AND id=?',(contract,action_id)).fetchone()
            if old is not None:
                if old[0]!=fingerprint: raise ValueError('conflicting action ID')
                self.db.execute('COMMIT'); return False
            if row[2]: raise ValueError('closed contract')
            previous=self.db.execute('SELECT version FROM reports WHERE contract=? AND node=?',(contract,node)).fetchone()
            if (previous[0] if previous else 0)!=expected_version:
                raise ValueError('stale contribution version')
            if reserve>row[0]-row[1]: raise ValueError('budget exhausted')
            self.db.execute('UPDATE rounds SET spent=spent+? WHERE contract=?',(reserve,contract))
            self.checkpoint('reserved')
            self.db.execute('INSERT OR REPLACE INTO reports VALUES(?,?,?,?)',(contract,node,new_version,payload))
            self.checkpoint('versioned')
            self.db.execute('INSERT INTO actions VALUES(?,?,?,?,0)',(contract,action_id,fingerprint,action_payload))
            self.db.execute("UPDATE round_meta SET state='COLLECTING' WHERE contract=? AND state='OPEN'",(contract,))
            self.checkpoint('outbox')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise
        self.checkpoint('committed')
        return True

    def schedule_action(self,contract,action_id,kind,node,source_version,fields,cause,request_payload,reserve):
        for value in (contract,action_id,node): identifier(value)
        for value in (source_version,reserve): integer(value)
        if kind not in VALID_ACTION_KINDS or cause not in VALID_ACTION_CAUSES:
            raise ValueError('invalid action kind or cause')
        if (kind,cause) not in {('PRECISION_UPGRADE','codec'),('REEVALUATE_FIELDS','runtime')}:
            raise ValueError('action kind does not match uncertainty cause')
        if type(fields) not in (tuple,list) or not fields or any(type(f) is not str or not f or len(f)>256 for f in fields) or len(set(fields))!=len(fields):
            raise ValueError('fields must be unique nonempty strings')
        if type(request_payload) is not bytes or len(request_payload)>1_000_000:
            raise ValueError('request payload must be bounded bytes')
        if reserve < len(request_payload):
            raise ValueError('reservation must cover request payload bytes')
        fields_json=json.dumps(list(fields),separators=(',',':'))
        binding=[kind,node,source_version,list(fields),cause,hashlib.sha256(request_payload).hexdigest(),reserve]
        fingerprint=hashlib.sha256(json.dumps(binding,separators=(',',':')).encode()).hexdigest()
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT budget,spent,closed FROM rounds WHERE contract=?',(contract,)).fetchone()
            if row is None: raise ValueError('unknown contract')
            old=self.db.execute('SELECT fingerprint FROM actions WHERE contract=? AND id=?',(contract,action_id)).fetchone()
            if old is not None:
                if old[0]!=fingerprint: raise ValueError('conflicting action ID')
                self.db.execute('COMMIT'); return False
            if row[2]: raise ValueError('closed contract')
            previous=self.db.execute('SELECT version FROM reports WHERE contract=? AND node=?',(contract,node)).fetchone()
            if (previous[0] if previous else 0)!=source_version:
                raise ValueError('stale action source version')
            if reserve>row[0]-row[1]: raise ValueError('budget exhausted')
            self.db.execute('UPDATE rounds SET spent=spent+? WHERE contract=?',(reserve,contract))
            self.db.execute('INSERT INTO actions VALUES(?,?,?,?,0)',(contract,action_id,fingerprint,request_payload))
            self.db.execute(
                "INSERT INTO action_meta VALUES(?,?,?,?,?,?,?,?,NULL,'PENDING')",
                (contract,action_id,kind,node,source_version,fields_json,cause,reserve),
            )
            self.db.execute("UPDATE round_meta SET state='REFINING',reason=? WHERE contract=?",(cause,contract))
            self.checkpoint('action_reserved')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise
        self.checkpoint('action_scheduled')
        return True

    def complete_action_report(self,contract,action_id,node,expected_version,new_version,response_payload,response_bytes):
        for value in (contract,action_id,node): identifier(value)
        for value in (expected_version,new_version,response_bytes): integer(value)
        if new_version<=expected_version:
            raise ValueError('invalid version transition')
        if type(response_payload) is not bytes or len(response_payload)>1_000_000:
            raise ValueError('payload must be bounded bytes')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row=self.db.execute('SELECT budget,spent,closed FROM rounds WHERE contract=?',(contract,)).fetchone()
            if row is None: raise ValueError('unknown contract')
            meta=self.db.execute(
                'SELECT node,source_version,reserved_bytes,status FROM action_meta WHERE contract=? AND id=?',
                (contract,action_id),
            ).fetchone()
            if meta is None: raise ValueError('unknown planned action')
            if meta[0]!=node or meta[1]!=expected_version:
                raise ValueError('action response does not match planned target or source version')
            act=self.db.execute('SELECT length(payload) FROM actions WHERE contract=? AND id=?',(contract,action_id)).fetchone()
            total_actual=act[0]+response_bytes
            if total_actual>meta[2]:
                raise ValueError('actual action spend exceeds reservation')
            if meta[3]=='COMPLETED':
                existing=self.db.execute('SELECT version,payload FROM reports WHERE contract=? AND node=?',(contract,node)).fetchone()
                if existing==(new_version,response_payload):
                    self.db.execute('COMMIT'); return False
                raise ValueError('conflicting completed action response')
            if meta[3]=='CANCELLED' or row[2]:
                raise ValueError('closed or cancelled action')
            previous=self.db.execute('SELECT version FROM reports WHERE contract=? AND node=?',(contract,node)).fetchone()
            if (previous[0] if previous else 0)!=expected_version:
                raise ValueError('stale contribution version')
            refund=meta[2]-total_actual
            if refund>row[1]:
                raise ValueError('spend accounting invariant violation')
            self.db.execute('UPDATE rounds SET spent=spent-? WHERE contract=?',(refund,contract))
            self.db.execute('INSERT OR REPLACE INTO reports VALUES(?,?,?,?)',(contract,node,new_version,response_payload))
            self.db.execute('UPDATE actions SET delivered=1 WHERE contract=? AND id=?',(contract,action_id))
            self.db.execute(
                "UPDATE action_meta SET actual_bytes=?,status='COMPLETED' WHERE contract=? AND id=?",
                (total_actual,contract,action_id),
            )
            self.checkpoint('action_completed')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise
        return True

    def pending_actions(self,contract):
        identifier(contract)
        rows=self.db.execute(
            '''SELECT m.id,m.kind,m.node,m.source_version,m.fields,m.cause,m.reserved_bytes,a.payload
               FROM action_meta m
               JOIN actions a ON a.contract=m.contract AND a.id=m.id
               JOIN rounds r ON r.contract=m.contract
               WHERE m.contract=? AND m.status='PENDING' AND a.delivered=0 AND r.closed=0
               ORDER BY m.id''',
            (contract,),
        ).fetchall()
        return [
            {'action_id':r[0],'kind':r[1],'node':r[2],'source_version':r[3],
             'fields':tuple(json.loads(r[4])),'cause':r[5],'reserved_bytes':r[6],'payload':r[7]}
            for r in rows
        ]

    def action_records(self,contract):
        identifier(contract)
        rows=self.db.execute(
            '''SELECT id,kind,node,source_version,fields,cause,reserved_bytes,actual_bytes,status
               FROM action_meta WHERE contract=? ORDER BY rowid''',
            (contract,),
        ).fetchall()
        return [
            {'action_id':r[0],'kind':r[1],'node':r[2],'source_version':r[3],
             'fields':tuple(json.loads(r[4])),'cause':r[5],'reserved_bytes':r[6],
             'actual_bytes':r[7],'status':r[8]}
            for r in rows
        ]

    def snapshot(self,contract):
        identifier(contract)
        row=self.db.execute('SELECT budget,spent,closed FROM rounds WHERE contract=?',(contract,)).fetchone()
        if row is None: raise ValueError('unknown contract')
        return dict(zip(('budget','spent','closed'),row))

    def pending(self,contract):
        identifier(contract)
        return self.db.execute('SELECT a.id,a.payload FROM actions a JOIN rounds r ON r.contract=a.contract WHERE a.contract=? AND a.delivered=0 AND r.closed=0 ORDER BY a.id',(contract,)).fetchall()

    def bind_context(self,contract,payload):
        identifier(contract)
        if type(payload) is not bytes or len(payload)>1_000_000:
            raise ValueError('context must be bounded bytes')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            if self.db.execute('SELECT 1 FROM rounds WHERE contract=?',(contract,)).fetchone() is None:
                raise ValueError('unknown contract')
            old=self.db.execute('SELECT payload FROM contexts WHERE contract=?',(contract,)).fetchone()
            if old is not None and old[0]!=payload:
                raise ValueError('runtime context conflict')
            self.db.execute('INSERT OR IGNORE INTO contexts VALUES(?,?)',(contract,payload))
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise

    def contributions(self,contract):
        identifier(contract)
        return self.db.execute('SELECT node,version,payload FROM reports WHERE contract=? ORDER BY node',(contract,)).fetchall()

    def receipt(self,contract):
        identifier(contract)
        row=self.db.execute('SELECT payload FROM receipts WHERE contract=?',(contract,)).fetchone()
        return None if row is None else row[0]

    def finalize(self,contract,payload,expected_versions,*,terminal_state=None,reason='',now=0.0):
        identifier(contract)
        if type(payload) is not bytes or len(payload)>1_000_000:
            raise ValueError('receipt must be bounded bytes')
        if terminal_state is not None and terminal_state not in ('DECIDED','ABSTAINED'):
            raise ValueError('invalid terminal state')
        if type(reason) is not str or len(reason)>256:
            raise ValueError('invalid reason')
        ts=_timestamp(now)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old=self.receipt(contract)
            if old is not None:
                self.db.execute('COMMIT'); return old
            status=self.snapshot(contract)
            if status['closed']: raise ValueError('closed without receipt')
            current={node:version for node,version,_ in self.contributions(contract)}
            if current!=expected_versions: raise ValueError('contributions changed during evaluation')
            self.db.execute('INSERT INTO receipts VALUES(?,?)',(contract,payload))
            self.db.execute('UPDATE rounds SET closed=1 WHERE contract=?',(contract,))
            state=terminal_state or 'DECIDED'
            self.db.execute('INSERT OR REPLACE INTO round_meta VALUES(?,?,?,?)',(contract,state,reason,ts))
            self.db.execute("UPDATE action_meta SET status='CANCELLED' WHERE contract=? AND status='PENDING'",(contract,))
            self.checkpoint('finalized')
            self.db.execute('COMMIT')
            return payload
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise

    def cancel_round(self,contract,reason='cancelled',now=0.0):
        identifier(contract)
        if type(reason) is not str or not reason or len(reason)>256:
            raise ValueError('invalid reason')
        ts=_timestamp(now)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            status=self.snapshot(contract)
            if self.receipt(contract) is not None:
                raise ValueError('cannot cancel a finalized round')
            if status['closed']:
                self.db.execute('COMMIT'); return False
            self.db.execute('UPDATE rounds SET closed=1 WHERE contract=?',(contract,))
            self.db.execute("INSERT OR REPLACE INTO round_meta VALUES(?,'CANCELLED',?,?)",(contract,reason,ts))
            self.db.execute("UPDATE action_meta SET status='CANCELLED' WHERE contract=? AND status='PENDING'",(contract,))
            self.db.execute('COMMIT')
            return True
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise

    def delivered(self,contract,action_id):
        identifier(contract); identifier(action_id)
        cursor=self.db.execute('UPDATE actions SET delivered=1 WHERE contract=? AND id=?',(contract,action_id))
        if cursor.rowcount!=1: raise ValueError('unknown action')

    def close_round(self,contract):
        identifier(contract)
        cursor=self.db.execute('UPDATE rounds SET closed=1 WHERE contract=?',(contract,))
        if cursor.rowcount!=1: raise ValueError('unknown contract')
