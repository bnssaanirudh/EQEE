"""Single-owner durable report/version/budget/outbox transactions.

Contract IDs should be canonical hashes binding tenant and epoch. Callers must
authenticate and validate reports before acceptance. This store does not make
network delivery exactly once: receivers must deduplicate stable action IDs.
"""
import hashlib
import json
import sqlite3


def identifier(value):
    if type(value) is not str or not value or len(value)>256:
        raise ValueError('invalid identifier')


def integer(value):
    if type(value) is not int or not 0<=value<2**63:
        raise ValueError('invalid nonnegative signed64 integer')


class RoundStore:
    def __init__(self,path):
        self.db=sqlite3.connect(path,timeout=5,isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS rounds(contract TEXT PRIMARY KEY,budget INTEGER NOT NULL,spent INTEGER NOT NULL,closed INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS reports(contract TEXT,node TEXT,version INTEGER,payload BLOB,PRIMARY KEY(contract,node));
        CREATE TABLE IF NOT EXISTS actions(contract TEXT,id TEXT,fingerprint TEXT,payload BLOB,delivered INTEGER,PRIMARY KEY(contract,id));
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
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK'); raise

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
            self.checkpoint('outbox')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise
        self.checkpoint('committed')
        return True

    def snapshot(self,contract):
        identifier(contract)
        row=self.db.execute('SELECT budget,spent,closed FROM rounds WHERE contract=?',(contract,)).fetchone()
        if row is None: raise ValueError('unknown contract')
        return dict(zip(('budget','spent','closed'),row))

    def pending(self,contract):
        identifier(contract)
        return self.db.execute('SELECT id,payload FROM actions WHERE contract=? AND delivered=0 ORDER BY id',(contract,)).fetchall()

    def delivered(self,contract,action_id):
        identifier(contract); identifier(action_id)
        cursor=self.db.execute('UPDATE actions SET delivered=1 WHERE contract=? AND id=?',(contract,action_id))
        if cursor.rowcount!=1: raise ValueError('unknown action')

    def close_round(self,contract):
        identifier(contract)
        cursor=self.db.execute('UPDATE rounds SET closed=1 WHERE contract=?',(contract,))
        if cursor.rowcount!=1: raise ValueError('unknown contract')
