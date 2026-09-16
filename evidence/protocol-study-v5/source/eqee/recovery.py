"""In-memory versioned ledger with conflict-safe compensation."""
import copy
import hashlib
import json


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


class Ledger:
    def __init__(self, state):
        self.state = copy.deepcopy(state)
        self.versions = dict.fromkeys(state, 0)
        self.entries = []
        self.actions = {}
        self.undone = set()

    def _record(self, entry):
        entry = copy.deepcopy(entry)
        entry['prev_hash'] = self.entries[-1]['hash'] if self.entries else '0'*64
        entry['hash'] = digest(entry)
        self.entries.append(entry)

    def apply(self, key, replacement, action_id):
        if action_id in self.actions:
            old = self.actions[action_id]
            if old['key'] != key or old['after'] != replacement or action_id in self.undone:
                raise ValueError('conflicting idempotency key')
            return
        if key not in self.state or not action_id:
            raise ValueError('unknown state key or empty action id')
        entry = dict(action_id=action_id, kind='apply', key=key, before=copy.deepcopy(self.state[key]), after=copy.deepcopy(replacement), version=self.versions[key]+1)
        # Validate serializability before mutating state.
        digest(entry)
        self._record(entry)
        self.state[key] = copy.deepcopy(replacement)
        self.versions[key] += 1
        self.actions[action_id] = entry

    def undo(self, action_id):
        if action_id not in self.actions or action_id in self.undone:
            raise ValueError('unknown or already inverted action')
        action = self.actions[action_id]
        key = action['key']
        if self.versions[key] != action['version'] or self.state[key] != action['after']:
            raise ValueError('inverse conflicts with intervening state')
        self._record(dict(action_id=action_id, kind='undo', key=key, before=self.state[key], after=action['before'], version=self.versions[key]+1))
        self.state[key] = copy.deepcopy(action['before'])
        self.versions[key] += 1
        self.undone.add(action_id)

    def verify(self):
        previous = '0'*64
        for entry in self.entries:
            payload = {k:v for k,v in entry.items() if k != 'hash'}
            if payload['prev_hash'] != previous or digest(payload) != entry['hash']:
                return False
            previous = entry['hash']
        return True
