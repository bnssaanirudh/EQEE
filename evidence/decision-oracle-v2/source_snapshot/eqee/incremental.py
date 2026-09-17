"""Single-owner, bounded versioned reduction tree for admitted contributions.

Authentication and population policy are intentionally external. Replacements
recompute a path from immutable leaves, avoiding accumulated subtraction drift.
"""
import math
from .state import EvaluationState, aggregate_states


class ContributionTree:
    def __init__(self, nodes):
        identifiers = []
        for node in nodes:
            if len(identifiers) >= 10000:
                raise ValueError('node limit exceeded')
            if type(node) is not str or not node or len(node) > 256:
                raise ValueError('invalid node')
            identifiers.append(node)
        if not identifiers or len(set(identifiers)) != len(identifiers):
            raise ValueError('nonempty unique node registry required')
        self._size = 1 << (len(identifiers)-1).bit_length()
        self._nodes = {node:self._size+i for i,node in enumerate(identifiers)}
        self._versions = {node:0 for node in identifiers}
        self._tree = [None] * (2*self._size)
        self.last_merge_count = 0

    def replace(self, node, expected_version, new_version, state):
        if node not in self._nodes:
            raise ValueError('unregistered node')
        if any(type(v) is not int or v < 0 for v in (expected_version,new_version)) or new_version <= expected_version:
            raise ValueError('invalid version transition')
        if state is not None and type(state) is not EvaluationState:
            raise ValueError('invalid state')
        position = self._nodes[node]
        current = self._versions[node]
        if current == new_version and self._tree[position] == state:
            self.last_merge_count = 0
            return False
        if current != expected_version:
            raise ValueError('stale or conflicting version')
        # Build the complete replacement path before mutating any state.
        updates = {position:state}
        merges = 0
        while position > 1:
            position //= 2
            left = updates.get(2*position, self._tree[2*position])
            right = updates.get(2*position+1, self._tree[2*position+1])
            if left is None:
                merged = right
            elif right is None:
                merged = left
            else:
                merged = aggregate_states((left,right)).state
                merges += 1
            updates[position] = merged
        for index,value in updates.items():
            self._tree[index] = value
        self._versions[node] = new_version
        self.last_merge_count = merges
        return True

    def snapshot(self):
        return self._tree[1]

    def loss_rounding_bound(self):
        """Conservative binary64 sum bound for nonnegative loss inputs.

        Includes a subnormal floor and a final-reference rounding allowance.
        This is not a codec, sampling, or malicious-source error certificate.
        """
        total = self.snapshot()
        if total is None:
            return 0.
        depth = self._size.bit_length()-1
        unit = 2.**-53
        gamma = (depth+2)*unit / (1-(depth+2)*unit)
        return math.nextafter(gamma*total.loss_sum + (depth+2)*math.ulp(0.), math.inf)
