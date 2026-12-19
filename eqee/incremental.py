"""Single-owner, bounded versioned reduction tree for admitted contributions.

Authentication and population policy are intentionally external. Replacements
recompute a path from immutable leaves, avoiding accumulated subtraction drift.
Per-node codec error bounds propagate outward-rounded in parallel with exact
counts and binary64 sums; rounding bounds are reported separately.
"""
import math
from .state import EvaluationState, aggregate_states


def _validate_error(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError('codec_error must be finite and nonnegative')
    try:
        result = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError('codec_error must be finite and nonnegative') from exc
    if not math.isfinite(result) or result < 0:
        raise ValueError('codec_error must be finite and nonnegative')
    return result


def _merge_error(err_l, n_l, err_r, n_r):
    total = n_l + n_r
    tl = (math.nextafter(err_l * math.nextafter(n_l / total, math.inf), math.inf)
          if err_l else 0.0)
    tr = (math.nextafter(err_r * math.nextafter(n_r / total, math.inf), math.inf)
          if err_r else 0.0)
    merged = tl + tr
    if not math.isfinite(merged):
        raise ValueError('merged codec error overflow')
    return math.nextafter(merged, math.inf) if merged else 0.0


def _gamma(depth):
    unit = 2.**-53
    steps = depth + 2
    if steps * unit >= 1.0:
        raise ValueError('tree depth exceeds Higham error-bound domain')
    return (steps * unit) / (1.0 - steps * unit)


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
        self._errors = [0.0] * (2*self._size)
        self.last_merge_count = 0

    def replace(self, node, expected_version, new_version, state, *, codec_error=0.0):
        if node not in self._nodes:
            raise ValueError('unregistered node')
        if any(type(v) is not int or v < 0 for v in (expected_version,new_version)) or new_version <= expected_version:
            raise ValueError('invalid version transition')
        if state is not None and type(state) is not EvaluationState:
            raise ValueError('invalid state')
        error = _validate_error(codec_error)
        if state is None and error != 0.0:
            raise ValueError('deleted contribution cannot carry codec error')
        position = self._nodes[node]
        current = self._versions[node]
        if current == new_version and self._tree[position] == state and self._errors[position] == error:
            self.last_merge_count = 0
            return False
        if current != expected_version:
            raise ValueError('stale or conflicting version')
        # Build the complete replacement path before mutating any state.
        updates = {position:state}
        error_updates = {position:error}
        merges = 0
        while position > 1:
            position //= 2
            left_idx, right_idx = 2*position, 2*position+1
            left = updates.get(left_idx, self._tree[left_idx])
            right = updates.get(right_idx, self._tree[right_idx])
            left_err = error_updates.get(left_idx, self._errors[left_idx])
            right_err = error_updates.get(right_idx, self._errors[right_idx])
            if left is None:
                merged, merged_err = right, right_err
            elif right is None:
                merged, merged_err = left, left_err
            else:
                merged = aggregate_states((left,right)).state
                merged_err = _merge_error(left_err, left.sample_count, right_err, right.sample_count)
                merges += 1
            updates[position] = merged
            error_updates[position] = merged_err
        for index,value in updates.items():
            self._tree[index] = value
            self._errors[index] = error_updates[index]
        self._versions[node] = new_version
        self.last_merge_count = merges
        return True

    def snapshot(self):
        return self._tree[1]

    def codec_error_bound(self):
        """Conservative outward-rounded weighted mean codec error bound."""
        return 0.0 if self._tree[1] is None else self._errors[1]

    def node_version(self, node):
        if node not in self._nodes:
            raise ValueError('unregistered node')
        return self._versions[node]

    def node_state(self, node):
        if node not in self._nodes:
            raise ValueError('unregistered node')
        return self._tree[self._nodes[node]]

    def node_codec_error(self, node):
        if node not in self._nodes:
            raise ValueError('unregistered node')
        return self._errors[self._nodes[node]]

    def versions(self):
        return {node: ver for node, ver in self._versions.items() if ver > 0 and self._tree[self._nodes[node]] is not None}

    def loss_rounding_bound(self):
        """Conservative binary64 sum bound for nonnegative loss inputs.

        Includes a subnormal floor and a final-reference rounding allowance.
        This is not a codec, sampling, or malicious-source error certificate.
        """
        total = self._tree[1]
        if total is None:
            return 0.
        depth = self._size.bit_length()-1
        gamma = _gamma(depth)
        return math.nextafter(gamma*total.loss_sum + (depth+2)*math.ulp(0.), math.inf)

    def metric_rounding_bound(self, metric):
        """Conservative binary64 rounding bound for a named aggregate metric."""
        total = self._tree[1]
        if total is None:
            return 0.0
        n = total.sample_count
        depth = self._size.bit_length() - 1
        gamma = _gamma(depth)
        floor = (depth + 2) * math.ulp(0.0)
        if metric == 'accuracy':
            return math.nextafter(math.ulp(total.accuracy), math.inf)
        if metric == 'mean_loss':
            sum_bound = math.nextafter(gamma * total.loss_sum + floor, math.inf)
            ratio = sum_bound / n
            return math.nextafter(ratio + math.ulp(total.mean_loss), math.inf)
        if metric == 'brier_score':
            sum_bound = math.nextafter(gamma * total.brier_sum + floor, math.inf)
            ratio = sum_bound / n
            return math.nextafter(ratio + math.ulp(total.brier_score), math.inf)
        if metric == 'expected_calibration_error':
            bins = len(total.calibration_count)
            total_err = 0.0
            for count, conf_sum, correct in zip(
                total.calibration_count,
                total.calibration_confidence_sum,
                total.calibration_correct_count,
            ):
                if not count:
                    continue
                sum_err = math.nextafter(gamma * conf_sum + floor, math.inf)
                avg_conf = conf_sum / count
                avg_acc = correct / count
                bin_err = sum_err + count * (math.ulp(avg_conf) + math.ulp(avg_acc) + math.ulp(abs(avg_acc - avg_conf)))
                total_err += math.nextafter(bin_err, math.inf)
            total_err += bins * math.ulp(total_err)
            bound = total_err / n + math.ulp(total.expected_calibration_error)
            return math.nextafter(bound, math.inf)
        raise ValueError('unsupported metric')
