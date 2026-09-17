"""Immutable finite-evaluation contracts; manifest authenticity is an external duty."""
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import re


def finite(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f'{name} must be numeric')
    try:
        result = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f'{name} must be finite') from exc
    if not math.isfinite(result):
        raise ValueError(f'{name} must be finite')
    return result


def integer(value, name, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f'{name} must be an integer >= {minimum}')
    return value


def identifier(value, name):
    if type(value) is not str or not value.strip() or len(value) > 256:
        raise ValueError(f'invalid {name}')
    return value


def digest(value, name):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ValueError(f'{name} must be a lowercase SHA-256 digest')
    return value


@dataclass(frozen=True)
class ClientSupport:
    node_id: str
    group: str
    support: int

    def __post_init__(self):
        identifier(self.node_id, 'node_id')
        identifier(self.group, 'group')
        integer(self.support, 'support', 1)


@dataclass(frozen=True)
class DecisionContract:
    tenant_id: str
    round_id: str
    coordinator_epoch: int
    model_digest: str
    dataset_manifest_digest: str
    preprocessing_digest: str
    schema_digest: str
    metric: str
    comparator: str
    threshold: float
    population: str
    expected_support: tuple[ClientSupport, ...]
    missingness_policy: str
    trust_policy: str
    deadline: float
    byte_limit: int
    cpu_limit_seconds: float
    value_range: tuple[float, float] | None = None
    schema_version: int = 1

    def __post_init__(self):
        for name in ('tenant_id', 'round_id', 'trust_policy'):
            identifier(getattr(self, name), name)
        integer(self.coordinator_epoch, 'coordinator_epoch')
        for name in ('model_digest', 'dataset_manifest_digest', 'preprocessing_digest', 'schema_digest'):
            digest(getattr(self, name), name)
        if self.metric not in ('accuracy', 'mean_loss', 'brier_score', 'expected_calibration_error'):
            raise ValueError('unsupported metric')
        if self.comparator not in ('le', 'ge') or self.population not in ('admitted', 'registered'):
            raise ValueError('invalid comparator or population')
        if self.missingness_policy not in ('worst_case', 'abstain'):
            raise ValueError('invalid missingness policy')
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError('unsupported contract schema version')
        for name in ('threshold', 'deadline', 'cpu_limit_seconds'):
            object.__setattr__(self, name, finite(getattr(self, name), name))
        if self.deadline < 0 or self.cpu_limit_seconds < 0:
            raise ValueError('deadline and CPU limit must be nonnegative')
        integer(self.byte_limit, 'byte_limit')
        if not isinstance(self.expected_support, (tuple, list)) or not self.expected_support or any(type(c) is not ClientSupport for c in self.expected_support):
            raise ValueError('expected support must contain enrolled clients')
        support = tuple(sorted(self.expected_support, key=lambda c: c.node_id))
        if len({c.node_id for c in support}) != len(support):
            raise ValueError('duplicate enrolled identity')
        object.__setattr__(self, 'expected_support', support)
        if self.value_range is not None:
            if not isinstance(self.value_range, (tuple, list)) or len(self.value_range) != 2:
                raise ValueError('value_range must contain two bounds')
            bounds = tuple(finite(v, 'range bound') for v in self.value_range)
            if bounds[0] >= bounds[1]:
                raise ValueError('value_range must be increasing')
            if self.metric in ('accuracy', 'expected_calibration_error') and bounds != (0., 1.):
                raise ValueError('metric requires range [0,1]')
            if self.metric == 'brier_score' and bounds != (0., 2.):
                raise ValueError('multiclass Brier score requires range [0,2]')
            if self.metric == 'mean_loss' and bounds[0] < 0:
                raise ValueError('mean loss range must be nonnegative')
            object.__setattr__(self, 'value_range', bounds)
        elif self.metric != 'mean_loss':
            raise ValueError('bounded metrics require an explicit range')

    @property
    def expected_total(self):
        return sum(c.support for c in self.expected_support)

    def to_dict(self):
        # JSON normalization provides one representation for tuples and numbers.
        return json.loads(json.dumps(asdict(self), allow_nan=False))

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict:
            raise ValueError('contract must be an object')
        try:
            data = dict(value)
            data['expected_support'] = tuple(ClientSupport(**c) for c in data['expected_support'])
            return cls(**data)
        except (TypeError, KeyError) as exc:
            raise ValueError('invalid contract fields') from exc

    @property
    def contract_hash(self):
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()

    def validate_binding(self, *, contract_hash, tenant_id, coordinator_epoch):
        integer(coordinator_epoch, 'coordinator_epoch')
        if (contract_hash, tenant_id, coordinator_epoch) != (self.contract_hash, self.tenant_id, self.coordinator_epoch):
            raise ValueError('report does not match decision contract')
