"""EQEE-X Aegis immutable registered-population contract and legacy adapter.

Explicit assumptions: shard membership completeness and root integrity must be
established independently; a contract hash binds registered terms but does not
prove private dataset truthfulness. Legacy unsigned fixtures stay untrusted.
"""
from dataclasses import dataclass
from fractions import Fraction
from typing import Mapping, Sequence

from .aegis_canonical import canonical_bytes, digest, fraction_pair, is_sha256_hex, parse_fraction
from .aegis_constraints import Constraint, compile_constraints
from .aegis_types import Interval, Limits, validate_id, validate_interval
from .contracts import DecisionContract

PROTOCOL_VERSION = 'eqee-aegis/1'
_COUNT_FIELDS = frozenset({'correct_count', 'sample_count', 'tp', 'fp', 'fn', 'tn'})


@dataclass(frozen=True)
class FieldSpec:
    """Typed shard sufficient-statistic field with hard domain and exact rational scale."""

    name: str
    domain: Interval
    scale: Fraction = Fraction(1, 1)
    exact: bool = True

    def __post_init__(self) -> None:
        validate_id(self.name, name='field name')
        if type(self.domain) is not Interval:
            raise ValueError('field domain must be an Interval')
        if type(self.scale) is not Fraction or self.scale <= 0:
            raise ValueError('field scale must be a positive Fraction')
        if type(self.exact) is not bool:
            raise ValueError('field exact flag must be bool')

    def to_dict(self) -> dict[str, object]:
        return {
            'domain': self.domain.to_list(),
            'exact': self.exact,
            'name': self.name,
            'scale': fraction_pair(self.scale),
        }

    @classmethod
    def from_dict(cls, value: object) -> 'FieldSpec':
        if type(value) is not dict or set(value) != {'name', 'domain', 'scale', 'exact'}:
            raise ValueError('invalid FieldSpec object')
        dom = value['domain']
        if type(dom) is not list or len(dom) != 2:
            raise ValueError('field domain must be a [lo, hi] list')
        return cls(
            name=value['name'],
            domain=Interval(dom[0], dom[1]),
            scale=parse_fraction(value['scale']),
            exact=value['exact'],
        )


@dataclass(frozen=True)
class ShardSpec:
    """Unique registered shard owning disjoint members and typed fields."""

    shard_id: str
    members: tuple[str, ...]
    fields: tuple[FieldSpec, ...]

    def __post_init__(self) -> None:
        validate_id(self.shard_id, name='shard_id')
        if not isinstance(self.members, (tuple, list)) or not self.members:
            raise ValueError('shard members must be nonempty')
        for member in self.members:
            validate_id(member, name='member_id')
        if len(set(self.members)) != len(self.members):
            raise ValueError('duplicate member inside shard')
        object.__setattr__(self, 'members', tuple(sorted(self.members)))
        if not isinstance(self.fields, (tuple, list)) or not self.fields:
            raise ValueError('shard fields must be nonempty')
        if any(type(f) is not FieldSpec for f in self.fields):
            raise ValueError('all shard fields must be FieldSpec instances')
        names = [f.name for f in self.fields]
        if len(set(names)) != len(names):
            raise ValueError('duplicate field name in shard')
        object.__setattr__(self, 'fields', tuple(sorted(self.fields, key=lambda f: f.name)))

    @property
    def support(self) -> int:
        return len(self.members)

    def to_dict(self) -> dict[str, object]:
        return {
            'fields': [f.to_dict() for f in self.fields],
            'members': list(self.members),
            'shard_id': self.shard_id,
        }

    @classmethod
    def from_dict(cls, value: object) -> 'ShardSpec':
        if type(value) is not dict or set(value) != {'shard_id', 'members', 'fields'}:
            raise ValueError('invalid ShardSpec object')
        if type(value['members']) is not list or type(value['fields']) is not list:
            raise ValueError('members and fields must be lists')
        return cls(
            shard_id=value['shard_id'],
            members=tuple(value['members']),
            fields=tuple(FieldSpec.from_dict(f) for f in value['fields']),
        )


def validate_fields(shard_spec: ShardSpec, limits: Limits | None = None) -> None:
    """Validate field count caps, endpoint bounds, and count-field hard domains."""
    if type(shard_spec) is not ShardSpec:
        raise ValueError('ShardSpec required')
    lim = limits or Limits()
    if len(shard_spec.fields) > lim.max_fields_per_block:
        raise ValueError('shard exceeds max_fields_per_block')
    seen: set[str] = set()
    for field in shard_spec.fields:
        validate_id(field.name, lim, name='field name')
        if field.name in seen:
            raise ValueError(f'duplicate field name: {field.name}')
        seen.add(field.name)
        validate_interval(field.domain, lim)
        if field.name in _COUNT_FIELDS or field.name.endswith('_count'):
            if field.scale != Fraction(1):
                raise ValueError(f'count field {field.name} requires scale 1/1')
            if field.domain.lo < 0 or field.domain.hi > shard_spec.support:
                raise ValueError(
                    f'count field {field.name} domain {field.domain} exceeds shard support {shard_spec.support}'
                )


def validate_partition(
    shards: Sequence[ShardSpec],
    expected_members: Sequence[str],
    limits: Limits | None = None,
) -> int:
    """Verify shards form an exact disjoint partition of expected_members; return N."""
    lim = limits or Limits()
    if not isinstance(shards, (tuple, list)) or not shards:
        raise ValueError('shards must be nonempty')
    if len(shards) > lim.max_shards:
        raise ValueError('partition exceeds max_shards')
    if any(type(s) is not ShardSpec for s in shards):
        raise ValueError('all shards must be ShardSpec instances')
    if not isinstance(expected_members, (tuple, list, set, frozenset)) or not expected_members:
        raise ValueError('expected_members must be nonempty')
    expected_list = list(expected_members)
    for m in expected_list:
        validate_id(m, lim, name='member_id')
    expected_set = set(expected_list)
    if len(expected_set) != len(expected_list):
        raise ValueError('duplicate entry in expected_members')
    seen_shards: set[str] = set()
    assigned: set[str] = set()
    for shard in shards:
        validate_id(shard.shard_id, lim, name='shard_id')
        if shard.shard_id in seen_shards:
            raise ValueError(f'duplicate shard_id: {shard.shard_id}')
        seen_shards.add(shard.shard_id)
        validate_fields(shard, lim)
        for member in shard.members:
            validate_id(member, lim, name='member_id')
            if member not in expected_set:
                raise ValueError(f'unregistered member {member} in shard {shard.shard_id}')
            if member in assigned:
                raise ValueError(f'member {member} assigned to multiple shards')
            assigned.add(member)
    missing = expected_set - assigned
    if missing:
        raise ValueError(f'registered members missing from partition: {len(missing)}')
    return len(expected_set)


@dataclass(frozen=True)
class EvaluationContractV1:
    """Immutable registered-population contract bound by canonical contract_id."""

    tenant_id: str
    round_id: str
    generation: int
    baseline_digest: str
    model_digest: str
    dataset_manifest_digest: str
    evaluator_digest: str
    preprocessing_digest: str
    shards: tuple[ShardSpec, ...]
    expected_members: tuple[str, ...]
    constraints: tuple[Constraint, ...]
    failure_policy: str
    risk_horizon: str
    risk_budget: Fraction
    issued_at: int
    expires_at: int
    limits: Limits = Limits()
    protocol_version: str = PROTOCOL_VERSION
    trust_mode: str = 'research_fixture'

    def __post_init__(self) -> None:
        if self.protocol_version != PROTOCOL_VERSION:
            raise ValueError(f'unsupported protocol_version: {self.protocol_version}')
        if type(self.limits) is not Limits:
            raise ValueError('limits must be a Limits instance')
        for name in ('tenant_id', 'round_id', 'failure_policy', 'risk_horizon'):
            validate_id(getattr(self, name), self.limits, name=name)
        for name in (
            'baseline_digest', 'model_digest', 'dataset_manifest_digest',
            'evaluator_digest', 'preprocessing_digest',
        ):
            if not is_sha256_hex(getattr(self, name)):
                raise ValueError(f'{name} must be lowercase SHA-256 hex')
        for name in ('generation', 'issued_at', 'expires_at'):
            val = getattr(self, name)
            if type(val) is not int or val < 0:
                raise ValueError(f'{name} must be a nonnegative strict int')
        if self.issued_at >= self.expires_at:
            raise ValueError('issued_at must be strictly less than expires_at')
        if type(self.risk_budget) is not Fraction or not (Fraction(0) <= self.risk_budget < Fraction(1)):
            raise ValueError('risk_budget must be a Fraction in [0, 1)')
        if self.trust_mode not in ('research_fixture', 'authenticated'):
            raise ValueError('trust_mode must be research_fixture or authenticated')
        validate_partition(self.shards, self.expected_members, self.limits)
        sorted_shards = tuple(sorted(self.shards, key=lambda s: s.shard_id))
        sorted_members = tuple(sorted(self.expected_members))
        compiled = compile_constraints(self.constraints, sorted_shards, limits=self.limits)
        object.__setattr__(self, 'shards', sorted_shards)
        object.__setattr__(self, 'expected_members', sorted_members)
        object.__setattr__(self, 'constraints', compiled)

    @property
    def total_support(self) -> int:
        return len(self.expected_members)

    def is_expired(self, now: int) -> bool:
        if type(now) is not int:
            raise ValueError('now must be a strict int timestamp')
        return now >= self.expires_at

    def to_dict(self) -> dict[str, object]:
        return {
            'baseline_digest': self.baseline_digest,
            'constraints': [c.to_dict() for c in self.constraints],
            'dataset_manifest_digest': self.dataset_manifest_digest,
            'evaluator_digest': self.evaluator_digest,
            'expected_members': list(self.expected_members),
            'expires_at': self.expires_at,
            'failure_policy': self.failure_policy,
            'generation': self.generation,
            'issued_at': self.issued_at,
            'limits': self.limits.to_dict(),
            'model_digest': self.model_digest,
            'preprocessing_digest': self.preprocessing_digest,
            'protocol_version': self.protocol_version,
            'risk_budget': fraction_pair(self.risk_budget),
            'risk_horizon': self.risk_horizon,
            'round_id': self.round_id,
            'shards': [s.to_dict() for s in self.shards],
            'tenant_id': self.tenant_id,
            'trust_mode': self.trust_mode,
        }

    @classmethod
    def from_dict(cls, value: object) -> 'EvaluationContractV1':
        if type(value) is not dict:
            raise ValueError('contract must be an object')
        required = {
            'protocol_version', 'tenant_id', 'round_id', 'generation',
            'baseline_digest', 'model_digest', 'dataset_manifest_digest',
            'evaluator_digest', 'preprocessing_digest', 'shards',
            'expected_members', 'constraints', 'failure_policy',
            'risk_horizon', 'risk_budget', 'issued_at', 'expires_at',
            'limits', 'trust_mode',
        }
        if set(value) != required:
            raise ValueError('contract keys do not match EvaluationContractV1 schema')
        if (type(value['shards']) is not list
                or type(value['expected_members']) is not list
                or type(value['constraints']) is not list):
            raise ValueError('shards, expected_members, and constraints must be lists')
        return cls(
            protocol_version=value['protocol_version'],
            tenant_id=value['tenant_id'],
            round_id=value['round_id'],
            generation=value['generation'],
            baseline_digest=value['baseline_digest'],
            model_digest=value['model_digest'],
            dataset_manifest_digest=value['dataset_manifest_digest'],
            evaluator_digest=value['evaluator_digest'],
            preprocessing_digest=value['preprocessing_digest'],
            shards=tuple(ShardSpec.from_dict(s) for s in value['shards']),
            expected_members=tuple(value['expected_members']),
            constraints=tuple(Constraint.from_dict(c) for c in value['constraints']),
            failure_policy=value['failure_policy'],
            risk_horizon=value['risk_horizon'],
            risk_budget=parse_fraction(value['risk_budget']),
            issued_at=value['issued_at'],
            expires_at=value['expires_at'],
            limits=Limits.from_dict(value['limits']),
            trust_mode=value['trust_mode'],
        )

    @property
    def contract_id(self) -> str:
        return digest(f'{PROTOCOL_VERSION}:contract', canonical_bytes(self.to_dict()))


def from_legacy(
    legacy_contract: DecisionContract,
    registered_manifest: Mapping[str, Sequence[str]],
    fields_by_shard: Mapping[str, Sequence[FieldSpec]],
    constraints: Sequence[Constraint],
    *,
    baseline_digest: str,
    evaluator_digest: str,
    failure_policy: str = 'none',
    risk_horizon: str = 'default',
    risk_budget: Fraction = Fraction(0),
    issued_at: int = 0,
    expires_at: int | None = None,
    generation: int | None = None,
    limits: Limits | None = None,
    trust_mode: str = 'research_fixture',
) -> EvaluationContractV1:
    """Adapt a registered-population legacy DecisionContract without upgrading trust."""
    if type(legacy_contract) is not DecisionContract:
        raise ValueError('DecisionContract required')
    if legacy_contract.population != 'registered':
        raise ValueError('legacy adapter requires population="registered"')
    if not isinstance(registered_manifest, Mapping) or not isinstance(fields_by_shard, Mapping):
        raise ValueError('registered_manifest and fields_by_shard must be mappings')
    expected_by_shard = {c.node_id: c.support for c in legacy_contract.expected_support}
    if set(registered_manifest) != set(expected_by_shard):
        raise ValueError('registered_manifest shard IDs do not match legacy expected_support')
    if set(fields_by_shard) != set(expected_by_shard):
        raise ValueError('fields_by_shard keys do not match legacy expected_support')
    shards = []
    all_members: list[str] = []
    for shard_id in sorted(expected_by_shard):
        members = tuple(registered_manifest[shard_id])
        if len(members) != expected_by_shard[shard_id]:
            raise ValueError(
                f'shard {shard_id} manifest support {len(members)} != legacy support {expected_by_shard[shard_id]}'
            )
        shards.append(ShardSpec(shard_id, members, tuple(fields_by_shard[shard_id])))
        all_members.extend(members)
    if len(all_members) != legacy_contract.expected_total:
        raise ValueError('manifest total support does not match legacy expected_total')
    exp = int(legacy_contract.deadline) if expires_at is None else expires_at
    if type(exp) is not int or exp > legacy_contract.deadline:
        raise ValueError('expires_at must be an int <= legacy deadline')
    gen = legacy_contract.coordinator_epoch if generation is None else generation
    return EvaluationContractV1(
        tenant_id=legacy_contract.tenant_id,
        round_id=legacy_contract.round_id,
        generation=gen,
        baseline_digest=baseline_digest,
        model_digest=legacy_contract.model_digest,
        dataset_manifest_digest=legacy_contract.dataset_manifest_digest,
        evaluator_digest=evaluator_digest,
        preprocessing_digest=legacy_contract.preprocessing_digest,
        shards=tuple(shards),
        expected_members=tuple(all_members),
        constraints=tuple(constraints),
        failure_policy=failure_policy,
        risk_horizon=risk_horizon,
        risk_budget=risk_budget,
        issued_at=issued_at,
        expires_at=exp,
        limits=limits or Limits(),
        trust_mode=trust_mode,
    )
