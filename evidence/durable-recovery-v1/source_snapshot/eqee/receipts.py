"""Versioned JSON-ready decision receipts with finite-population provenance."""
from dataclasses import asdict, dataclass
from .contracts import DecisionContract, digest, finite, integer
from .uncertainty import DecisionEvidence


@dataclass(frozen=True)
class DecisionReceipt:
    contract_hash: str
    tenant_id: str
    round_id: str
    coordinator_epoch: int
    population: str
    decision: str
    reason: str
    evidence: DecisionEvidence
    model_digest: str
    dataset_manifest_digest: str
    preprocessing_digest: str
    schema_digest: str
    actual_bytes: int = 0
    cpu_seconds: float = 0.
    exclusions: tuple[str, ...] = ()
    schema_version: int = 1

    def __post_init__(self):
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError('unsupported receipt schema')
        for name in ('contract_hash','model_digest','dataset_manifest_digest','preprocessing_digest','schema_digest'):
            digest(getattr(self,name),name)
        integer(self.coordinator_epoch,'coordinator_epoch')
        integer(self.actual_bytes,'actual_bytes')
        object.__setattr__(self,'cpu_seconds',finite(self.cpu_seconds,'cpu_seconds'))
        if self.cpu_seconds < 0:
            raise ValueError('negative CPU usage')
        if self.population not in ('admitted','registered') or self.decision not in ('accept','reject','abstain'):
            raise ValueError('invalid population or decision')
        if not isinstance(self.evidence,DecisionEvidence) or (self.contract_hash,self.decision,self.reason,self.population)!=(self.evidence.contract_hash,self.evidence.decision,self.evidence.reason,self.evidence.population):
            raise ValueError('receipt conflicts with evidence')
        if not isinstance(self.exclusions,(tuple,list)) or any(type(e) is not str for e in self.exclusions):
            raise ValueError('invalid exclusions')
        object.__setattr__(self,'exclusions',tuple(self.exclusions))

    @classmethod
    def from_evidence(cls, contract: DecisionContract, evidence: DecisionEvidence, **usage):
        if evidence.contract_hash != contract.contract_hash or evidence.population != contract.population or evidence.expected_support != contract.expected_total:
            raise ValueError('evidence does not match contract population')
        return cls(contract_hash=contract.contract_hash, tenant_id=contract.tenant_id, round_id=contract.round_id,
                   coordinator_epoch=contract.coordinator_epoch, population=contract.population,
                   decision=evidence.decision, reason=evidence.reason, evidence=evidence,
                   model_digest=contract.model_digest, dataset_manifest_digest=contract.dataset_manifest_digest,
                   preprocessing_digest=contract.preprocessing_digest, schema_digest=contract.schema_digest, **usage)

    def to_dict(self):
        result=asdict(self)
        result['exclusions']=list(self.exclusions)
        return result

    @classmethod
    def from_dict(cls,value):
        try:
            data=dict(value)
            data['evidence']=DecisionEvidence.from_dict(data['evidence'])
            return cls(**data)
        except (TypeError,KeyError) as exc:
            raise ValueError('invalid receipt fields') from exc
