"""A deterministic end-to-end reference round for installation checks."""

from dataclasses import asdict

from .config import ProjectConfig
from .evidence import Capsule, witness
from .pipeline import RoundController, Submission
from .recovery import digest
from .schema import payload_digest, state_to_payload
from .state import EvaluationState


def _reference_state(sample_count: int) -> EvaluationState:
    support0 = sample_count // 2
    support1 = sample_count - support0
    correct = round(0.7 * sample_count)
    correct0 = min(support0, correct // 2)
    correct1 = correct - correct0
    if correct1 > support1:
        correct1 = support1
        correct0 = correct - correct1
    return EvaluationState(
        schema_version=1,
        loss_sum=0.2 * sample_count,
        sample_count=sample_count,
        correct_count=correct,
        confusion_matrix=(
            (correct0, support0 - correct0),
            (support1 - correct1, correct1),
        ),
        class_support=(support0, support1),
        calibration_count=(support0, support1),
        calibration_confidence_sum=(0.3 * support0, 0.8 * support1),
        calibration_correct_count=(correct0, correct1),
        brier_sum=0.18 * sample_count,
    )


def run_reference_round(config: ProjectConfig):
    if type(config) is not ProjectConfig:
        raise ValueError("config must be a ProjectConfig")
    reference_witness = witness(config.witness_seed)
    model = digest("eqee-reference-model-v1")
    config_digest = digest(asdict(config))
    challenge = digest({"round": config.round_id, "seed": config.witness_seed})
    controller = RoundController(
        round_id=config.round_id,
        challenge=challenge,
        model=model,
        config=config_digest,
        reference_witness=reference_witness,
        decision_rule=config.decision_rule,
        minimum_coverage=config.minimum_coverage,
        max_payload_bytes=config.max_payload_bytes,
    )
    reports = []
    for index in range(config.client_count):
        state = _reference_state(config.samples_per_client)
        payload = state_to_payload(state)
        capsule = Capsule(
            node=f"node-{index}",
            round_id=config.round_id,
            seq=1,
            challenge=challenge,
            model=model,
            config=config_digest,
            timestamp=10.0,
            support=state.sample_count,
            quality=1.0,
            group=str(index % 2),
            witness=reference_witness,
            valid=True,
            payload_digest=payload_digest(payload),
        )
        reports.append(Submission(capsule, payload))
    return controller.evaluate(
        reports,
        now=10.0,
        expected_total_support=config.expected_total_support,
    )
