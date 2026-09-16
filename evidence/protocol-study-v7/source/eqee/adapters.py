"""Framework-neutral metric adapter and optional dependency diagnostics."""

from dataclasses import dataclass
import importlib.util
import math
from typing import Iterable

from .state import EvaluationState


def _as_finite(value, name: str, *, low: float | None = None,
               high: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric")
    try:
        result = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f"{name} must be finite") from exc
    if not math.isfinite(result) or (low is not None and result < low) \
            or (high is not None and result > high):
        raise ValueError(f"{name} is outside its finite range")
    return result


@dataclass(frozen=True)
class DependencyStatus:
    available: bool
    install_hint: str


def dependency_status() -> dict[str, DependencyStatus]:
    return {
        "flwr": DependencyStatus(
            importlib.util.find_spec("flwr") is not None,
            "pip install 'eqee[federated]'",
        ),
        "torch": DependencyStatus(
            importlib.util.find_spec("torch") is not None,
            "pip install 'eqee[federated]'",
        ),
    }


def state_from_predictions(
    labels: Iterable[int],
    probabilities: Iterable[Iterable[float]],
    losses: Iterable[float],
    *,
    calibration_bins: int = 15,
) -> EvaluationState:
    """Convert model outputs to mergeable sufficient statistics.

    Multiclass Brier score is the sum of squared class-probability errors per
    example, whose valid range is [0, 2].
    """
    labels = tuple(labels)
    probabilities = tuple(tuple(row) for row in probabilities)
    losses = tuple(losses)
    if not labels or len(labels) != len(probabilities) or len(labels) != len(losses):
        raise ValueError("labels, probabilities, and losses must have equal nonzero length")
    if type(calibration_bins) is not int or calibration_bins < 1:
        raise ValueError("calibration_bins must be positive")
    classes = len(probabilities[0])
    if classes < 2 or any(len(row) != classes for row in probabilities):
        raise ValueError("probability rows need one consistent class dimension")
    if any(type(label) is not int or not 0 <= label < classes for label in labels):
        raise ValueError("labels must be valid class indices")
    normalized_losses = tuple(_as_finite(loss, "loss", low=0.0) for loss in losses)
    for row in probabilities:
        normalized = tuple(_as_finite(value, "probability", low=0.0, high=1.0)
                           for value in row)
        if not math.isclose(math.fsum(normalized), 1.0, rel_tol=0.0, abs_tol=1e-6):
            raise ValueError("each probability row must sum to one")

    confusion = [[0 for _ in range(classes)] for _ in range(classes)]
    support = [0 for _ in range(classes)]
    bin_count = [0 for _ in range(calibration_bins)]
    bin_confidence = [0.0 for _ in range(calibration_bins)]
    bin_correct = [0 for _ in range(calibration_bins)]
    correct = 0
    brier = 0.0
    for label, row in zip(labels, probabilities):
        prediction = max(range(classes), key=lambda index: row[index])
        is_correct = int(prediction == label)
        correct += is_correct
        confusion[label][prediction] += 1
        support[label] += 1
        confidence = float(row[prediction])
        bin_index = min(calibration_bins - 1, int(confidence * calibration_bins))
        bin_count[bin_index] += 1
        bin_confidence[bin_index] += confidence
        bin_correct[bin_index] += is_correct
        brier += math.fsum(
            (float(probability) - (1.0 if index == label else 0.0)) ** 2
            for index, probability in enumerate(row)
        )
    return EvaluationState(
        schema_version=1,
        loss_sum=math.fsum(normalized_losses),
        sample_count=len(labels),
        correct_count=correct,
        confusion_matrix=tuple(tuple(row) for row in confusion),
        class_support=tuple(support),
        calibration_count=tuple(bin_count),
        calibration_confidence_sum=tuple(bin_confidence),
        calibration_correct_count=tuple(bin_correct),
        brier_sum=brier,
    )
