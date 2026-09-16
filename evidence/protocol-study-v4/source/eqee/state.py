"""Validated sufficient statistics for federated model evaluation."""

from dataclasses import dataclass
import math
from typing import Iterable


def _count(value: object, name: str, *, positive: bool = False) -> int:
    lower = 1 if positive else 0
    if type(value) is not int or value < lower:
        qualifier = "positive" if positive else "nonnegative"
        raise ValueError(f"{name} must be a {qualifier} integer")
    return value


def _finite(value: object, name: str, *, minimum: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric")
    try:
        result = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f"{name} must be finite and >= {minimum}") from exc
    if not math.isfinite(result) or result < minimum:
        raise ValueError(f"{name} must be finite and >= {minimum}")
    return result


def _counts(values: Iterable[object], name: str) -> tuple[int, ...]:
    result = tuple(_count(value, name) for value in values)
    if not result:
        raise ValueError(f"{name} must not be empty")
    return result


@dataclass(frozen=True)
class EvaluationState:
    """Exact counts plus additive floating-point sufficient statistics.

    Confusion-matrix rows represent ground-truth classes. Calibration
    confidence sums and correct counts are additive within their bins.
    """

    schema_version: int
    loss_sum: float
    sample_count: int
    correct_count: int
    confusion_matrix: tuple[tuple[int, ...], ...]
    class_support: tuple[int, ...]
    calibration_count: tuple[int, ...]
    calibration_confidence_sum: tuple[float, ...]
    calibration_correct_count: tuple[int, ...]
    brier_sum: float

    def __post_init__(self) -> None:
        if self.schema_version != 1 or type(self.schema_version) is not int:
            raise ValueError("unsupported evaluation-state schema")

        sample_count = _count(self.sample_count, "sample_count", positive=True)
        correct_count = _count(self.correct_count, "correct_count")
        if correct_count > sample_count:
            raise ValueError("correct_count exceeds sample_count")

        loss_sum = _finite(self.loss_sum, "loss_sum")
        brier_sum = _finite(self.brier_sum, "brier_sum")
        if brier_sum > 2 * sample_count:
            raise ValueError("brier_sum exceeds the multiclass Brier bound")

        matrix = tuple(tuple(row) for row in self.confusion_matrix)
        if not matrix or any(len(row) != len(matrix) for row in matrix):
            raise ValueError("confusion_matrix must be nonempty and square")
        normalized_matrix = tuple(
            tuple(_count(value, "confusion_matrix entry") for value in row)
            for row in matrix
        )
        support = _counts(self.class_support, "class_support")
        if len(support) != len(normalized_matrix):
            raise ValueError("class_support dimension does not match confusion_matrix")
        if tuple(sum(row) for row in normalized_matrix) != support:
            raise ValueError("class_support must equal confusion-matrix row sums")
        if sum(support) != sample_count:
            raise ValueError("confusion-matrix support must equal sample_count")
        if sum(normalized_matrix[index][index] for index in range(len(matrix))) != correct_count:
            raise ValueError("confusion-matrix diagonal must equal correct_count")

        calibration_count = _counts(self.calibration_count, "calibration_count")
        calibration_confidence = tuple(
            _finite(value, "calibration_confidence_sum")
            for value in self.calibration_confidence_sum
        )
        calibration_correct = _counts(
            self.calibration_correct_count, "calibration_correct_count"
        )
        if not (
            len(calibration_count)
            == len(calibration_confidence)
            == len(calibration_correct)
        ):
            raise ValueError("calibration arrays must have equal lengths")
        if sum(calibration_count) != sample_count:
            raise ValueError("calibration counts must equal sample_count")
        for count, confidence, correct in zip(
            calibration_count, calibration_confidence, calibration_correct
        ):
            if confidence > count:
                raise ValueError("calibration confidence sum exceeds bin count")
            if correct > count:
                raise ValueError("calibration correct count exceeds bin count")
        if sum(calibration_correct) != correct_count:
            raise ValueError("calibration correct counts must equal correct_count")

        object.__setattr__(self, "loss_sum", loss_sum)
        object.__setattr__(self, "brier_sum", brier_sum)
        object.__setattr__(self, "confusion_matrix", normalized_matrix)
        object.__setattr__(self, "class_support", support)
        object.__setattr__(self, "calibration_count", calibration_count)
        object.__setattr__(self, "calibration_confidence_sum", calibration_confidence)
        object.__setattr__(self, "calibration_correct_count", calibration_correct)

    @property
    def mean_loss(self) -> float:
        return self.loss_sum / self.sample_count

    @property
    def accuracy(self) -> float:
        return self.correct_count / self.sample_count

    @property
    def brier_score(self) -> float:
        return self.brier_sum / self.sample_count

    @property
    def expected_calibration_error(self) -> float:
        error = 0.0
        for count, confidence, correct in zip(
            self.calibration_count,
            self.calibration_confidence_sum,
            self.calibration_correct_count,
        ):
            if count:
                error += abs(correct / count - confidence / count) * count
        return error / self.sample_count


@dataclass(frozen=True)
class AggregateReport:
    state: EvaluationState
    expected_total_support: int
    excluded_support: int

    @property
    def coverage(self) -> float:
        return self.state.sample_count / self.expected_total_support


def aggregate_states(
    states: Iterable[EvaluationState], *, expected_total_support: int | None = None
) -> AggregateReport:
    """Combine additive state without averaging client-level percentages."""

    items = tuple(states)
    if not items:
        raise ValueError("at least one evaluation state is required")
    if any(type(item) is not EvaluationState for item in items):
        raise ValueError("all inputs must be EvaluationState instances")
    dimensions = {
        (len(item.confusion_matrix), len(item.calibration_count)) for item in items
    }
    if len(dimensions) != 1:
        raise ValueError("state dimensions must match")

    classes, bins = next(iter(dimensions))
    sample_count = sum(item.sample_count for item in items)
    if expected_total_support is None:
        expected_total_support = sample_count
    expected_total_support = _count(
        expected_total_support, "expected_total_support", positive=True
    )
    if expected_total_support < sample_count:
        raise ValueError("expected_total_support is below admitted support")

    state = EvaluationState(
        schema_version=1,
        loss_sum=math.fsum(item.loss_sum for item in items),
        sample_count=sample_count,
        correct_count=sum(item.correct_count for item in items),
        confusion_matrix=tuple(
            tuple(sum(item.confusion_matrix[row][column] for item in items)
                  for column in range(classes))
            for row in range(classes)
        ),
        class_support=tuple(
            sum(item.class_support[index] for item in items)
            for index in range(classes)
        ),
        calibration_count=tuple(
            sum(item.calibration_count[index] for item in items)
            for index in range(bins)
        ),
        calibration_confidence_sum=tuple(
            math.fsum(item.calibration_confidence_sum[index] for item in items)
            for index in range(bins)
        ),
        calibration_correct_count=tuple(
            sum(item.calibration_correct_count[index] for item in items)
            for index in range(bins)
        ),
        brier_sum=math.fsum(item.brier_sum for item in items),
    )
    return AggregateReport(
        state=state,
        expected_total_support=expected_total_support,
        excluded_support=expected_total_support - sample_count,
    )
