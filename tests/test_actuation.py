import unittest

from eqee.actuation import (
    RecoveryController,
    RecoverySignal,
    targeted_reevaluate,
)
from eqee.locality import DecisionRule, FailureLocalityGraph


def graph():
    return FailureLocalityGraph(
        1,
        {"loss_sum", "sample_count", "confusion_matrix"},
        {
            "loss_sum": {"mean_loss"},
            "sample_count": {"mean_loss", "accuracy"},
            "confusion_matrix": {"accuracy"},
            "mean_loss": {"deployment_gate"},
            "accuracy": {"deployment_gate"},
        },
    )


class RecoveryControllerTests(unittest.TestCase):
    def test_precision_then_targeted_reevaluation_with_hysteresis(self):
        controller = RecoveryController(
            graph(), action_budget=3, hysteresis_seconds=5,
            numeric_risk_threshold=0.5,
        )
        signal = RecoverySignal(
            node="n1", affected_outputs=("mean_loss",),
            numeric_risk=0.9, evidence_risk=0.1, now=10,
        )
        first = controller.decide(signal)
        self.assertEqual(first.kind, "A1")
        self.assertEqual(first.scope, ("loss_sum", "sample_count"))

        suppressed = controller.decide(signal)
        self.assertEqual(suppressed.kind, "A0")
        self.assertEqual(suppressed.reason, "hysteresis")

        second = controller.decide(RecoverySignal(
            node="n1", affected_outputs=("mean_loss",),
            numeric_risk=0.9, evidence_risk=0.1, now=16,
        ))
        self.assertEqual(second.kind, "A2")
        self.assertEqual(second.scope, first.scope)

    def test_evidence_checkpoint_quarantine_and_budget_paths(self):
        evidence = RecoveryController(graph(), action_budget=1)
        action = evidence.decide(RecoverySignal(
            node="n", affected_outputs=("accuracy",), numeric_risk=0.1,
            evidence_risk=0.9, now=1,
        ))
        self.assertEqual(action.kind, "A3")
        exhausted = evidence.decide(RecoverySignal(
            node="m", affected_outputs=("accuracy",), numeric_risk=0.9,
            evidence_risk=0.1, now=2,
        ))
        self.assertEqual(exhausted.kind, "A6")

        checkpoint = RecoveryController(graph())
        self.assertEqual(checkpoint.decide(RecoverySignal(
            node="n", affected_outputs=("deployment_gate",),
            numeric_risk=0.2, evidence_risk=0.2, now=1,
            systemic_fault=True, checkpoint_available=True,
        )).kind, "A4")

        quarantine = RecoveryController(graph())
        self.assertEqual(quarantine.decide(RecoverySignal(
            node="n", affected_outputs=("accuracy",),
            numeric_risk=0.2, evidence_risk=0.2, now=1,
            unresolved=True,
        )).kind, "A5")

    def test_targeted_reevaluation_restores_flip_without_unaffected_fields(self):
        calls = []

        def evaluator(scope):
            calls.append(scope)
            return 0.48

        outcome = targeted_reevaluate(
            graph(), ("mean_loss",), evaluator,
            DecisionRule("mean_loss", "le", 0.5),
        )
        self.assertEqual(outcome.decision, "accept")
        self.assertEqual(calls, [("loss_sum", "sample_count")])
        self.assertNotIn("confusion_matrix", outcome.scope)

    def test_invalid_signals_fail_closed(self):
        controller = RecoveryController(graph())
        with self.assertRaises(ValueError):
            controller.decide(RecoverySignal(
                node="", affected_outputs=("accuracy",),
                numeric_risk=0, evidence_risk=0, now=0,
            ))

    def test_huge_threshold_inputs_fail_closed(self):
        huge = 10 ** 1000
        with self.assertRaises(ValueError):
            RecoverySignal("n", ("accuracy",), huge, 0.0, 0.0)
        with self.assertRaises(ValueError):
            RecoveryController(graph(), numeric_risk_threshold=huge)


if __name__ == "__main__":
    unittest.main()
