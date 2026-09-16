import unittest

from eqee.aggregation import AggregateReport, aggregate_reports


def report(node, value, *, support=10, ci=0.2, history=1.0,
           evidence=1.0, group="a"):
    return AggregateReport(
        node=node,
        value=value,
        support=support,
        ci_width=ci,
        history_score=history,
        evidence_score=evidence,
        group=group,
    )


class AggregationBaselineTests(unittest.TestCase):
    def test_q0_to_q5_match_hand_calculated_values(self):
        reports = (
            report("a", 0.2, support=10, ci=0.5, history=1, evidence=1, group="x"),
            report("b", 0.8, support=30, ci=0.25, history=2, evidence=3, group="y"),
            report("c", 0.5, support=20, ci=1.0, history=1, evidence=2, group="x"),
        )
        expected = {
            "Q0": 0.5,
            "Q1": (0.2 * 10 + 0.8 * 30 + 0.5 * 20) / 60,
            "Q2": (0.2 * 2 + 0.8 * 4 + 0.5) / 7,
            "Q3": 0.5,
            "Q4": (0.2 + 0.8 * 2 + 0.5) / 4,
            "Q5": (0.2 + 0.8 * 3 + 0.5 * 2) / 6,
        }
        for strategy, value in expected.items():
            with self.subTest(strategy=strategy):
                result = aggregate_reports(
                    reports,
                    strategy=strategy,
                    expected_support=60,
                    minimum_coverage=1.0,
                    influence_cap=1.0,
                    trim_fraction=1 / 3,
                    minimum_groups=1,
                )
                self.assertEqual(result.status, "ok")
                self.assertAlmostEqual(result.value, value)

    def test_low_evidence_majority_is_downweighted_by_q5(self):
        reports = tuple(
            report(f"bad-{index}", 0.0, evidence=0.05, group=f"b{index}")
            for index in range(3)
        ) + (
            report("good-0", 1.0, evidence=1.0, group="g0"),
            report("good-1", 1.0, evidence=1.0, group="g1"),
        )
        equal = aggregate_reports(
            reports, strategy="Q0", expected_support=50,
            influence_cap=1.0,
        )
        evidence = aggregate_reports(
            reports, strategy="Q5", expected_support=50,
            influence_cap=0.5,
        )
        self.assertAlmostEqual(equal.value, 0.4)
        self.assertGreater(evidence.value, 0.9)

    def test_coverage_and_post_normalization_influence_fail_closed(self):
        reports = (
            report("large", 0.9, support=90, group="x"),
            report("small", 0.1, support=10, group="y"),
        )
        low_coverage = aggregate_reports(
            reports, strategy="Q0", expected_support=200,
            minimum_coverage=0.75, influence_cap=1.0,
        )
        self.assertEqual(low_coverage.status, "abstain")
        self.assertEqual(low_coverage.reason, "coverage")

        dominated = aggregate_reports(
            reports, strategy="Q1", expected_support=100,
            influence_cap=0.8,
        )
        self.assertEqual(dominated.status, "abstain")
        self.assertEqual(dominated.reason, "influence_cap")

    def test_requires_independent_groups(self):
        result = aggregate_reports(
            (report("a", 0.2), report("b", 0.8)),
            strategy="Q0",
            expected_support=20,
            influence_cap=1.0,
            minimum_groups=2,
        )
        self.assertEqual(result.status, "abstain")
        self.assertEqual(result.reason, "group_coverage")

    def test_huge_numeric_report_is_rejected(self):
        with self.assertRaises(ValueError):
            report("huge", 10 ** 1000)


if __name__ == "__main__":
    unittest.main()
