import unittest
import hashlib
import json
from pathlib import Path
import tempfile
import shutil
import uuid

from eqee.study_cases import boundary_cases, original_example_oracle, run_boundary_trial, summarize_trials
from eqee.locality import DecisionRule


class StudyOracleTests(unittest.TestCase):
    def test_corpus_has_both_truth_classes_for_each_comparator(self):
        for comparator in ('le', 'ge'):
            self.assertEqual({c.reference for c in boundary_cases() if c.comparator == comparator},
                             {'accept', 'reject'})

    def test_hand_computed_original_example_truth_and_equality(self):
        for comparator in ('le', 'ge'):
            self.assertEqual(original_example_oracle(((0.25, 0.75),), comparator, 0.5), 'accept')
            self.assertEqual(DecisionRule('mean_loss', comparator, 0.5).evaluate(0.5), 'accept')
        self.assertEqual(original_example_oracle(((0.25, 0.75),), 'le', 0.25), 'reject')
        self.assertEqual(original_example_oracle(((0.25, 0.75),), 'ge', 0.75), 'reject')
        self.assertEqual(original_example_oracle(((0.0, 5e-324),), 'le', 0.0), 'reject')

    def test_controller_full_precision_matches_original_examples(self):
        for case in boundary_cases():
            row = run_boundary_trial(case, mode='f64')
            if case.region == 'equality':
                # Controller explicitly reserves arithmetic rounding error.
                self.assertEqual(row['decision'], 'abstain')
                self.assertEqual(row['reference_decision'], 'accept')
            else:
                self.assertEqual(row['decision'], row['reference_decision'], row['case_id'])
            self.assertEqual(row['coverage'], 1.0)
            self.assertGreater(row['total_bytes'], 0)

    def test_controller_codec_neighborhoods_abstain_and_resolve(self):
        rows = [run_boundary_trial(case, mode='f16') for case in boundary_cases()]
        near = [row for row in rows if row['region'] == 'inside_codec_error']
        self.assertTrue(near)
        self.assertEqual(sum(row['decision'] == 'abstain' for row in near), 2)
        for row in near:
            self.assertLess(abs(row['threshold'] - (0.5 + 2**-13)), row['metric_error_bound'])
        for row in rows:
            if row['region'] == 'outside_codec_error':
                self.assertEqual(row['decision'], row['reference_decision'])
            self.assertEqual(row['false_acceptance'] + row['false_rejection'], 0)

    def test_insufficient_budget_forces_abstention_and_bounds_spend(self):
        row = run_boundary_trial(boundary_cases()[0], budget_bytes=1)
        self.assertEqual(row['decision'], 'abstain')
        self.assertEqual(row['reason'], 'budget')
        self.assertLessEqual(row['total_bytes'], 1)
        self.assertEqual(row['coverage'], 0)

    def test_summary_keeps_error_categories_and_denominators(self):
        rows = [run_boundary_trial(case, mode='f64') for case in boundary_cases()]
        summary = summarize_trials(rows)
        self.assertEqual(summary['trials'], len(rows))
        self.assertGreater(summary['acceptable_cases'], 0)
        self.assertGreater(summary['unacceptable_cases'], 0)
        self.assertEqual(summary['decision_coverage'], 8 / 12)
        self.assertEqual(summary['false_acceptance'], 0)
        self.assertEqual(summary['false_rejection'], 0)
        self.assertEqual(summary['total_bytes'], sum(r['total_bytes'] for r in rows))

    def test_error_categories_are_not_combined_or_dropped(self):
        template = run_boundary_trial(boundary_cases()[0], budget_bytes=1)
        rows = [dict(template, reference_decision='reject', decision='accept',
                     false_acceptance=1, false_rejection=0, abstained=0),
                dict(template, reference_decision='accept', decision='reject',
                     false_acceptance=0, false_rejection=1, abstained=0),
                dict(template, reference_decision='accept', decision='abstain',
                     false_acceptance=0, false_rejection=0, abstained=1)]
        summary = summarize_trials(rows)
        self.assertEqual(summary['false_acceptance'], 1)
        self.assertEqual(summary['false_rejection'], 1)
        self.assertEqual(summary['abstained'], 1)
        self.assertEqual(summary['false_acceptance_rate'], 1.0)
        self.assertEqual(summary['false_rejection_rate'], 0.5)

    def test_evidence_hashes_and_refusal_to_overwrite(self):
        from experiments.decision_oracle_study import write_study
        # Default mkdir permissions also work in Windows restricted-token runs,
        # where Python's mode-0700 TemporaryDirectory can deny its creator.
        directory = Path(tempfile.gettempdir()) / ('eqee-oracle-' + uuid.uuid4().hex)
        directory.mkdir()
        try:
            output = directory / 'new-evidence'
            write_study(output)
            manifest = json.loads((output / 'manifest.json').read_text())
            for name, expected in manifest['artifact_sha256'].items():
                self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), expected)
            for name, expected in manifest['source_sha256'].items():
                self.assertEqual(hashlib.sha256((output / 'source_snapshot' / name).read_bytes()).hexdigest(), expected)
            with self.assertRaises(FileExistsError):
                write_study(output)
        finally:
            shutil.rmtree(directory)


if __name__ == '__main__':
    unittest.main()
