import unittest

from eqee.protocol_study import run_protocol_trial


class ProtocolStudyTests(unittest.TestCase):
    def test_genuinely_unacceptable_models_reject(self):
        for scenario in ('unacceptable', 'threshold_reject'):
            result = self.trial(scenario)
            self.assertEqual(result['reference_decision'], 'reject')
            self.assertEqual(result['decision'], 'reject')
            self.assertEqual(result['wrong'], 0)

    def trial(self, scenario='threshold', ablation=None, budget=100_000):
        return run_protocol_trial(seed=401, clients=10, budget_bytes=budget,
                                  scenario=scenario, ablation=ablation)

    def test_real_feedback_repairs_threshold_and_no_feedback_abstains(self):
        full = self.trial()
        disabled = self.trial(ablation='A4')
        self.assertEqual(full['decision'], 'accept')
        self.assertGreater(full['precision_actions'], 0)
        self.assertEqual(disabled['decision'], 'abstain')
        self.assertEqual(disabled['precision_actions'], 0)
        self.assertTrue(full['rollback_restored'])

    def test_witness_reexecution_corrects_actual_wrong_loss_computation(self):
        full = self.trial('runtime_fault')
        disabled = self.trial('runtime_fault', 'A2')
        self.assertEqual(full['decision'], 'accept')
        self.assertGreater(full['reevaluation_actions'], 0)
        self.assertEqual(disabled['decision'], 'reject')
        self.assertEqual(disabled['reevaluation_actions'], 0)
        self.assertEqual(full['source_state_hash'], disabled['source_state_hash'])
        self.assertEqual(full['fault_trace_hash'], disabled['fault_trace_hash'])

    def test_evidence_weights_affect_runtime_vote_not_population_estimand(self):
        full = self.trial('low_evidence_majority')
        disabled = self.trial('low_evidence_majority', 'A3')
        self.assertEqual(full['decision'], 'accept')
        self.assertEqual(disabled['decision'], 'abstain')
        self.assertEqual(full['metric_value'], 0.49)

    def test_locality_and_compensation_are_measured_from_executed_actions(self):
        full = self.trial('runtime_fault')
        broad = self.trial('runtime_fault', 'A5')
        irreversible = self.trial('runtime_fault', 'A6')
        self.assertGreater(broad['fields_recomputed'], full['fields_recomputed'])
        self.assertGreater(broad['recovery_bytes'], full['recovery_bytes'])
        self.assertTrue(full['rollback_restored'])
        self.assertFalse(irreversible['rollback_restored'])

    def test_entropy_toggle_changes_real_bytes_and_budget_is_hard(self):
        full = self.trial('healthy')
        raw = self.trial('healthy', 'A0')
        self.assertLess(full['total_bytes'], raw['total_bytes'])
        self.assertEqual(full['decision'], raw['decision'])
        for budget in (1, 1000, 7000):
            result = self.trial(budget=budget)
            self.assertLessEqual(result['total_bytes'], budget)
            self.assertEqual(result['total_bytes'], result['initial_bytes']+result['recovery_bytes'])


if __name__ == '__main__':
    unittest.main()
