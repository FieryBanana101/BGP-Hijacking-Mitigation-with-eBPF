import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from experiments import benchmark as b


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.scenario = dict(name='attack', expected_attack_detected=True,
                             attack_type='sub_prefix_hijack', expected_target_prefix='10.100.1.0/24',
                             simulated_telemetry='test alert')
        self.decision = dict(attack_detected=True, attack_type='sub_prefix_hijack',
                             target_cidr='10.100.1.0/24', filter_mode=1)

    def test_exact_network_comparison(self):
        self.assertTrue(b.evaluate(self.decision, self.scenario)['target_correct'])
        self.decision['target_cidr'] = '10.100.1.0/25'
        self.assertFalse(b.evaluate(self.decision, self.scenario)['target_correct'])

    def test_string_boolean_rejected(self):
        self.decision['attack_detected'] = 'false'
        with self.assertRaises(ValueError):
            b.evaluate(self.decision, self.scenario)

    def test_error_not_counted_as_benign_success(self):
        rows = [dict(model='test', status='error', expected_detected=False, latency_s=1)]
        result = b.summarize(rows)[0]
        self.assertEqual(result['classification_accuracy'], 0)
        self.assertEqual(result['tn'], 0)
        self.assertIsNone(result['median_latency_s'])

    def test_cli_exports_and_restores_runner(self):
        original = b.runner.OLLAMA_MODEL
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'input.json'
            source.write_text(json.dumps([self.scenario]))
            argv = ['benchmark', '--models', 'a', 'b', '--repeats', '2', '--warmup', '0',
                    '--scenarios', str(source), '--output', str(root / 'out'), '--no-charts']
            with patch('sys.argv', argv), patch.object(b.runner, 'prompt_qwen_bgp_triage', return_value=self.decision), patch.object(b.runner, 'compile_and_attach') as attach:
                self.assertEqual(b.main(), 0)
                attach.assert_not_called()
            result_path = next((root / 'out').glob('*/results.json'))
            result = json.loads(result_path.read_text())
            self.assertEqual(len(result['trials']), 4)
            self.assertEqual(len(result['summary']), 2)
            self.assertTrue(result_path.with_name('trials.csv').exists())
            self.assertEqual(b.runner.OLLAMA_MODEL, original)


if __name__ == '__main__':
    unittest.main()
