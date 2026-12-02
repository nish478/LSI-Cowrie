"""Identical black-box workload, honest counterexamples and measured budgets."""
import ast
import inspect
import json
import tracemalloc
import unittest

from lsi_cowrie import (BaselineA, BaselineB, CommandResult, run_comparison,
                        comparison_report_json, format_comparison_report)
from lsi_cowrie import baseline_b
from lsi_cowrie.auditor import COMMANDS
from lsi_cowrie.evaluation import SharedStateSystem, comparison_regressions


class TestComparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_comparison(trials=3)

    def test_shared_state_fewer_failures_under_identical_session_schedule(self):
        report = self.report
        self.assertTrue(report['hypothesis_supported'])
        self.assertEqual(report['systems']['C']['contract_tallies'], dict(PASS=18, FAIL=0, INCONCLUSIVE=0))
        self.assertGreater(report['systems']['B']['contract_tallies']['FAIL'], 0)
        for key in 'AB':
            self.assertEqual(report['systems'][key]['events'], report['systems']['C']['events'])
        for audit in report['systems']['C']['audits']:
            self.assertEqual([len(s['commands']['who']['stdout'].splitlines()) for s in audit['samples']], [1, 2, 1])

    def test_same_diagnostics_and_rotating_order(self):
        self.assertEqual(self.report['execution_orders'], [list('ABC'), list('BCA'), list('CAB')])
        for system in self.report['systems'].values():
            self.assertEqual([r['command'] for r in system['commands']], list(COMMANDS) * 9)
            self.assertEqual([r['command'] for r in system['memory_commands']], list(COMMANDS) * 3)

    def test_tallies_and_rates_come_from_preserved_audits(self):
        for system in self.report['systems'].values():
            values = [c['verdict'] for a in system['audits'] for c in a['contracts'].values()]
            for verdict in ('PASS', 'FAIL', 'INCONCLUSIVE'):
                self.assertEqual(system['contract_tallies'][verdict], values.count(verdict))
            self.assertEqual(system['contradiction_rate'], values.count('FAIL') / len(values))
            self.assertEqual(system['pass_rate'], values.count('PASS') / len(values))

    def test_latency_cpu_memory_are_measured_and_within_declared_budgets(self):
        self.assertEqual(self.report['regression_count'], 0)
        for system in self.report['systems'].values():
            metrics = system['metrics']
            self.assertGreater(metrics['mean_latency_us'], 0)
            self.assertGreaterEqual(metrics['mean_cpu_us'], 0)
            self.assertGreater(metrics['max_peak_increment_bytes'], 0)
            self.assertAlmostEqual(metrics['mean_latency_us'],
                sum(r['latency_us'] for r in system['commands']) / len(system['commands']))
        self.assertFalse(tracemalloc.is_tracing())

    def test_zero_budgets_report_performance_regressions(self):
        regressions = comparison_regressions(self.report['systems'],
            dict(mean_latency_us=0., mean_cpu_us=0., max_peak_increment_bytes=0.))
        self.assertIn('mean_latency_us', [r['metric'] for r in regressions])
        self.assertIn('max_peak_increment_bytes', [r['metric'] for r in regressions])

    def test_c_counterexample_is_not_suppressed(self):
        report = run_comparison(trials=1, factories=dict(A=BaselineA, B=BaselineB, C=BaselineB))
        self.assertFalse(report['hypothesis_supported'])
        self.assertFalse(report['c_fewer_failures_than_b'])
        self.assertGreater(report['regression_count'], 0)
        self.assertEqual(report['systems']['B']['contract_tallies'], report['systems']['C']['contract_tallies'])

    def test_unavailable_evidence_remains_inconclusive(self):
        class Missing(SharedStateSystem):
            def execute(self, command, *, timeout):
                return CommandResult('', 'unavailable', 127)
        report = run_comparison(trials=1, factories=dict(A=BaselineA, B=BaselineB, C=Missing))
        self.assertEqual(report['systems']['C']['contract_tallies']['INCONCLUSIVE'], 6)
        self.assertFalse(report['hypothesis_supported'])
        self.assertEqual(report['regression_count'], 7)  # six audit contracts plus memory replay

    def test_frozen_mock_reports_sampling_failure_not_stock_claim(self):
        for audit in self.report['systems']['A']['audits']:
            self.assertEqual(audit['contracts']['C6']['verdict'], 'FAIL')
            self.assertEqual(audit['contracts']['C1']['verdict'], 'PASS')
        self.assertIn('not stock Cowrie', self.report['methodology'])

    def test_baseline_b_has_decoupled_updates_and_no_engine_imports(self):
        tree = ast.parse(inspect.getsource(baseline_b))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertNotIn(node.module, ('state_engine', 'renderers', 'adapter'))
        system = BaselineB()
        first = {c: system.execute(c, timeout=5).stdout for c in COMMANDS}
        system.advance(15)
        second = {c: system.execute(c, timeout=5).stdout for c in COMMANDS}
        for command in ('date -u', 'uptime', 'free -m'):
            self.assertNotEqual(first[command], second[command])
        for command in ('cat /proc/uptime', 'cat /proc/meminfo'):
            self.assertEqual(first[command], second[command])
        for audit in self.report['systems']['B']['audits']:
            for code in ('C2', 'C3', 'C4', 'C5', 'C6'):
                self.assertEqual(audit['contracts'][code]['verdict'], 'FAIL')

    def test_reports_serialize_with_raw_counterexamples(self):
        self.assertEqual(json.loads(comparison_report_json(self.report)), self.report)
        text = format_comparison_report(self.report)
        self.assertIn('Peak bytes', text)
        self.assertIn('C6', text)
        failed = self.report['systems']['B']['audits'][0]
        self.assertTrue(failed['contracts']['C2']['checks'][0]['reason'])
        self.assertIn('stdout', failed['samples'][0]['commands']['uptime'])

    def test_invalid_configuration_and_existing_tracing_are_rejected(self):
        for kwargs in (dict(trials=0), dict(interval=0), dict(interval=float('nan')),
                       dict(factories={}), dict(budgets={})):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                run_comparison(**kwargs)
        tracemalloc.start()
        try:
            with self.assertRaises(RuntimeError):
                run_comparison(trials=1)
            self.assertTrue(tracemalloc.is_tracing())
        finally:
            tracemalloc.stop()


if __name__ == '__main__':
    unittest.main()
