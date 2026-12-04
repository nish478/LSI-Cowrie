"""Synthetic fixture tests for the isolated, read-only comparison feature."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from lsi_cowrie.adapter import CowrieAdapter
from lsi_cowrie.auditor import COMMANDS
from lsi_cowrie.comparison_report import import_evidence, assess_evidence, make_comparison, render_html
from lsi_cowrie.evaluation import AdapterSSHSimulation
from lsi_cowrie.persona import load_persona
from lsi_cowrie.state_engine import VirtualMachine


ANCHOR = datetime(2026, 12, 4, 12, tzinfo=timezone.utc).timestamp()


def synthetic_capture(target):
    """Explicitly synthetic command captures, never presented as live SSH."""
    persona = load_persona(Path(__file__).resolve().parents[1] / 'config' / 'persona.json')
    clock = [100.0]
    vm = VirtualMachine.from_persona(persona, wall_now=ANCHOR, monotonic_fn=lambda: clock[0])
    vm.open_session('fixture', user='rppt', remote_host='192.0.2.10')
    transport = AdapterSSHSimulation(CowrieAdapter(vm), 'fixture')
    samples = []
    for index in range(2):
        commands = {}
        for command in COMMANDS:
            started = datetime.fromtimestamp(ANCHOR + clock[0], timezone.utc).isoformat()
            result = transport.execute(command, timeout=5)
            commands[command] = {'stdout': result.stdout, 'stderr': result.stderr,
                                 'exit_status': result.exit_status,
                                 'started_at_utc': started, 'ended_at_utc': started}
            clock[0] += .05
        samples.append({'index': index, 'commands': commands})
        clock[0] += 15
    return {'schema_version': 1, 'provenance': 'synthetic_fixture', 'target': target,
            'captured_at': '2026-12-04T12:00:00Z', 'software_version': 'Cowrie-3.1.8-fixture',
            'samples': samples}


class TestComparisonReport(unittest.TestCase):
    def setUp(self):
        self.stock = synthetic_capture('stock')
        self.lsi = synthetic_capture('lsi')

    def load(self, bundle, target):
        return import_evidence(json.dumps(bundle).encode(), expected_target=target)

    def test_import_and_complete_synthetic_contracts(self):
        stock = self.load(self.stock, 'stock')
        lsi = self.load(self.lsi, 'lsi')
        report = make_comparison(stock, lsi, generated_at='2026-12-04T13:00:00Z')
        self.assertEqual({v['verdict'] for v in report['stock']['contracts'].values()}, {'PASS'})
        self.assertEqual({v['verdict'] for v in report['lsi']['contracts'].values()}, {'PASS'})
        self.assertEqual(report['stock']['provenance'], 'synthetic_fixture')
        self.assertEqual(report['stock']['facts']['who_sessions'], 1)
        self.assertEqual(report['stock']['facts']['interactive_shells'], 1)
        self.assertGreater(report['stock']['facts']['uptime_change_seconds'], 0)
        self.assertIn('SHA-256', render_html(report))

    def test_missing_and_unsupported_are_never_pass(self):
        del self.stock['samples'][0]['commands']['ps aux']
        result = assess_evidence(self.load(self.stock, 'stock'))
        self.assertEqual(result['contracts']['C4']['verdict'], 'NOT TESTED')
        self.assertEqual(result['contracts']['C5']['verdict'], 'NOT TESTED')
        self.assertEqual(result['contracts']['C6']['verdict'], 'NOT TESTED')
        self.stock = synthetic_capture('stock')
        for sample in self.stock['samples']:
            sample['commands']['cat /proc/version']['exit_status'] = 127
            sample['commands']['cat /proc/version']['stderr'] = 'command not found'
        result = assess_evidence(self.load(self.stock, 'stock'))
        self.assertEqual(result['contracts']['C1']['verdict'], 'UNSUPPORTED')

    def test_observed_failure_is_not_hidden_by_missing_later_sample(self):
        self.stock['samples'][0]['commands']['cat /proc/uptime']['stdout'] = '1.00 1.00\n'
        del self.stock['samples'][1]['commands']['cat /proc/uptime']
        result = assess_evidence(self.load(self.stock, 'stock'))
        self.assertEqual(result['contracts']['C2']['verdict'], 'FAIL')

    def test_uptime_and_session_contradictions(self):
        self.stock['samples'][0]['commands']['cat /proc/uptime']['stdout'] = '1.00 1.00\n'
        report = make_comparison(self.load(self.stock, 'stock'), self.load(self.lsi, 'lsi'),
                                 generated_at='2026-12-04T13:00:00Z')
        self.assertEqual(report['stock']['contracts']['C2']['verdict'], 'FAIL')
        self.assertEqual(report['lsi']['contracts']['C2']['verdict'], 'PASS')
        self.stock = synthetic_capture('stock')
        self.stock['samples'][0]['commands']['who']['stdout'] = ''
        result = assess_evidence(self.load(self.stock, 'stock'))
        self.assertEqual(result['contracts']['C5']['verdict'], 'FAIL')

    def test_truncated_process_list_is_inconclusive_not_failure(self):
        self.stock['samples'][0]['commands']['ps aux']['stdout'] = 'USER PID\n'
        result = assess_evidence(self.load(self.stock, 'stock'))
        self.assertEqual(result['contracts']['C4']['verdict'], 'INCONCLUSIVE')

    def test_malformed_and_mislabelled_input(self):
        with self.assertRaises(ValueError):
            import_evidence(b'{')
        with self.assertRaises(ValueError):
            self.load(self.stock, 'lsi')
        with self.assertRaises(ValueError):
            import_evidence(b' ' * 1_048_577)
        self.stock['samples'][0]['commands']['hostname']['started_at_utc'] = 'not-a-time'
        with self.assertRaises(ValueError):
            self.load(self.stock, 'stock')
        self.stock = synthetic_capture('stock')
        self.stock['software_version'] = 'Cowrie-192.168.56.1'
        with self.assertRaises(ValueError):
            self.load(self.stock, 'stock')

    def test_html_is_deterministic_and_excludes_untrusted_output(self):
        self.stock['samples'][0]['commands']['who']['stdout'] = '<script>alert("password=hidden")</script> 192.168.56.1\n'
        self.stock['samples'][0]['commands']['ps aux']['stdout'] += 'root 999 0 0 0 0 ? S 12:00 0:00 --token private-key\n'
        self.stock['samples'][0]['commands']['date -u']['stdout'] = 'arbitrary-private-word\n'
        report = make_comparison(self.load(self.stock, 'stock'), self.load(self.lsi, 'lsi'),
                                 generated_at='2026-12-04T13:00:00Z')
        document = render_html(report)
        self.assertEqual(document, render_html(report))
        for forbidden in ('<script>alert', 'password=hidden', '192.168.56.1', 'private-key',
                          'arbitrary-private-word', 'rppt'):
            self.assertNotIn(forbidden, document)
        self.assertIn('WITHOUT LSI', document)
        self.assertIn('WITH LSI', document)

    def test_read_only_import_does_not_change_evidence_file(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'stock.json'
            payload = json.dumps(self.stock).encode()
            file.write_bytes(payload)
            self.assertEqual(import_evidence(file, expected_target='stock')['target'], 'stock')
            self.assertEqual(file.read_bytes(), payload)


if __name__ == '__main__':
    unittest.main()
