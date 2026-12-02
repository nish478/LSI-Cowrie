import json
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from lsi_cowrie.auditor import COMMANDS, CONTRACTS
from lsi_cowrie.audit_runner import (AuditTarget, run_target, run_comparison,
                                      sanitize_audit, store_audit, write_report)
from lsi_cowrie.siem.storage import SIEMStore
from lsi_cowrie.siem.dashboard import research_view


class FakeAuditor:
    calls = []

    def __init__(self, **options):
        self.options = options
        self.calls.append(options['port'])

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def run(self, *, samples, interval):
        self.samples, self.interval = samples, interval
        failing = self.options['port'] == 2222
        contracts = {code: {'verdict': 'FAIL' if failing and code == 'C3' else 'PASS',
                            'checks': [{'verdict': 'FAIL' if failing and code == 'C3' else 'PASS',
                                        'reason': 'free -m and meminfo disagree beyond 1 MiB per field'
                                        if failing and code == 'C3' else 'Observed commands agree',
                                        'sample': i} for i in range(samples)]}
                     for code in CONTRACTS}
        samples_data = [{'index': i, 'commands': {command: {'stdout': '192.168.56.10 password=hunter2',
                          'stderr': '', 'exit_status': 0} for command in COMMANDS}} for i in range(samples)]
        return {'overall': 'FAIL' if failing else 'PASS', 'contracts': contracts, 'samples': samples_data}


class FailingAuditor:
    def __init__(self, **kwargs):
        raise ConnectionError('password=must-not-leak 192.168.56.10')


class TestAuditRunner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.hostkeys = Path(self.tmp.name) / 'verified_known_hosts'
        self.hostkeys.write_text('verified offline for test')
        self.stock = AuditTarget('stock', '127.0.0.1', 2222, 'root', str(self.hostkeys),
                                 'Cowrie-3.1.8', password='test-only-password', image_revision='stock-revision')
        self.lsi = AuditTarget('lsi', '127.0.0.1', 2224, 'root', str(self.hostkeys),
                               'Cowrie-3.1.8', password='test-only-password', image_revision='lsi-revision')

    def test_requires_explicit_local_authorized_target(self):
        with self.assertRaises(ValueError):
            AuditTarget('stock', '192.168.56.101', 22, 'root', str(self.hostkeys), 'Cowrie-3.1.8', password='x')
        with self.assertRaises(ValueError):
            AuditTarget('stock', '127.0.0.1', 22, 'root', 'missing', 'Cowrie-3.1.8', password='x')
        with self.assertRaises(ValueError):
            AuditTarget('stock', '127.0.0.1', 22, 'root', str(self.hostkeys), 'unverified', password='x')
        with self.assertRaises(ValueError):
            AuditTarget('stock', '127.0.0.1', 22, 'root', str(self.hostkeys), 'Cowrie-3.1.8',
                        password='x', key_filename='key')

    def test_connection_failure_is_inconclusive_without_secret(self):
        report = run_target(self.stock, auditor_factory=FailingAuditor)
        self.assertEqual(report['measurement_status'], 'connection_failed')
        self.assertEqual(report['overall'], 'INCONCLUSIVE')
        self.assertEqual({item['verdict'] for item in report['contracts'].values()}, {'INCONCLUSIVE'})
        self.assertNotIn('must-not-leak', json.dumps(report))
        self.assertNotIn('192.168.56.10', json.dumps(report))

    def test_real_runner_preflight_connection_failure_is_bounded(self):
        with patch('lsi_cowrie.audit_runner.ParamikoTransport.connect',
                   side_effect=ConnectionError('private host 192.168.56.10')):
            report = run_target(self.stock, samples=2, timeout=1)
        self.assertEqual(report['measurement_status'], 'connection_failed')
        self.assertEqual(report['sample_count'], 0)
        self.assertEqual(report['configuration']['timeout_seconds'], 1)
        self.assertNotIn('192.168.56.10', json.dumps(report))

    def test_sanitized_failure_evidence_and_ssh_criteria(self):
        report = run_target(self.stock, samples=2, interval=1, auditor_factory=FakeAuditor)
        self.assertEqual(report['measurement_status'], 'injected_test')
        self.assertEqual(report['contracts']['C3']['verdict'], 'FAIL')
        evidence = report['contracts']['C3']['checks'][0]['conflicting_observations']
        self.assertEqual({item['command'] for item in evidence}, {'free -m', 'cat /proc/meminfo'})
        self.assertEqual(len(evidence[0]['stdout_sha256']), 64)
        rendered = json.dumps(report)
        for secret in ('hunter2', 'test-only-password', '192.168.56.10', 'root'):
            self.assertNotIn(secret, rendered)
        path = Path(self.tmp.name) / 'sanitized.json'
        write_report(path, report)
        self.assertEqual(json.loads(path.read_text())['overall'], 'FAIL')
        self.assertNotIn('hunter2', path.read_text())

    def test_unsupported_command_evidence_stays_inconclusive(self):
        raw = FakeAuditor(host='127.0.0.1', port=2224).run(samples=2, interval=1)
        raw['contracts']['C1'] = {'verdict': 'INCONCLUSIVE', 'checks': [{'verdict': 'INCONCLUSIVE',
             'reason': 'required command failed, timed out, or was unavailable', 'sample': 0}]}
        raw['samples'][0]['commands']['uname -a'] = {'stdout': '', 'stderr': 'unsupported',
                                                     'exit_status': 127, 'error': None}
        report = sanitize_audit(raw, self.lsi, audited_at='2026-12-02T00:00:00Z', elapsed_seconds=1)
        self.assertEqual(report['contracts']['C1']['verdict'], 'INCONCLUSIVE')
        command = next(item for item in report['contracts']['C1']['checks'][0]['observed_commands'] if item == 'uname -a')
        self.assertEqual(command, 'uname -a')
        self.assertNotIn('unsupported', json.dumps(report))

    def test_reason_redacts_private_addresses_and_secret_markers(self):
        raw = FakeAuditor(host='127.0.0.1', port=2222).run(samples=2, interval=1)
        raw['contracts']['C3']['checks'][0]['reason'] = 'Mismatch at 10.0.0.5'
        raw['contracts']['C3']['checks'][1]['reason'] = 'password=hidden'
        report = sanitize_audit(raw, self.stock, audited_at='2026-12-02T00:00:00Z', elapsed_seconds=1)
        rendered = json.dumps(report)
        self.assertNotIn('10.0.0.5', rendered)
        self.assertNotIn('hidden', rendered)
        self.assertIn('[address]', rendered)

    def test_comparison_rotates_order_and_counts_are_measured(self):
        FakeAuditor.calls = []
        report = run_comparison(self.stock, self.lsi, trials=2, auditor_factory=FakeAuditor)
        self.assertEqual(report['experiment'], 'injected_test')
        self.assertEqual(FakeAuditor.calls, [2222, 2224, 2224, 2222])
        self.assertEqual(report['counts']['stock'], {'PASS': 10, 'FAIL': 2, 'INCONCLUSIVE': 0})
        self.assertEqual(report['counts']['lsi'], {'PASS': 12, 'FAIL': 0, 'INCONCLUSIVE': 0})
        self.assertEqual(len({run['comparison_id'] for run in report['runs']}), 1)
        with self.assertRaises(ValueError):
            run_comparison(self.stock, self.stock, auditor_factory=FakeAuditor)

    def test_siem_history_and_quality_category(self):
        report = run_comparison(self.stock, self.lsi, auditor_factory=FakeAuditor)
        store = SIEMStore(Path(self.tmp.name) / 'siem.sqlite3')
        for run in report['runs']:
            self.assertTrue(store_audit(store, run))
            self.assertFalse(store_audit(store, run))
        research = research_view(store)
        self.assertEqual(len(research['audits']), 2)
        self.assertEqual(len(research['comparisons']), 1)
        quality = store.query_alerts(category='honeypot_quality')
        self.assertEqual(len(quality), 1)
        self.assertEqual(quality[0]['source_subsystem'], 'independent_auditor')
        self.assertTrue(quality[0]['synthetic'])
        self.assertNotIn('hunter2', store.path.read_bytes().decode('latin1'))

    def test_rejects_repository_report_path_and_unbounded_options(self):
        repo = Path(__file__).resolve().parents[1]
        with self.assertRaises(ValueError):
            write_report(repo / 'audit.json', {'overall': 'PASS'})
        with self.assertRaises(ValueError):
            run_target(self.lsi, samples=100, auditor_factory=FakeAuditor)
        with self.assertRaises(ValueError):
            run_target(self.lsi, timeout=999, auditor_factory=FakeAuditor)

    def test_migrates_existing_v2_audit_history_without_loss(self):
        path = Path(self.tmp.name) / 'legacy.sqlite3'
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.executescript('''CREATE TABLE audit_results (
                audit_id TEXT PRIMARY KEY, ingested_at TEXT NOT NULL, overall TEXT NOT NULL,
                contracts_json TEXT NOT NULL, synthetic INTEGER NOT NULL DEFAULT 0);
                INSERT INTO audit_results VALUES ('old','2026-11-28T00:00:00Z','PASS','{"C1":"PASS"}',0);
                PRAGMA user_version=2;''')
        store = SIEMStore(path)
        history = store.audits()
        self.assertEqual(history[0]['audit_id'], 'old')
        self.assertEqual(history[0]['target_category'], 'unspecified')
        with closing(sqlite3.connect(path)) as conn, conn:
            self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 3)


if __name__ == '__main__':
    unittest.main()
