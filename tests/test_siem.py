import json
import ast
from contextlib import closing, redirect_stdout
import io
from datetime import datetime, timezone, timedelta
from pathlib import Path
import sqlite3
import tempfile
import unittest

from lsi_cowrie.bruteforce_detector import DetectionConfig
from lsi_cowrie.siem import SIEMCollector, SIEMStore
from lsi_cowrie.siem.normalize import normalize_record
from lsi_cowrie.siem.dashboard import overview_view, timeline_view, threat_view, research_view, session_view
from lsi_cowrie.siem.export import export_events
from lsi_cowrie.siem.fixture import main as fixture_main

KEY = b'fixture-key-material-that-is-at-least-32-bytes'
FIXTURE = Path(__file__).with_name('fixtures') / 'siem_synthetic.json'


class TestSIEM(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.log = root / 'events.jsonl'
        self.db = root / 'siem.sqlite3'
        self.store = SIEMStore(self.db)
        self.collector = SIEMCollector(self.log, self.store, key=KEY, synthetic=True)
        self.fixture = json.loads(FIXTURE.read_text(encoding='utf-8'))['events']

    def write(self, records):
        self.log.write_text(''.join(json.dumps(record) + '\n' for record in records), encoding='utf-8')

    def test_normalization_excludes_credentials_raw_ip_and_arbitrary_commands(self):
        record = dict(self.fixture[1], password='do-not-store', token='hidden')
        event = normalize_record(record, key=KEY, ingested_at='2026-12-02T00:00:00Z')
        self.assertNotIn('password', event)
        self.assertNotIn('username', event)
        self.assertNotIn('192.0.2.10', json.dumps(event))
        self.assertEqual(event['source_id'][:7], 'source-')
        unknown = dict(self.fixture[11], input='curl --token do-not-store')
        clean = normalize_record(unknown, key=KEY, ingested_at='2026-12-02T00:00:00Z')
        self.assertIsNone(clean['command'])
        self.assertEqual(clean['description'], 'Command observed; text omitted')

    def test_ingested_database_never_contains_auth_secret_or_raw_command(self):
        records = [dict(self.fixture[0]), dict(self.fixture[1], password='do-not-store'),
                   dict(self.fixture[11], input='curl --token hidden-value')]
        self.write(records)
        self.collector.collect_once()
        data = self.db.read_bytes()
        wal = Path(str(self.db) + '-wal')
        if wal.exists():
            data += wal.read_bytes()
        for forbidden in (b'do-not-store', b'hidden-value', b'192.0.2.10', b'fixture-user'):
            self.assertNotIn(forbidden, data)
        self.assertEqual(self.store.query_events(category='command')[0]['description'],
                         'Command observed; text omitted')

    def test_fixture_alerts_sessions_queries_and_restart(self):
        self.write(self.fixture)
        result = self.collector.collect_once()
        self.assertEqual(result['inserted'], 20)
        self.assertEqual(result['malformed'], 0)
        self.assertEqual(self.store.overview(self.log.resolve())['completed_sessions'], 1)
        self.assertEqual(self.store.overview(self.log.resolve())['authentication_failures'], 10)
        rules = {alert['rule_id'] for alert in self.store.query_alerts()}
        self.assertTrue({'LSI-SIEM-001', 'LSI-SIEM-002', 'LSI-SIEM-003', 'LSI-SIEM-004'} <= rules)
        self.assertTrue(all(alert['synthetic'] for alert in self.store.query_alerts()))
        session = self.store.sessions()[0]['session_id']
        self.assertEqual(len(session_view(self.store, session)['events']), 20)
        self.assertEqual(len(timeline_view(self.store, category='command')), 8)
        self.assertEqual(len(timeline_view(self.store, search='Diagnostic command')), 8)
        self.assertEqual(len(timeline_view(self.store, search='%')), 0)
        self.assertEqual(len(threat_view(self.store, category='inspection_pattern')), 2)
        self.assertEqual(overview_view(self.store, self.log.resolve())['dataset_label'], 'SYNTHETIC FIXTURE')
        self.assertEqual(overview_view(self.store, self.log.resolve())['collector_health'], 'healthy')
        self.assertIsNone(research_view(self.store, {'synthetic': False})['benchmark'])
        self.assertIsNotNone(research_view(self.store, {'synthetic': True, 'results': []})['benchmark'])
        restarted = SIEMCollector(self.log, SIEMStore(self.db), key=KEY, synthetic=True)
        self.assertEqual(restarted.collect_once()['inserted'], 0)
        self.assertEqual(self.store.overview()['total_events'], 20)
        wal = Path(str(self.db) + '-wal')
        all_bytes = self.db.read_bytes() + (wal.read_bytes() if wal.exists() else b'')
        self.assertNotIn(b'192.0.2.10', all_bytes)
        self.assertNotIn(b'do-not-store', all_bytes)

    def test_rotation_snapshot_extension_and_truncation(self):
        self.write(self.fixture[:2])
        self.assertEqual(self.collector.collect_once()['inserted'], 2)
        replaced = self.log.with_name('replacement')
        replaced.write_text(''.join(json.dumps(x) + '\n' for x in self.fixture[:3]), encoding='utf-8')
        replaced.replace(self.log)
        self.assertEqual(self.collector.collect_once()['inserted'], 1)
        self.write(self.fixture[3:5])
        self.assertEqual(self.collector.collect_once()['inserted'], 2)
        self.assertEqual(self.store.overview()['total_events'], 5)

    def test_bounded_batches_partial_malformed_and_duplicate(self):
        self.collector.batch_size = 2
        self.log.write_bytes(json.dumps(self.fixture[0]).encode() + b'\nnot-json\n' + json.dumps(self.fixture[1]).encode()[:10])
        result = self.collector.collect_once()
        self.assertEqual((result['lines'], result['inserted'], result['malformed']), (2, 1, 1))
        self.log.write_bytes(json.dumps(self.fixture[0]).encode() + b'\nnot-json\n' + json.dumps(self.fixture[1]).encode() + b'\n')
        self.assertEqual(self.collector.collect_once()['inserted'], 1)
        self.assertEqual(self.store.overview(self.log.resolve())['processing_errors'], 1)
        self.assertEqual(self.store.overview()['total_events'], 2)

    def test_oversized_line_is_skipped_with_bounded_memory(self):
        self.log.write_bytes(b'{"eventid":"x","padding":"' + b'X' * 20000 + b'"}\n' +
                             json.dumps(self.fixture[0]).encode() + b'\n')
        result = self.collector.collect_once()
        self.assertEqual(result['malformed'], 1)
        self.assertEqual(result['inserted'], 1)

    def test_missing_source_and_recovery(self):
        self.assertEqual(self.collector.collect_once()['state'], 'unavailable')
        self.write(self.fixture[:1])
        self.assertEqual(self.collector.collect_once()['inserted'], 1)
        self.assertGreaterEqual(self.store.overview(self.log.resolve())['processing_errors'], 1)

    def test_migration_retention_and_investigation(self):
        with closing(sqlite3.connect(self.db)) as conn, conn:
            self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 3)
            conn.execute('PRAGMA user_version=1')
            conn.execute('DROP INDEX idx_alerts_category')
        SIEMStore(self.db)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            self.assertEqual(conn.execute('PRAGMA user_version').fetchone()[0], 3)
            self.assertIsNotNone(conn.execute("SELECT name FROM sqlite_master WHERE name='idx_alerts_category'").fetchone())
        self.write(self.fixture)
        self.collector.collect_once()
        alert_id = self.store.query_alerts()[0]['alert_id']
        self.store.set_alert_status(alert_id, 'reviewing', 'review_started')
        self.assertEqual(self.store.query_alerts()[0]['status'], 'reviewing')
        with self.assertRaises(ValueError):
            self.store.set_alert_status(alert_id, 'closed', 'pasted secret text')
        self.store.prune(now=datetime(2027, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(self.store.overview()['total_events'], 0)

    def test_audit_quality_alert_has_no_raw_observations(self):
        self.write([])
        audit = Path(self.tmp.name) / 'audit.json'
        audit.write_text(json.dumps({'overall': 'FAIL', 'contracts': {
            key: {'verdict': 'FAIL' if key == 'C2' else 'PASS'} for key in ('C1','C2','C3','C4','C5','C6')},
            'raw_observations': 'never-store-audit-secret'}))
        collector = SIEMCollector(self.log, self.store, key=KEY, audit_path=audit)
        self.assertTrue(collector.collect_once()['audit_added'])
        self.assertFalse(collector.collect_once()['audit_added'])
        self.assertEqual(self.store.query_alerts()[0]['category'], 'honeypot_quality')
        self.assertEqual(self.store.query_alerts()[0]['rule_id'], 'LSI-SIEM-005')
        self.assertNotIn(b'never-store-audit-secret', self.db.read_bytes())

    def test_fixture_cli_and_streamlit_page_source(self):
        output = Path(self.tmp.name) / 'fixture.jsonl'
        with redirect_stdout(io.StringIO()):
            fixture_main(['--source', str(FIXTURE), '--output', str(output)])
        self.assertEqual(len(output.read_text(encoding='utf-8').splitlines()), 20)
        app_source = (Path(__file__).resolve().parents[1] / 'src' / 'lsi_cowrie' / 'siem_app.py').read_text(encoding='utf-8')
        ast.parse(app_source)
        for title in ('Decoy Observer', 'SIEM Overview', 'Event Explorer', 'Threat Detection',
                      'Session Investigation', 'Research Analytics', 'System Health'):
            self.assertIn(title, app_source)

    def test_export_mapping_is_allowlisted_and_pseudonymized(self):
        self.write(self.fixture[:2])
        self.collector.collect_once()
        output = Path(self.tmp.name) / 'export.jsonl'
        export_events(self.store, output, mapping={'event_id': 'id', 'source_id': 'source'})
        data = output.read_text()
        self.assertNotIn('192.0.2.10', data)
        self.assertEqual(set(json.loads(data.splitlines()[0])), {'id', 'source'})
        with self.assertRaises(ValueError):
            export_events(self.store, output, mapping={'password': 'secret'})

    def test_sliding_boundary_uses_prior_batch(self):
        config = DetectionConfig(failures=2, high_frequency=100, window_seconds=60)
        collector = SIEMCollector(self.log, self.store, key=KEY, batch_size=1, detection_config=config)
        records = [dict(self.fixture[1], timestamp='2026-11-28T14:22:00Z'),
                   dict(self.fixture[2], timestamp='2026-11-28T14:23:00Z')]
        self.write(records)
        collector.collect_once()
        collector.collect_once()
        self.assertIn('LSI-SIEM-001', {a['rule_id'] for a in self.store.query_alerts()})

    def test_distinct_same_second_attempts_are_counted(self):
        config = DetectionConfig(failures=3, high_frequency=100)
        collector = SIEMCollector(self.log, self.store, key=KEY, detection_config=config)
        records = [dict(self.fixture[1], username=f'candidate-{i}') for i in range(3)]
        self.write(records)
        self.assertEqual(collector.collect_once()['inserted'], 3)
        self.assertIn('LSI-SIEM-001', {a['rule_id'] for a in self.store.query_alerts()})

    def test_out_of_order_timestamps_are_correlated(self):
        config = DetectionConfig(failures=2, high_frequency=100, window_seconds=60)
        collector = SIEMCollector(self.log, self.store, key=KEY, detection_config=config)
        later = dict(self.fixture[1], timestamp='2026-11-28T14:23:00Z')
        earlier = dict(self.fixture[2], timestamp='2026-11-28T14:22:00Z')
        self.write([later, earlier])
        self.assertEqual(collector.collect_once()['inserted'], 2)
        self.assertIn('LSI-SIEM-001', {a['rule_id'] for a in self.store.query_alerts()})


if __name__ == '__main__':
    unittest.main()
