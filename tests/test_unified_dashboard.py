"""The landing page uses the existing SIEM store and preserves provenance."""
from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from lsi_cowrie.siem import SIEMCollector, SIEMStore
from lsi_cowrie.siem.dashboard import decoy_observer_view, session_view


KEY = b'unified-dashboard-test-key-material-32-bytes'
FIXTURE = Path(__file__).with_name('fixtures') / 'siem_synthetic.json'


class TestUnifiedDashboard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.log = self.root / 'events.jsonl'
        self.store = SIEMStore(self.root / 'siem.sqlite3')
        self.records = json.loads(FIXTURE.read_text(encoding='utf-8'))['events']

    def collect(self, *, synthetic=False):
        self.log.write_text(''.join(json.dumps(row) + '\n' for row in self.records), encoding='utf-8')
        collector = SIEMCollector(self.log, self.store, key=KEY, synthetic=synthetic)
        return collector.collect_once(), collector

    def test_empty_disconnected_and_stale(self):
        empty = decoy_observer_view(self.store, self.log.resolve())
        self.assertEqual(empty['status'], 'DISCONNECTED')
        self.assertEqual(empty['summary']['total_events'], 0)
        self.assertEqual(empty['timeline'], [])
        _, collector = self.collect()
        current = decoy_observer_view(self.store, self.log.resolve())
        self.assertEqual(current['status'], 'OBSERVED')
        later = datetime.now(timezone.utc) + timedelta(seconds=30)
        self.assertEqual(decoy_observer_view(self.store, self.log.resolve(), now=later)['status'], 'STALE')
        self.assertEqual(collector.collect_once()['inserted'], 0)
        self.assertEqual(self.store.overview()['total_events'], len(self.records))

    def test_counts_provenance_and_session_alert_correlation(self):
        self.collect(synthetic=True)
        view = decoy_observer_view(self.store, self.log.resolve())
        counts = view['summary']
        self.assertEqual(view['status'], 'DEMO')
        self.assertEqual(counts['total_sessions'], len(self.store.sessions()))
        self.assertEqual(counts['commands_recorded'], len(view['commands']))
        self.assertEqual(counts['probe_findings'], len(view['findings']))
        self.assertEqual(counts['total_events'], len(self.records))
        self.assertTrue(all(row['synthetic'] for row in view['timeline']))
        session = self.store.sessions()[0]['session_id']
        detail = session_view(self.store, session)
        self.assertEqual(detail['session']['session_id'], session)
        self.assertTrue(any(row['category'] == 'inspection_pattern' for row in detail['alerts']))
        alert = self.store.query_alerts(category='inspection_pattern')[0]
        self.store.set_alert_status(alert['alert_id'], 'reviewing', 'review_started')
        self.assertEqual(self.store.query_alerts(category='inspection_pattern')[0]['status'], 'reviewing')

    def test_streamlit_navigation_declares_observer_default(self):
        source = (Path(__file__).resolve().parents[1] / 'src' / 'lsi_cowrie' / 'siem_app.py').read_text(encoding='utf-8')
        ast.parse(source)
        self.assertIn("st.Page(decoy_observer, title='Decoy Observer', default=True)", source)
        for title in ('Live Sessions', 'Command Activity', 'Probe Intelligence',
                      'SIEM Overview', 'Threat Detection', 'Event Explorer',
                      'Session Investigation', 'C1–C6 Research Analytics',
                      'Stock vs LSI Comparison', 'System Health'):
            self.assertIn("title='" + title + "'", source)


if __name__ == '__main__':
    unittest.main()
