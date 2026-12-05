import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from lsi_cowrie.live_comparison import comparison_view, read_feed
from lsi_cowrie.siem.storage import SIEMStore
from lsi_cowrie.siem.dashboard import decoy_observer_view, threat_view
from lsi_cowrie.stock_snapshot import copy_stock_snapshot
from lsi_cowrie.soc_snapshot import SnapshotError
from unittest.mock import patch


NOW = datetime.now(timezone.utc)


def event(kind, session, command=None, *, target=None, stamp=NOW):
    record = {'eventid': kind, 'timestamp': stamp.isoformat() if hasattr(stamp, 'isoformat') else stamp,
              'session': session}
    if command is not None:
        record['input'] = command
    if target is not None:
        record['target'] = target
    return json.dumps(record).encode() + b'\n'


class LiveComparisonTests(unittest.TestCase):
    def _status(self, path, *, state='unchanged', last_success=NOW):
        path.write_text(json.dumps({'schema_version': 1, 'state': state,
                         'last_success_utc': last_success.isoformat(),
                         'last_changed_utc': (NOW - timedelta(hours=1)).isoformat(),
                         'transferred_bytes': 100, 'event_count': 1, 'error_count': 0,
                         'source_last_event_utc': (NOW - timedelta(hours=1)).isoformat(),
                         'last_error_code': None}), encoding='utf-8')

    def test_source_separation_and_no_sqlite_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            stock, lsi = Path(tmp) / 'stock.jsonl', Path(tmp) / 'lsi.jsonl'
            stock.write_bytes(event('cowrie.command.input', 'stock-session', 'uptime', target='stock'))
            lsi.write_bytes(event('cowrie.command.input', 'lsi-session', 'free -m', target='lsi'))
            database = SIEMStore(Path(tmp) / 'siem.sqlite3')
            before = database.path.read_bytes()
            view = comparison_view(stock, lsi, now=NOW)
            self.assertEqual(view['stock']['commands'][0]['session'], 'stock-session')
            self.assertEqual(view['lsi']['commands'][0]['session'], 'lsi-session')
            self.assertEqual(view['common_commands'], [])
            lsi.write_bytes(event('cowrie.command.input', 'lsi-session', 'uptime', target='lsi'))
            self.assertEqual(comparison_view(stock, lsi, now=NOW)['common_commands'], ['uptime'])
            self.assertEqual(database.path.read_bytes(), before)
            stock.write_bytes(event('cowrie.command.input', 'same-session', 'uptime'))
            collision = comparison_view(stock, stock, now=NOW)
            self.assertEqual(collision['stock']['error'], 'source_collision')
            self.assertTrue(collision['lsi']['commands'])
            lsi.write_bytes(stock.read_bytes())
            collision = comparison_view(stock, lsi, now=NOW)
            self.assertEqual(collision['stock']['error'], 'source_collision')
            self.assertTrue(collision['lsi']['commands'])

    def test_dedup_malformed_timestamp_and_sensitive_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'stock.jsonl'
            source.write_bytes(event('cowrie.command.input', 's', 'uptime') * 2 +
                               b'{bad}\n' + event('cowrie.command.input', 's', 'cat /etc/shadow') +
                               event('cowrie.command.input', 's', 'uptime', stamp='invalid') +
                               event('cowrie.command.input', 's', 'uptime', target='lsi'))
            view = read_feed(source, 'stock', now=NOW)
            self.assertEqual(len(view['commands']), 2)
            self.assertEqual(view['malformed'], 3)
            self.assertEqual(view['commands'][0]['command'], '[command text omitted]')
            self.assertNotIn('shadow', str(view))
            self.assertEqual(read_feed(source, 'stock', now=NOW)['commands'], view['commands'])
            source.write_bytes(event('cowrie.command.input', '<script>alert(1)</script>', 'uptime'))
            self.assertNotIn('<script>', str(read_feed(source, 'stock', now=NOW)))

    def test_session_closure_rotation_and_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'stock.jsonl'
            source.write_bytes(event('cowrie.session.connect', 's'))
            self.assertEqual(read_feed(source, 'stock', now=NOW)['sessions'][0]['status'], 'ACTIVE')
            with source.open('ab') as stream:
                stream.write(event('cowrie.session.closed', 's'))
            self.assertEqual(read_feed(source, 'stock', now=NOW)['sessions'][0]['status'], 'CLOSED')
            rotated = source.with_suffix('.old')
            os.replace(source, rotated)
            source.write_bytes(event('cowrie.command.input', 'new', 'ps aux'))
            self.assertEqual(read_feed(source, 'stock', now=NOW)['commands'][0]['session'], 'new')
            source.write_bytes(b'{"eventid":"cowrie.command.input"')
            self.assertEqual(read_feed(source, 'stock', now=NOW)['status'], 'STALE')

    def test_missing_stale_and_recent_file_with_old_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'missing.jsonl'
            self.assertEqual(read_feed(source, 'stock', now=NOW)['status'], 'DISCONNECTED')
            source.write_bytes(event('cowrie.session.connect', 's', stamp=NOW - timedelta(hours=1)))
            view = read_feed(source, 'stock', now=NOW)
            self.assertEqual(view['status'], 'STALE')
            self.assertEqual(view['sessions'][0]['status'], 'OPEN, UNVERIFIED')

    def test_successful_idle_poll_keeps_feed_healthy_without_claiming_active_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, status = Path(tmp) / 'stock.jsonl', Path(tmp) / 'transfer-status.json'
            source.write_bytes(event('cowrie.session.connect', 's', stamp=NOW - timedelta(hours=1)))
            self._status(status)
            view = read_feed(source, 'stock', now=NOW, transfer_status_path=status)
            self.assertEqual(view['status'], 'HEALTHY')
            self.assertEqual(view['transfer_health'], 'healthy')
            self.assertEqual(view['last_successful_transfer'], NOW.isoformat())
            self.assertEqual(view['sessions'][0]['status'], 'OPEN, UNVERIFIED')
            self.assertEqual(view['session_status'], 'NO ACTIVE SESSION')
            self.assertEqual(view['active_count'], 0)
            self.assertEqual(read_feed(source, 'stock', now=NOW, transfer_status_path=status)['commands'], [])
            self._status(status, state='error')
            self.assertEqual(read_feed(source, 'stock', now=NOW, transfer_status_path=status)['status'], 'STALE')

    def test_fresh_activity_close_precedence_and_other_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, status = Path(tmp) / 'lsi.jsonl', Path(tmp) / 'transfer-status.json'
            self._status(status)
            source.write_bytes(event('cowrie.session.connect', 'one', stamp=NOW - timedelta(seconds=30)) +
                               event('cowrie.command.input', 'one', 'uptime', stamp=NOW - timedelta(seconds=5)) +
                               event('cowrie.session.connect', 'two', stamp=NOW - timedelta(seconds=20)))
            view = read_feed(source, 'lsi', now=NOW, transfer_status_path=status)
            self.assertEqual(view['status'], 'HEALTHY')
            self.assertEqual(view['active_count'], 2)
            self.assertEqual(view['session_status'], 'ACTIVE')
            # A later close wins even when it appears earlier in the JSONL file.
            source.write_bytes(event('cowrie.session.closed', 'one', stamp=NOW - timedelta(seconds=1)) +
                               source.read_bytes())
            after = read_feed(source, 'lsi', now=NOW, transfer_status_path=status)
            by_id = {row['session']: row for row in after['sessions']}
            self.assertEqual(by_id['one']['status'], 'CLOSED')
            self.assertEqual(by_id['two']['status'], 'ACTIVE')
            self.assertEqual(after['active_count'], 1)
            self.assertEqual(after['commands'][0]['command'], 'uptime')

    def test_duplicate_close_and_stale_transfer_never_confirm_activity(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, status = Path(tmp) / 'stock.jsonl', Path(tmp) / 'transfer-status.json'
            self._status(status)
            opening = event('cowrie.session.connect', 'one', stamp=NOW - timedelta(seconds=5))
            closing = event('cowrie.session.closed', 'one', stamp=NOW - timedelta(seconds=1))
            source.write_bytes(opening + opening + closing + closing)
            view = read_feed(source, 'stock', now=NOW, transfer_status_path=status)
            self.assertEqual(len(view['sessions']), 1)
            self.assertEqual(view['sessions'][0]['status'], 'CLOSED')
            self.assertEqual(view['active_count'], 0)
            source.write_bytes(opening)
            self._status(status, state='error')
            delayed = read_feed(source, 'stock', now=NOW, transfer_status_path=status)
            self.assertEqual(delayed['status'], 'STALE')
            self.assertEqual(delayed['sessions'][0]['status'], 'OPEN, UNVERIFIED')
            self.assertEqual(delayed['active_count'], 0)

    def test_stock_failure_does_not_change_lsi_view_or_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = SIEMStore(Path(tmp) / 'siem.sqlite3')
            lsi_source = Path(tmp) / 'lsi.jsonl'
            lsi_source.write_bytes(event('cowrie.command.input', 'lsi-session', 'uptime'))
            before = decoy_observer_view(database, lsi_source, now=NOW)
            alerts_before = threat_view(database)
            db_before = database.path.read_bytes()
            for _ in range(3):
                feeds = comparison_view(Path(tmp) / 'missing-stock.jsonl', lsi_source, now=NOW)
                self.assertEqual(feeds['stock']['status'], 'DISCONNECTED')
                self.assertEqual(feeds['stock']['error'], 'source_file_missing')
                self.assertEqual(feeds['lsi']['commands'][0]['command'], 'uptime')
            self.assertEqual(decoy_observer_view(database, lsi_source, now=NOW), before)
            self.assertEqual(threat_view(database), alerts_before)
            self.assertEqual(database.path.read_bytes(), db_before)

    def test_navigation_preserves_original_pages(self):
        app = (Path(__file__).resolve().parents[1] / 'src' / 'lsi_cowrie' / 'siem_app.py').read_text(encoding='utf-8')
        for title in ('Live Stock vs LSI', 'Decoy Observer', 'Stock vs LSI Comparison'):
            self.assertIn("title='" + title + "'", app)
        self.assertIn("st.Page(decoy_observer, title='Decoy Observer', default=True)", app)

    def test_stock_snapshot_only_targets_separate_container(self):
        invoked = []
        def fake_run(command, **kwargs):
            invoked.append(command)
        with patch('lsi_cowrie.stock_snapshot.copy_snapshot') as copy:
            copy_stock_snapshot('snapshot', '/var/log/cowrie/cowrie.json', run=fake_run)
            copy.call_args.kwargs['run'](None)
        self.assertEqual(invoked[0][:4], ['sudo', '-n', 'docker', 'cp'])
        self.assertEqual(invoked[0][4], 'cowrie-stock-remote:/var/log/cowrie/cowrie.json')
        with self.assertRaises(ValueError):
            copy_stock_snapshot('snapshot', '/tmp/../cowrie.json')
        with patch('lsi_cowrie.stock_snapshot.copy_snapshot',
                   side_effect=SnapshotError('Cowrie JSON log unavailable: check lsi-cowrie-demo')):
            with self.assertRaisesRegex(SnapshotError, 'Stock JSON log unavailable'):
                copy_stock_snapshot('snapshot', '/var/log/cowrie/cowrie.json')


if __name__ == '__main__':
    unittest.main()
