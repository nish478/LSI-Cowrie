import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from lsi_cowrie.live_comparison import comparison_view, read_feed
from lsi_cowrie.siem.storage import SIEMStore
from lsi_cowrie.stock_snapshot import copy_stock_snapshot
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
            with self.assertRaisesRegex(ValueError, 'different files'):
                comparison_view(stock, stock, now=NOW)
            stock.write_bytes(event('cowrie.command.input', 'same-session', 'uptime'))
            lsi.write_bytes(stock.read_bytes())
            with self.assertRaisesRegex(ValueError, 'identical data'):
                comparison_view(stock, lsi, now=NOW)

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

    def test_session_closure_rotation_and_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'stock.jsonl'
            source.write_bytes(event('cowrie.session.connect', 's'))
            self.assertEqual(read_feed(source, 'stock', now=NOW)['sessions'][0]['status'], 'Observed connected')
            with source.open('ab') as stream:
                stream.write(event('cowrie.session.closed', 's'))
            self.assertEqual(read_feed(source, 'stock', now=NOW)['sessions'][0]['status'], 'Observed disconnected')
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
            self.assertIn('unconfirmed', view['sessions'][0]['status'])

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


if __name__ == '__main__':
    unittest.main()
