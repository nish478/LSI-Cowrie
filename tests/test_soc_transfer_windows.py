"""Exercise the real PowerShell transfer module with a harmless local copy stub."""
from __future__ import annotations

from pathlib import Path
from datetime import datetime, timedelta, timezone
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from lsi_cowrie.siem import SIEMCollector, SIEMStore
from lsi_cowrie.siem.dashboard import decoy_observer_view, transfer_status_view
from lsi_cowrie.siem.sync_verify import jsonl_counts, sqlite_counts


@unittest.skipUnless(shutil.which('powershell.exe'), 'Windows PowerShell is required')
class TestSocTransferWindows(unittest.TestCase):
    def run_copy_scenarios(self, directory):
        root = Path(__file__).resolve().parents[1]
        script = root / 'deployment' / 'm74' / 'test-soc-transfer.ps1'
        result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive',
                                 '-ExecutionPolicy', 'Bypass', '-File', str(script),
                                 '-TestRoot', directory], capture_output=True, text=True,
                                timeout=45, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PASS: atomic copy', result.stdout)

    def test_timed_atomic_copy_and_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            self.run_copy_scenarios(directory)

    def test_copied_closure_reaches_sqlite_and_dashboard(self):
        with tempfile.TemporaryDirectory() as directory:
            self.run_copy_scenarios(directory)
            root = Path(directory)
            windows = root / 'events.jsonl'
            complete = windows.read_bytes()
            first = complete.splitlines(keepends=True)[0]
            windows.write_bytes(first)
            store = SIEMStore(root / 'siem.sqlite3')
            collector = SIEMCollector(windows, store, key=b'private-test-key-material-32-bytes')
            self.assertEqual(collector.collect_once()['inserted'], 1)
            self.assertEqual(store.overview()['active_sessions'], 1)
            # Simulate the transfer's atomic replacement with its validated snapshot.
            next_file = root / 'validated-next.jsonl'
            next_file.write_bytes(complete)
            os.replace(next_file, windows)
            self.assertEqual(collector.collect_once()['inserted'], 1)
            self.assertEqual(store.overview()['active_sessions'], 0)
            self.assertEqual(store.overview()['completed_sessions'], 1)
            status_path = root / 'transfer-status.json'
            status = json.loads(status_path.read_text(encoding='utf-8'))
            status['last_success_utc'] = datetime.now(timezone.utc).isoformat()
            status['last_changed_utc'] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
            status_path.write_text(json.dumps(status), encoding='utf-8')
            view = decoy_observer_view(store, windows.resolve(), transfer_status_path=status_path)
            self.assertEqual(view['summary']['last_observed_open_sessions'], 0)
            self.assertEqual(view['summary']['confirmed_active_sessions'], 0)
            self.assertEqual(view['summary']['completed_sessions'], 1)
            self.assertEqual(jsonl_counts(windows)['session_close_events'], 1)
            self.assertEqual(sqlite_counts(store.path, windows)['session_close_events'], 1)


class TestTransferLagPresentation(unittest.TestCase):
    def test_read_only_checker_rejects_raw_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'unsafe.jsonl'
            file.write_text(json.dumps({'eventid': 'cowrie.login.failed',
                                        'timestamp': '2026-12-03T00:00:00Z',
                                        'password': 'never-print-this'}) + '\n')
            with self.assertRaises(ValueError):
                jsonl_counts(file)

    def test_stalled_status_never_confirms_open_session(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'events.jsonl'
            now = datetime.now(timezone.utc)
            source.write_text(json.dumps({'eventid': 'cowrie.session.connect',
                                          'timestamp': now.isoformat(), 'session': 'one'}) + '\n')
            store = SIEMStore(root / 'db.sqlite3')
            SIEMCollector(source, store, key=b'private-test-key-material-32-bytes').collect_once()
            status_path = root / 'transfer-status.json'
            status = {'schema_version': 1, 'state': 'error', 'last_success_utc': now.isoformat(),
                      'last_changed_utc': now.isoformat(), 'transferred_bytes': source.stat().st_size,
                      'event_count': 1, 'error_count': 1, 'source_last_event_utc': now.isoformat(),
                      'last_error_code': 'transfer_timeout'}
            status_path.write_text(json.dumps(status), encoding='utf-8')
            view = decoy_observer_view(store, source.resolve(), now=now,
                                       transfer_status_path=status_path)
            self.assertEqual(view['status'], 'STALE')
            self.assertIsNone(view['summary']['confirmed_active_sessions'])
            self.assertEqual(view['summary']['last_observed_open_sessions'], 1)
            self.assertIn('unconfirmed', view['sessions'][0]['connection_state'])
            self.assertEqual(transfer_status_view(status_path, now=now)['error_count'], 1)
            status['state'] = 'unchanged'
            status['last_error_code'] = None
            status_path.write_text(json.dumps(status), encoding='utf-8')
            recent = decoy_observer_view(store, source.resolve(), now=now,
                                         transfer_status_path=status_path)
            self.assertEqual(recent['summary']['confirmed_active_sessions'], 1)
            stale_time = datetime.fromtimestamp(now.timestamp() + 90, timezone.utc)
            expired = decoy_observer_view(store, source.resolve(), now=stale_time,
                                          transfer_status_path=status_path)
            self.assertIsNone(expired['summary']['confirmed_active_sessions'])


if __name__ == '__main__':
    unittest.main()
