import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from lsi_cowrie.soc_snapshot import SOURCE, SnapshotError, copy_snapshot, monitor


def archive_bytes(content):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w') as archive:
        info = tarfile.TarInfo('cowrie.json')
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
    return output.getvalue()


class TestSnapshot(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dest = Path(self.tmp.name) / 'private' / 'cowrie.json'

    def test_permission_failure_is_actionable_and_does_not_publish(self):
        calls = []
        def denied(args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 1, b'', b'sudo: a password is required')
        with self.assertRaisesRegex(SnapshotError, 'sudo -v'):
            copy_snapshot(self.dest, run=denied)
        self.assertEqual(calls[0][0], ['sudo', '-n', 'docker', 'cp', SOURCE, '-'])
        self.assertFalse(self.dest.exists())

    def test_successful_privileged_copy_produces_user_owned_log(self):
        body = b'{"eventid":"cowrie.session.connect"}\n'
        def copied(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, archive_bytes(body), b'')
        copy_snapshot(self.dest, run=copied)
        self.assertEqual(self.dest.read_bytes(), body)
        if os.name == 'posix':
            self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)

    def test_monitor_retries_with_backoff_then_reports_recovery(self):
        messages, delays, attempts = io.StringIO(), [], []
        def copy(_):
            attempts.append(1)
            if len(attempts) < 3:
                raise SnapshotError('Docker access denied: run sudo -v')
        def sleep(seconds):
            delays.append(seconds)
            if len(delays) == 3:
                raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            monitor(self.dest, copy=copy, sleep=sleep, output=messages)
        self.assertEqual(delays, [1, 2, 1])
        self.assertIn('retrying in 2s', messages.getvalue())
        self.assertIn('copy recovered', messages.getvalue())


if __name__ == '__main__':
    unittest.main()
