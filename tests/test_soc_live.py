import json
from pathlib import Path
import errno
import io
import tempfile
import unittest
from unittest.mock import patch

from lsi_cowrie.soc_live import LiveLogReader, render_terminal, safe_event, try_export


def record(kind, second, session='a', **kwargs):
    return dict(eventid=kind, timestamp=f'2026-11-28T14:22:{second:02d}Z', session=session, **kwargs)


class TestLiveSOC(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / 'cowrie.json'
        self.state = Path(self.tmp.name) / 'state.json'
        self.reader = LiveLogReader(self.log, self.state)

    def append(self, *items):
        with self.log.open('ab') as stream:
            for item in items:
                stream.write(json.dumps(item).encode() + b'\n')

    def test_real_schema_lifecycle_login_commands_and_multiple_sessions(self):
        self.append(record('cowrie.session.connect', 0), record('cowrie.login.success', 1, username='root', password='secret'),
                    record('cowrie.session.connect', 2, 'b'), record('cowrie.command.input', 3, input='uname -a'),
                    record('cowrie.command.input', 4, input='cat /proc/version'),
                    record('cowrie.command.input', 5, input='free -m'), record('cowrie.command.input', 6, input='uptime'))
        self.assertTrue(self.reader.poll())
        view = self.reader.dashboard()
        self.assertEqual(len(view['active_sessions']), 2)
        self.assertEqual(len(view['login_timeline']), 1)
        self.assertEqual(len(view['command_timeline']), 4)
        self.assertEqual(view['probe_alerts'][0]['rule_id'], 'R1')
        self.assertEqual(view['probe_alerts'][0]['session'], 'a')
        self.assertNotIn('secret', self.reader.state_path.read_text())
        self.append(record('cowrie.session.closed', 7))
        self.reader.poll()
        self.assertEqual(len(self.reader.dashboard()['active_sessions']), 1)

    def test_unrelated_commands_do_not_alert(self):
        self.append(record('cowrie.command.input', 1, input='ls'), record('cowrie.command.input', 2, input='pwd'))
        self.reader.poll()
        self.assertEqual(self.reader.dashboard()['probe_alerts'], [])

    def test_partial_malformed_restart_and_replaced_snapshot_deduplicate(self):
        first = record('cowrie.command.input', 1, input='uptime')
        self.log.write_bytes(json.dumps(first).encode()[:20])
        self.assertFalse(self.reader.poll())
        self.assertEqual(self.reader.dashboard()['sensor_status']['event_count'], 0)
        self.log.write_bytes(json.dumps(first).encode() + b'\nnot-json\n')
        self.reader.poll()
        self.assertEqual(self.reader.dashboard()['sensor_status']['malformed_lines'], 1)
        restarted = LiveLogReader(self.log, self.state)
        restarted.poll()
        self.assertEqual(len(restarted.service.events), 1)
        replacement = self.log.with_name('replacement')
        replacement.write_bytes(self.log.read_bytes() + json.dumps(record('cowrie.command.input', 2, input='ps aux')).encode() + b'\n')
        replacement.replace(self.log)
        restarted.poll()
        self.assertEqual(len(restarted.service.events), 2)

    def test_unavailable_and_recovery(self):
        self.assertFalse(self.reader.poll())
        self.assertEqual(self.reader.dashboard()['sensor_status']['state'], 'unavailable')
        self.append(record('cowrie.session.connect', 0))
        self.assertTrue(self.reader.poll())
        self.assertEqual(self.reader.dashboard()['sensor_status']['state'], 'reading')

    def test_attacker_text_is_escaped_and_password_dropped(self):
        malicious = record('cowrie.command.input', 1, input='uptime\x1b[2J\rpassword')
        malicious['password'] = 'never-display-this'
        clean = safe_event(malicious)
        self.assertNotIn('password', clean)
        self.append(malicious)
        self.reader.poll()
        screen = render_terminal(self.reader.dashboard())
        self.assertNotIn('\x1b', screen)
        self.assertNotIn('never-display-this', screen)
        self.assertIn('\\x1b', screen)

    def test_inline_credential_assignments_are_redacted(self):
        clean = safe_event(record('cowrie.command.input', 1,
                                  input='curl --token abc123 password=hunter2'))
        self.assertNotIn('abc123', clean['input'])
        self.assertNotIn('hunter2', clean['input'])
        self.assertIn('[REDACTED]', clean['input'])

    def test_unwritable_export_reports_error_and_recovers(self):
        target = Path(self.tmp.name) / 'events.jsonl'
        messages = io.StringIO()
        with patch('lsi_cowrie.soc_live.tempfile.NamedTemporaryFile',
                   side_effect=OSError(errno.EROFS, 'Read-only file system')):
            self.assertFalse(try_export(self.reader, target, output=messages))
        self.assertIn('read-only filesystem', messages.getvalue())
        self.assertIn('private writable Kali runtime path', messages.getvalue())
        self.assertTrue(try_export(self.reader, target, output=messages))
        self.assertTrue(target.exists())


if __name__ == '__main__':
    unittest.main()
