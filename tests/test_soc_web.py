import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.request import urlopen

from lsi_cowrie.soc_live import LiveLogReader, export_sanitized_events
from lsi_cowrie.soc_web import DashboardBackend, create_server


def event(eventid, second, **fields):
    return dict(eventid=eventid, timestamp=f'2026-11-28T14:22:{second:02d}Z', session='s1', **fields)


class TestSOCWeb(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / 'events.jsonl'
        self.state = Path(self.tmp.name) / 'reader.json'
        self.backend = DashboardBackend(self.log, self.state)
        self.server = create_server(self.backend, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, path='/api/dashboard'):
        with urlopen(f'http://127.0.0.1:{self.server.server_port}{path}', timeout=3) as response:
            return response.status, response.headers, response.read()

    def write(self, *events):
        with self.log.open('ab') as file:
            for value in events:
                file.write(json.dumps(value).encode() + b'\n')

    def test_api_empty_and_disconnected_states(self):
        status, headers, body = self.get()
        view = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(view['sensor_status']['state'], 'unavailable')
        self.assertEqual(view['counts'], dict(active_sessions=0, completed_sessions=0, commands=0, alerts=0))
        self.assertIsNone(view['latest_auditor'])
        self.assertFalse(view['synthetic'])

    def test_live_updates_counts_alerts_and_restart(self):
        self.write(event('cowrie.session.connect', 0), event('cowrie.login.success', 1, username='root', password='do-not-show'))
        view = json.loads(self.get()[2])
        self.assertEqual(view['counts']['active_sessions'], 1)
        self.assertEqual(len(view['login_timeline']), 1)
        self.assertNotIn('do-not-show', self.state.read_text())
        for second, command in enumerate(('uname -a', 'cat /proc/version', 'free -m', 'uptime'), 2):
            self.write(event('cowrie.command.input', second, input=command))
        view = json.loads(self.get()[2])
        self.assertEqual(view['counts']['commands'], 4)
        self.assertEqual(view['counts']['alerts'], 1)
        self.assertEqual(view['probe_alerts'][0]['rule_id'], 'R1')
        self.write(event('cowrie.session.closed', 7))
        view = json.loads(self.get()[2])
        self.assertEqual(view['counts']['completed_sessions'], 1)
        self.assertEqual(view['counts']['active_sessions'], 0)
        restarted = DashboardBackend(self.log, self.state)
        self.assertEqual(restarted.snapshot()['counts']['commands'], 4)

    def test_sanitized_export_and_deduplication(self):
        source = Path(self.tmp.name) / 'source.jsonl'
        source.write_text(json.dumps(event('cowrie.command.input', 1, input='uptime', password='secret')) + '\n')
        reader = LiveLogReader(source, Path(self.tmp.name) / 'source-state.json')
        reader.poll()
        export_sanitized_events(reader, self.log)
        first = json.loads(self.get()[2])
        export_sanitized_events(reader, self.log)
        second = json.loads(self.get()[2])
        self.assertEqual(first['counts']['commands'], second['counts']['commands'])
        self.assertNotIn('secret', self.log.read_text())

    def test_static_assets_escape_untrusted_text(self):
        for path in ('/', '/style.css', '/app.js'):
            self.assertEqual(self.get(path)[0], 200)
        script = self.get('/app.js')[2].decode()
        self.assertIn('textContent', script)
        self.assertNotIn('innerHTML', script)
        self.write(event('cowrie.command.input', 1, input='<img src=x onerror=alert(1)>'))
        view = json.loads(self.get()[2])
        self.assertEqual(view['command_timeline'][0]['command'], '<img src=x onerror=alert(1)>')
        self.assertIn("object-src 'none'", self.get('/')[1]['Content-Security-Policy'])

    def test_bind_rejects_nonlocal_address(self):
        with self.assertRaises(ValueError):
            create_server(self.backend, host='0.0.0.0', port=0)


if __name__ == '__main__':
    unittest.main()
