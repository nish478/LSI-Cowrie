import base64
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.error import HTTPError
from urllib.request import urlopen

from lsi_cowrie.cloud_push import prepare_events, post_batch
from lsi_cowrie.cloud_soc import build_dashboard, handle_request, handler, validate_event, UpstashStore

NOW = 1767225600  # 2026-01-01 UTC
READER = 'r' * 40
INGEST = 'i' * 40
ENV = {'CLOUD_READER_TOKEN': READER, 'CLOUD_INGEST_TOKEN': INGEST,
       'CLOUD_LIVE_ENABLED': '1', 'UPSTASH_REDIS_REST_URL': 'https://example.upstash.io',
       'UPSTASH_REDIS_REST_TOKEN': 'storage-secret'}
READ_HEADERS = {'Authorization': 'Basic ' + base64.b64encode(('viewer:' + READER).encode()).decode()}
WRITE_HEADERS = {'Authorization': 'Bearer ' + INGEST}


class FakeStore:
    def __init__(self):
        self.events, self.ids, self.last = [], set(), None

    def append(self, events, now):
        added = 0
        for event in events:
            if event['id'] not in self.ids:
                self.ids.add(event['id'])
                self.events.append(event)
                added += 1
        if added:
            self.last = now
        return added

    def read(self):
        return self.events, self.last


class TestCloudSOC(unittest.TestCase):
    def sample(self):
        source = {'eventid': 'cowrie.session.connect', 'timestamp': '2026-01-01T00:00:00Z',
                  'session': 'raw-session', 'src_ip': '192.0.2.1'}
        login = {'eventid': 'cowrie.login.failed', 'timestamp': '2026-01-01T00:00:01Z',
                 'session': 'raw-session', 'username': 'root', 'password': 'hunter2'}
        command = {'eventid': 'cowrie.command.input', 'timestamp': '2026-01-01T00:00:02Z',
                   'session': 'raw-session', 'input': 'uname -a'}
        unsafe = {'eventid': 'cowrie.command.input', 'timestamp': '2026-01-01T00:00:03Z',
                  'session': 'raw-session', 'input': 'curl --token supersecret'}
        return [event for _, event in prepare_events([source, login, command, unsafe], b'k' * 40)]

    def test_demo_and_empty_are_explicit(self):
        demo_env = dict(ENV, CLOUD_LIVE_ENABLED='0', CLOUD_DEMO_MODE='1')
        status, _, body = handle_request('GET', 'dashboard', READ_HEADERS, env=demo_env, now=NOW)
        view = json.loads(body)
        self.assertEqual(status, 200)
        self.assertTrue(view['synthetic'])
        self.assertEqual(view['sensor_status']['state'], 'demo')
        self.assertEqual(view['parallel_threat_intelligence']['total_attempts'], 1)
        empty = json.loads(handle_request('GET', 'dashboard', READ_HEADERS, env={'CLOUD_READER_TOKEN': READER}, now=NOW)[2])
        self.assertEqual(empty['sensor_status']['state'], 'unavailable')
        self.assertEqual(empty['counts']['commands'], 0)

    def test_reader_and_ingest_authentication_are_distinct(self):
        self.assertEqual(handle_request('GET', 'home', {}, env=ENV)[0], 401)
        self.assertEqual(handle_request('GET', 'app', WRITE_HEADERS, env=ENV)[0], 401)
        self.assertEqual(handle_request('POST', 'events', READ_HEADERS, b'{}', env=ENV)[0], 401)
        self.assertEqual(handle_request('GET', 'home', READ_HEADERS, env=ENV)[0], 200)
        self.assertEqual(handle_request('GET', 'health', {}, env=ENV)[0], 200)
        self.assertEqual(handle_request('POST', 'events', WRITE_HEADERS, b'{}', env=dict(ENV, CLOUD_LIVE_ENABLED='0'))[0], 503)

    def test_validation_rejects_secrets_raw_ip_and_oversized_body(self):
        valid = self.sample()[0]
        self.assertEqual(validate_event(valid, NOW), valid)
        for extra in ({'password': 'secret'}, {'username': 'root'}, {'src_ip': '192.0.2.1'}, {'input': '<script>'}):
            with self.assertRaises(ValueError):
                validate_event(dict(valid, **extra), NOW)
        self.assertEqual(handle_request('POST', 'events', WRITE_HEADERS, b'x' * 65537, env=ENV)[0], 413)
        self.assertEqual(handle_request('POST', 'events', WRITE_HEADERS,
                        json.dumps({'events': [dict(valid, password='secret')]}).encode(), env=ENV, now=NOW)[0], 400)

    def test_ingest_dedup_live_refresh_and_stale(self):
        store = FakeStore()
        events = self.sample()
        body = json.dumps({'events': events}).encode()
        first = json.loads(handle_request('POST', 'events', WRITE_HEADERS, body, env=ENV, store=store, now=NOW + 3)[2])
        second = json.loads(handle_request('POST', 'events', WRITE_HEADERS, body, env=ENV, store=store, now=NOW + 4)[2])
        self.assertEqual((first['accepted'], second['duplicates']), (3, 3))
        view = json.loads(handle_request('GET', 'dashboard', READ_HEADERS, env=ENV, store=store, now=NOW + 5)[2])
        self.assertEqual(view['sensor_status']['state'], 'reading')
        self.assertEqual(view['parallel_threat_intelligence']['failures'], 1)
        self.assertEqual(view['counts']['commands'], 1)
        self.assertEqual(view['sensor_status']['last_ingested_at'], NOW + 3)
        self.assertNotIn('192.0.2.1', json.dumps(view))
        self.assertNotIn('hunter2', json.dumps(view))
        stale = json.loads(handle_request('GET', 'dashboard', READ_HEADERS, env=ENV, store=store, now=NOW + 100)[2])
        self.assertEqual(stale['sensor_status']['state'], 'stale')

    def test_rate_limit_and_storage_failure_are_safe(self):
        class Limited(FakeStore):
            def append(self, *_):
                return -1
        body = json.dumps({'events': self.sample()}).encode()
        self.assertEqual(handle_request('POST', 'events', WRITE_HEADERS, body, env=ENV, store=Limited(), now=NOW + 3)[0], 429)
        class Failed(FakeStore):
            def append(self, *_):
                raise RuntimeError('private-storage-token')
        response = handle_request('POST', 'events', WRITE_HEADERS, body, env=ENV, store=Failed(), now=NOW + 3)
        self.assertEqual(response[0], 503)
        self.assertNotIn(b'private-storage-token', response[2])

    def test_redis_command_is_atomic_eval(self):
        store = UpstashStore('https://example.upstash.io', 'secret')
        with patch.object(store, '_command', return_value=2) as command:
            self.assertEqual(store.append(self.sample()[:2], NOW + 3), 2)
        self.assertEqual(command.call_args.args[0][0], 'EVAL')
        self.assertIn('ZADD', command.call_args.args[0][1])

    def test_https_only_uploader_and_actual_http_handler(self):
        with self.assertRaises(ValueError):
            post_batch('http://example.com/api/events', INGEST, self.sample())
        with patch.dict(os.environ, {'CLOUD_READER_TOKEN': READER, 'CLOUD_DEMO_MODE': '1'}, clear=True):
            server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f'http://127.0.0.1:{server.server_port}'
                with self.assertRaises(HTTPError) as context:
                    urlopen(base + '/app.js')
                self.assertEqual(context.exception.code, 401)
                from urllib.request import Request
                with urlopen(Request(base + '/app.js', headers=READ_HEADERS)) as response:
                    self.assertIn(b'textContent', response.read())
                with urlopen(Request(base + '/api/dashboard', headers=READ_HEADERS)) as response:
                    self.assertEqual(json.load(response)['sensor_status']['state'], 'demo')
                with urlopen(Request(base + '/', headers=READ_HEADERS)) as response:
                    self.assertIn(b'Synthetic demonstration events only', response.read())
            finally:
                server.shutdown()
                server.server_close()

    def test_vercel_routes_cover_page_assets_api_and_health(self):
        config = json.loads((Path(__file__).resolve().parents[1] / 'vercel.json').read_text())
        routes = {rule['source']: rule['destination'] for rule in config['rewrites']}
        self.assertEqual(set(routes), {'/', '/app.js', '/style.css', '/api/dashboard', '/api/health', '/api/events'})
        self.assertTrue(all(destination.startswith('/api/index?route=') for destination in routes.values()))


if __name__ == '__main__':
    unittest.main()
