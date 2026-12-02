"""Vercel-compatible SOC endpoint. Cloud records are strictly allowlisted aliases."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

from .soc import SOCService
from .parallel_analyzer import normalize_events
from .bruteforce_detector import BruteForceDetector

ASSETS = Path(__file__).with_name('web')
KINDS = frozenset(('cowrie.session.connect', 'cowrie.session.closed', 'cowrie.login.failed',
                   'cowrie.login.success', 'cowrie.command.input'))
COMMANDS = frozenset(('uname -a', 'uptime', 'date -u', 'free -m', 'ps aux', 'ps -ef',
                      'who', 'w', 'cat /proc/version', 'cat /proc/uptime', 'cat /proc/meminfo'))
ALIAS = re.compile(r'^(?:source|session)-[0-9a-f]{16}$')
EVENT_ID = re.compile(r'^[0-9a-f]{64}$')
MAX_BODY = 65536
MAX_BATCH = 100


def _configured(env):
    return (env.get('CLOUD_LIVE_ENABLED') == '1' and
            len(env.get('CLOUD_INGEST_TOKEN', '')) >= 32 and
            len(env.get('CLOUD_READER_TOKEN', '')) >= 32 and
            env.get('CLOUD_INGEST_TOKEN') != env.get('CLOUD_READER_TOKEN') and
            bool(env.get('UPSTASH_REDIS_REST_URL')) and bool(env.get('UPSTASH_REDIS_REST_TOKEN')))


def _authorized(headers, env, role):
    expected = env.get('CLOUD_INGEST_TOKEN' if role == 'ingest' else 'CLOUD_READER_TOKEN', '')
    if len(expected) < 32:
        return False
    supplied = headers.get('Authorization', '')
    if role == 'ingest':
        return supplied.startswith('Bearer ') and hmac.compare_digest(supplied[7:], expected)
    if not supplied.startswith('Basic '):
        return False
    try:
        decoded = base64.b64decode(supplied[6:], validate=True).decode('utf-8')
    except (ValueError, UnicodeError):
        return False
    return decoded.startswith('viewer:') and hmac.compare_digest(decoded[7:], expected)


def validate_event(value, now=None):
    """Reject extra fields, raw IPs, usernames and arbitrary command text."""
    if not isinstance(value, dict) or set(value) - {'id', 'eventid', 'timestamp', 'session', 'src_ip', 'input'}:
        raise ValueError('invalid event fields')
    if value.get('eventid') not in KINDS or not isinstance(value.get('id'), str) or not EVENT_ID.fullmatch(value['id']):
        raise ValueError('invalid event identity')
    stamp = value.get('timestamp')
    if not isinstance(stamp, str) or len(stamp) > 40:
        raise ValueError('invalid event timestamp')
    try:
        parsed = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError('timezone required')
        epoch = parsed.timestamp()
    except (ValueError, OverflowError):
        raise ValueError('invalid event timestamp') from None
    current = time.time() if now is None else now
    if epoch > current + 300 or epoch < current - 7 * 86400:
        raise ValueError('event timestamp outside accepted range')
    for key in ('session', 'src_ip'):
        if key in value and (not isinstance(value[key], str) or not ALIAS.fullmatch(value[key]) or
                             not value[key].startswith('session-' if key == 'session' else 'source-')):
            raise ValueError('invalid alias')
    if value['eventid'] == 'cowrie.command.input':
        if value.get('input') not in COMMANDS:
            raise ValueError('unsupported command')
    elif 'input' in value:
        raise ValueError('unexpected command')
    if value['eventid'].startswith('cowrie.login.') and 'src_ip' not in value and 'session' not in value:
        raise ValueError('authentication event lacks correlation')
    return dict(value)


class UpstashStore:
    """Redis REST storage. Lua makes rate check, dedup and append atomic."""
    SCRIPT = """
local count=redis.call('INCR',KEYS[2])
if count==1 then redis.call('EXPIRE',KEYS[2],60) end
if count>12 then return -1 end
local added=0
for i=1,#ARGV-1,2 do
  if redis.call('SET',KEYS[3+math.floor((i-1)/2)],'1','NX','EX',604800) then
    redis.call('ZADD',KEYS[1],ARGV[i],ARGV[i+1])
    added=added+1
  end
end
if added>0 then
  redis.call('ZREMRANGEBYRANK',KEYS[1],0,-1001)
  redis.call('EXPIRE',KEYS[1],604800)
  redis.call('SET',KEYS[#KEYS],ARGV[#ARGV])
  redis.call('EXPIRE',KEYS[#KEYS],604800)
end
return added
"""

    def __init__(self, url, token):
        if not url.startswith('https://') or not token:
            raise ValueError('storage configuration unavailable')
        self.url, self.token = url.rstrip('/'), token

    def _command(self, command):
        request = Request(self.url, data=json.dumps(command, separators=(',', ':')).encode(),
                          headers={'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'},
                          method='POST')
        with urlopen(request, timeout=5) as response:
            payload = json.load(response)
        if not isinstance(payload, dict) or payload.get('error'):
            raise RuntimeError('storage operation failed')
        return payload.get('result')

    def append(self, events, now):
        minute = int(now // 60)
        keys = ['lsi:soc:events', f'lsi:soc:rate:{minute}']
        keys += ['lsi:soc:id:' + event['id'] for event in events]
        keys.append('lsi:soc:last_ingest')
        arguments = []
        for index, event in enumerate(events):
            arguments.extend((str(now + index / 100000), json.dumps(event, separators=(',', ':'), sort_keys=True)))
        arguments.append(str(now))
        return self._command(['EVAL', self.SCRIPT, len(keys), *keys, *arguments])

    def read(self):
        raw = self._command(['ZREVRANGE', 'lsi:soc:events', 0, 499]) or []
        last = self._command(['GET', 'lsi:soc:last_ingest'])
        return [json.loads(item) for item in reversed(raw)], float(last) if last else None


def _demo_events():
    stamp = '2026-01-01T00:00:00Z'
    return [{'eventid': 'cowrie.session.connect', 'timestamp': stamp, 'session': 'synthetic-session'},
            {'eventid': 'cowrie.login.failed', 'timestamp': stamp, 'session': 'synthetic-session', 'src_ip': 'synthetic-source'},
            {'eventid': 'cowrie.command.input', 'timestamp': stamp, 'session': 'synthetic-session', 'input': 'uname -a'}]


def build_dashboard(events, *, synthetic=False, last_ingested_at=None, now=None):
    service = SOCService(source='synthetic fixture' if synthetic else 'cloud sanitized events', synthetic=synthetic)
    for event in events:
        service.ingest({key: value for key, value in event.items() if key != 'id'})
    view = service.dashboard()
    current = time.time() if now is None else now
    state = ('demo' if synthetic else 'unavailable' if last_ingested_at is None else
             'reading' if current - last_ingested_at <= 60 else 'stale')
    view['sensor_status'].update(state=state, last_ingested_at=last_ingested_at,
                                 last_event_at=events[-1]['timestamp'] if events else None)
    view['latest_auditor'] = None
    view['counts'] = {'active_sessions': len(view['active_sessions']),
                      'completed_sessions': sum(any(e['eventid'] == 'cowrie.session.closed' for e in rows)
                                                for rows in view['session_timelines'].values()),
                      'commands': len(view['command_timeline']), 'alerts': len(view['probe_alerts'])}
    normalized = normalize_events(events)
    auth = [e for e in normalized if e['eventid'].startswith('cowrie.login.')]
    alerts = BruteForceDetector().detect(normalized)
    by_source, activity, by_rule = {}, {}, {}
    for event in auth:
        source = event.get('src_ip')
        if source:
            by_source[source] = by_source.get(source, 0) + 1
        bucket = int(event['timestamp'] // 60 * 60)
        activity[bucket] = activity.get(bucket, 0) + 1
    for alert in alerts:
        by_rule[alert['rule_id']] = by_rule.get(alert['rule_id'], 0) + 1
    span = max(1.0, auth[-1]['timestamp'] - auth[0]['timestamp']) if auth else 0
    view['parallel_threat_intelligence'] = {
        'status': 'ready' if events else 'waiting', 'synthetic': synthetic,
        'total_attempts': len(auth), 'failures': sum(e['eventid'] == 'cowrie.login.failed' for e in auth),
        'attempts_per_second': len(auth) / span if span else 0.0,
        'active_workers': 0, 'distinct_sources': len(by_source), 'alerts': alerts,
        'activity_over_time': [{'timestamp': k, 'count': v} for k, v in sorted(activity.items())],
        'attempts_by_source': [{'source': k, 'count': v} for k, v in sorted(by_source.items())],
        'alerts_by_rule': [{'rule_id': k, 'count': v} for k, v in sorted(by_rule.items())],
        'processing': {'mode': 'sequential', 'workers': 1, 'duration_ms': None}, 'benchmark': None}
    return view


def handle_request(method, route, headers, body=b'', *, env=None, store=None, now=None):
    env = os.environ if env is None else env
    now = time.time() if now is None else now
    common = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
              'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY'}

    def reply(status, payload, content_type='application/json; charset=utf-8', extra=None):
        data = payload if isinstance(payload, bytes) else json.dumps(payload, allow_nan=False).encode()
        return status, dict(common, **({'Content-Type': content_type} | (extra or {}))), data

    if route == 'health' and method == 'GET':
        return reply(200, {'service': 'lsi-cowrie-soc', 'status': 'available',
                           'demo_enabled': env.get('CLOUD_DEMO_MODE') == '1',
                           'live_configured': _configured(env)})
    if route == 'events':
        if method != 'POST':
            return reply(405, {'error': 'method not allowed'})
        if not _authorized(headers, env, 'ingest'):
            return reply(401, {'error': 'unauthorized'})
        if not _configured(env):
            return reply(503, {'error': 'live ingestion disabled or incomplete'})
        if not isinstance(body, bytes) or len(body) > MAX_BODY:
            return reply(413, {'error': 'request too large'})
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict) or set(payload) != {'events'} or not isinstance(payload['events'], list) or not 1 <= len(payload['events']) <= MAX_BATCH:
                raise ValueError('invalid batch')
            events = [validate_event(event, now) for event in payload['events']]
        except (ValueError, UnicodeError, TypeError):
            return reply(400, {'error': 'invalid sanitized event batch'})
        try:
            storage = store or UpstashStore(env['UPSTASH_REDIS_REST_URL'], env['UPSTASH_REDIS_REST_TOKEN'])
            added = storage.append(events, now)
        except Exception:
            return reply(503, {'error': 'storage unavailable'})
        if added == -1:
            return reply(429, {'error': 'rate limit exceeded'}, extra={'Retry-After': '60'})
        return reply(200, {'accepted': int(added), 'duplicates': len(events) - int(added)})
    if method != 'GET' or route not in ('home', 'app', 'style', 'dashboard'):
        return reply(404, {'error': 'not found'})
    if not _authorized(headers, env, 'reader'):
        return reply(401, {'error': 'authentication required'}, extra={'WWW-Authenticate': 'Basic realm="LSI-Cowrie SOC"'})
    if route in ('home', 'app', 'style'):
        name, mime = {'home': ('index.html', 'text/html; charset=utf-8'),
                      'app': ('app.js', 'text/javascript; charset=utf-8'),
                      'style': ('style.css', 'text/css; charset=utf-8')}[route]
        data = (ASSETS / name).read_bytes()
        if route == 'home':
            data = data.replace(b'LOCAL / READ-ONLY', b'CLOUD / READ-ONLY')
            data = data.replace(b'LOCAL BLUE TEAM DASHBOARD', b'PROTECTED CLOUD DASHBOARD')
            if env.get('CLOUD_DEMO_MODE') == '1' and env.get('CLOUD_LIVE_ENABLED') != '1':
                data = data.replace(b'Observed SSH activity from the LSI-Cowrie development sensor. Every event traces back to the local log stream.',
                                    b'Synthetic demonstration events only. No live Cowrie activity is shown.')
            else:
                data = data.replace(b'Every event traces back to the local log stream.',
                                    b'Events come from the authenticated sanitized cloud feed.')
        return reply(200, data, mime, {'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'"})
    if env.get('CLOUD_DEMO_MODE') == '1' and env.get('CLOUD_LIVE_ENABLED') != '1':
        view = build_dashboard(_demo_events(), synthetic=True, now=now)
    elif _configured(env):
        try:
            storage = store or UpstashStore(env['UPSTASH_REDIS_REST_URL'], env['UPSTASH_REDIS_REST_TOKEN'])
            events, last = storage.read()
            view = build_dashboard(events, last_ingested_at=last, now=now)
        except Exception:
            view = build_dashboard([], now=now)
    else:
        view = build_dashboard([], now=now)
    return reply(200, view)


class handler(BaseHTTPRequestHandler):
    def _serve(self, method):
        path = urlsplit(self.path)
        route = parse_qs(path.query).get('route', [''])[0]
        if path.path == '/api/health':
            route = 'health'
        elif path.path == '/api/dashboard':
            route = 'dashboard'
        elif path.path == '/api/events':
            route = 'events'
        elif path.path in ('/', '/app.js', '/style.css'):
            route = {'/': 'home', '/app.js': 'app', '/style.css': 'style'}[path.path]
        length = self.headers.get('Content-Length', '0')
        try:
            size = int(length)
        except ValueError:
            size = MAX_BODY + 1
        if size < 0 or size > MAX_BODY:
            status, headers, data = 413, {'Content-Type': 'application/json'}, b'{"error":"request too large"}'
        else:
            status, headers, data = handle_request(method, route, self.headers,
                                                    self.rfile.read(size) if method == 'POST' else b'')
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._serve('GET')

    def do_POST(self):
        self._serve('POST')

    def log_message(self, *_):
        pass


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Local Vercel SOC API preview')
    parser.add_argument('--port', type=int, default=8766)
    args = parser.parse_args(argv)
    server = ThreadingHTTPServer(('127.0.0.1', args.port), handler)
    print(f'Cloud SOC preview: http://127.0.0.1:{server.server_port}/', flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
