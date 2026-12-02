"""Local browser API for the existing sanitized SOC reader."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from urllib.parse import urlsplit

from .soc_live import LiveLogReader
from .parallel_analyzer import ParallelEventAnalyzer
from .bruteforce_detector import BruteForceDetector

ASSETS = Path(__file__).with_name('web')


class DashboardBackend:
    def __init__(self, log_path, state_path, audit_path=None, *, workers=2, chunk_size=256, benchmark_path=None):
        self.reader = LiveLogReader(log_path, state_path)
        self.audit_path = Path(audit_path) if audit_path else None
        self.benchmark_path = Path(benchmark_path) if benchmark_path else None
        self.lock = threading.RLock()
        self.analysis = ParallelEventAnalyzer(workers, chunk_size)
        self.detector = BruteForceDetector()
        self.executor = ThreadPoolExecutor(max_workers=1)
        self.future = None
        self.submitted_count = 0
        self.threat = None

    def _analyze(self, events):
        normalized, timing = self.analysis.analyze(events)
        auth = [e for e in normalized if e['eventid'].startswith('cowrie.login.')]
        alerts = self.detector.detect(normalized)
        sources = {}
        activity = {}
        for event in auth:
            source = event.get('src_ip')
            if source:
                sources[source] = sources.get(source, 0) + 1
            bucket = int(event['timestamp'] // 60 * 60)
            activity[bucket] = activity.get(bucket, 0) + 1
        rules = {}
        for alert in alerts:
            rules[alert['rule_id']] = rules.get(alert['rule_id'], 0) + 1
        duration = max(1.0, auth[-1]['timestamp'] - auth[0]['timestamp']) if auth else 0.0
        return {'status': 'ready', 'synthetic': False,
                'total_attempts': len(auth),
                'failures': sum(e['eventid'] == 'cowrie.login.failed' for e in auth),
                'attempts_per_second': len(auth) / duration if duration else 0.0,
                'workers_used_last_batch': timing['workers'], 'distinct_sources': len(sources),
                'alerts': alerts, 'activity_over_time': [{'timestamp': key, 'count': value} for key, value in sorted(activity.items())],
                'attempts_by_source': [{'source': key, 'count': value} for key, value in sorted(sources.items())],
                'alerts_by_rule': [{'rule_id': key, 'count': value} for key, value in sorted(rules.items())],
                'processing': timing,
                'benchmark': None}

    def close(self):
        self.executor.shutdown(wait=True, cancel_futures=True)
        self.analysis.close()

    def snapshot(self):
        with self.lock:
            self.reader.poll()
            self.reader.service.audits = []
            if self.audit_path:
                try:
                    report = json.loads(self.audit_path.read_text(encoding='utf-8'))
                    if isinstance(report, dict) and 'overall' in report and 'contracts' in report:
                        self.reader.service.add_audit(report, source='independent-ssh-auditor')
                except (OSError, ValueError):
                    pass
            view = self.reader.dashboard()
            count = len(self.reader.service.events)
            if self.future is not None and self.future.done():
                try:
                    self.threat = self.future.result()
                except Exception:
                    self.threat = {'status': 'error', 'synthetic': False, 'alerts': [], 'benchmark': None}
                self.future = None
            if count != self.submitted_count and self.future is None:
                self.submitted_count = count
                self.future = self.executor.submit(self._analyze, list(self.reader.service.events))
            threat = dict(self.threat or {'status': 'waiting', 'synthetic': False,
                                          'alerts': [], 'benchmark': None})
            threat['active_workers'] = self.analysis.workers if self.future is not None else 0
            if self.future is not None:
                threat['status'] = 'analyzing'
            if self.benchmark_path:
                try:
                    benchmark = json.loads(self.benchmark_path.read_text(encoding='utf-8'))
                    if benchmark.get('synthetic') is True and isinstance(benchmark.get('results'), list):
                        threat['benchmark'] = {'synthetic': True, 'results': benchmark['results']}
                except (OSError, ValueError, AttributeError):
                    pass
            view['parallel_threat_intelligence'] = threat
            view['latest_auditor'] = view['auditor_outcomes'][-1] if view['auditor_outcomes'] else None
            view['counts'] = {'active_sessions': len(view['active_sessions']),
                              'completed_sessions': sum(1 for entries in view['session_timelines'].values()
                                                        if any(item['eventid'] == 'cowrie.session.closed' for item in entries)),
                              'commands': len(view['command_timeline']), 'alerts': len(view['probe_alerts'])}
            return view


def make_handler(backend):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == '/api/dashboard':
                payload = json.dumps(backend.snapshot(), ensure_ascii=True, allow_nan=False).encode('utf-8')
                content_type = 'application/json; charset=utf-8'
            elif path in ('/', '/index.html', '/app.js', '/style.css'):
                name = 'index.html' if path == '/' else path.lstrip('/')
                payload = (ASSETS / name).read_bytes()
                content_type = {'index.html': 'text/html; charset=utf-8', 'app.js': 'text/javascript; charset=utf-8',
                                'style.css': 'text/css; charset=utf-8'}[name]
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            pass

    return Handler


def create_server(backend, host='127.0.0.1', port=8765):
    if host not in ('127.0.0.1', 'localhost', '::1'):
        raise ValueError('SOC dashboard must bind to localhost')
    return ThreadingHTTPServer((host, port), make_handler(backend))


def main(argv=None):
    parser = argparse.ArgumentParser(description='Local LSI-Cowrie visual SOC dashboard')
    parser.add_argument('--log', required=True, help='sanitized JSONL export from Kali')
    parser.add_argument('--state', required=True, help='local SOC recovery state')
    parser.add_argument('--audit', help='optional actual independent-auditor JSON report')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--workers', type=int, default=2)
    parser.add_argument('--chunk-size', type=int, default=256)
    parser.add_argument('--benchmark', help='optional separate synthetic benchmark JSON; labeled synthetic in dashboard')
    args = parser.parse_args(argv)
    backend = DashboardBackend(args.log, args.state, args.audit, workers=args.workers,
                               chunk_size=args.chunk_size, benchmark_path=args.benchmark)
    server = create_server(backend, port=args.port)
    print(f'SOC dashboard: http://127.0.0.1:{server.server_port}/', flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        backend.close()


if __name__ == '__main__':
    main()
