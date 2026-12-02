"""Local browser API for the existing sanitized SOC reader."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from urllib.parse import urlsplit

from .soc_live import LiveLogReader

ASSETS = Path(__file__).with_name('web')


class DashboardBackend:
    def __init__(self, log_path, state_path, audit_path=None):
        self.reader = LiveLogReader(log_path, state_path)
        self.audit_path = Path(audit_path) if audit_path else None
        self.lock = threading.RLock()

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
    args = parser.parse_args(argv)
    server = create_server(DashboardBackend(args.log, args.state, args.audit), port=args.port)
    print(f'SOC dashboard: http://127.0.0.1:{server.server_port}/', flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
