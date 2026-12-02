"""Polling Cowrie JSONL reader and local terminal dashboard."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from .soc import SOCService


def safe_event(record):
    """Keep display fields only; authentication secrets never enter SOC state."""
    if not isinstance(record, dict) or not isinstance(record.get('eventid'), str) or not isinstance(record.get('timestamp'), str):
        raise ValueError('invalid Cowrie event')
    result = {key: record[key] for key in ('eventid', 'timestamp', 'session', 'input', 'username', 'src_ip')
              if isinstance(record.get(key), str)}
    if record['eventid'] != 'cowrie.command.input':
        result.pop('input', None)
    elif 'input' in result:
        result['input'] = re.sub(r'(?i)\b(password|passwd|token|secret)\s*=\s*([^\s;]+)',
                                 r'\1=[REDACTED]', result['input'])
        result['input'] = re.sub(r'(?i)(--(?:password|token|secret)\s+)(\S+)',
                                 r'\1[REDACTED]', result['input'])
    return result


class LiveLogReader:
    """Incremental, read-only reader with durable offset and dedup fingerprints.

    State contains sanitized events only. Offset advances after a complete line;
    partial lines are retried. A rotated inode or truncated file starts at zero.
    Hashes prevent duplicate replay when a copied/snapshotted file replaces the
    source or the reader restarts. Identical raw lines are intentionally treated
    as duplicates; Cowrie normally gives each record its own timestamp.
    """
    def __init__(self, log_path, state_path):
        self.path, self.state_path = Path(log_path), Path(state_path)
        self.service = SOCService(source=str(self.path), synthetic=False)
        self.offset, self.identity, self.seen = 0, None, set()
        self.status, self.malformed = 'unknown', 0
        if self.state_path.exists():
            state = json.loads(self.state_path.read_text(encoding='utf-8'))
            self.offset = state['offset']
            self.identity = tuple(state['identity']) if state['identity'] is not None else None
            self.seen = set(state['seen'])
            self.malformed = state['malformed']
            for event in state['events']:
                self.service.ingest(event)

    def _save(self):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        state = dict(offset=self.offset, identity=self.identity, seen=sorted(self.seen),
                     malformed=self.malformed, events=self.service.events)
        temp = self.state_path.with_name(self.state_path.name + '.tmp')
        temp.write_text(json.dumps(state, ensure_ascii=True), encoding='utf-8')
        os.replace(temp, self.state_path)

    def poll(self):
        try:
            with self.path.open('rb') as stream:
                stat = os.fstat(stream.fileno())
                identity = (stat.st_dev, stat.st_ino)
                if identity != self.identity or stat.st_size < self.offset:
                    self.offset = 0
                    self.identity = identity
                stream.seek(self.offset)
                changed = False
                while True:
                    raw = stream.readline()
                    if not raw or not raw.endswith(b'\n'):
                        break
                    self.offset = stream.tell()
                    digest = hashlib.sha256(raw).hexdigest()
                    if digest in self.seen:
                        continue
                    self.seen.add(digest)
                    changed = True
                    try:
                        event = safe_event(json.loads(raw.decode('utf-8')))
                        self.service.ingest(event)
                    except (UnicodeError, ValueError, TypeError, KeyError):
                        self.malformed += 1
                self.status = 'reading' if time.time() - stat.st_mtime <= 10 else 'stale'
                self._save()
                return changed
        except (FileNotFoundError, PermissionError, OSError):
            self.status = 'unavailable'
            return False

    def dashboard(self):
        view = self.service.dashboard()
        view['sensor_status']['state'] = self.status
        view['sensor_status']['malformed_lines'] = self.malformed
        return view


def render_terminal(view):
    """ASCII escaped command text prevents terminal control sequences."""
    state = view['sensor_status']
    lines = [f"Cowrie SOC | {state['state']} | events={state['event_count']} "
             f"sessions={len(view['session_timelines'])} active={len(view['active_sessions'])} "
             f"commands={len(view['command_timeline'])} alerts={len(view['probe_alerts'])}"]
    for session, entries in view['session_timelines'].items():
        lines.append(f"session {ascii(session)}: " + ', '.join(ascii(e['eventid']) for e in entries))
    for login in view['login_timeline'][-12:]:
        lines.append(f"{ascii(login['timestamp'])} {login['eventid']} session={ascii(login['session'])} "
                     f"user={ascii(login['username'])} source={ascii(login['src_ip'])}")
    for row in view['command_timeline'][-12:]:
        lines.append(f"{ascii(row['timestamp'])} {ascii(row['session'])} command {ascii(row['command'])[:180]}")
    for alert in view['probe_alerts'][-12:]:
        lines.append(f"{alert['rule_id']} {ascii(alert['session'])} confidence={alert['confidence']} "
                     f"classification={alert['classification']} evidence={alert['evidence']} "
                     f"explanation={alert['explanation']}")
    for audit in view['auditor_outcomes'][-1:]:
        lines.append(f"auditor {audit['overall']} {audit['contracts']}")
    return '\n'.join(lines)


def export_sanitized_events(reader, destination):
    """Atomic JSONL handoff for the Windows dashboard; never exports raw logs."""
    destination = Path(destination)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',
                                         dir=destination.parent, prefix='.soc-events-',
                                         delete=False) as stream:
            temporary = Path(stream.name)
            os.chmod(temporary, 0o600)
            for event in reader.service.events:
                stream.write(json.dumps(event, ensure_ascii=True, separators=(',', ':')) + '\n')
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def try_export(reader, destination, *, output=sys.stderr):
    """Report an inaccessible destination without stopping log ingestion."""
    try:
        export_sanitized_events(reader, destination)
    except OSError as exc:
        reason = 'read-only filesystem' if getattr(exc, 'errno', None) == 30 else type(exc).__name__
        print(f'SOC export: {reason} at {destination}; use a private writable Kali runtime path',
              file=output, flush=True)
        return False
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description='Local read-only Cowrie SOC monitor')
    parser.add_argument('--log', required=True)
    parser.add_argument('--state', required=True)
    parser.add_argument('--audit', help='optional JSON report from the independent SSH auditor')
    parser.add_argument('--export-events', help='atomic sanitized JSONL export for a local browser dashboard')
    parser.add_argument('--interval', type=float, default=1.0)
    args = parser.parse_args(argv)
    if args.interval <= 0:
        parser.error('--interval must be positive')
    reader = LiveLogReader(args.log, args.state)
    next_export_attempt = 0.0
    export_failed = False
    while True:
        reader.poll()
        if args.export_events and reader.status == 'reading' and time.monotonic() >= next_export_attempt:
            ok = try_export(reader, args.export_events)
            if ok and export_failed:
                print('SOC export: recovered', file=sys.stderr, flush=True)
            export_failed = not ok
            next_export_attempt = time.monotonic() + (15 if export_failed else args.interval)
        if args.audit:
            try:
                report = json.loads(Path(args.audit).read_text(encoding='utf-8'))
                if isinstance(report, dict) and 'contracts' in report and 'overall' in report:
                    reader.service.audits = [{'source': args.audit, 'report': report}]
            except (OSError, ValueError):
                reader.service.audits = []
        print(render_terminal(reader.dashboard()), flush=True)
        time.sleep(args.interval)


if __name__ == '__main__':
    main()
