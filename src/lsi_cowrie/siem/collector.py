"""Bounded incremental collector for the existing Cowrie/sanitized JSONL path."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import time

from .normalize import audit_summary, normalize_record
from .storage import SIEMStore
from .detection import detect_findings
from ..bruteforce_detector import DetectionConfig

MAX_LINE = 16384


def _prefix_digest(stream, length):
    stream.seek(0)
    digest = hashlib.sha256()
    remaining = length
    while remaining:
        block = stream.read(min(65536, remaining))
        if not block:
            break
        digest.update(block)
        remaining -= len(block)
    return digest.hexdigest() if remaining == 0 else None


class SIEMCollector:
    def __init__(self, log_path, store, *, key, batch_size=200, audit_path=None,
                 synthetic=False, detection_config=None):
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or not 1 <= batch_size <= 1000:
            raise ValueError('batch_size must be 1..1000')
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError('LSI_SIEM_KEY must be at least 32 bytes')
        self.path = Path(log_path).resolve()
        self.store = store
        self.key = key
        self.batch_size = batch_size
        self.audit_path = Path(audit_path) if audit_path else None
        self.synthetic = bool(synthetic)
        self.detection_config = detection_config or DetectionConfig()

    def collect_once(self):
        previous = self.store.checkpoint(self.path)
        try:
            with self.path.open('rb') as stream:
                stat = os.fstat(stream.fileno())
                identity = f'{stat.st_dev}:{stat.st_ino}'
                offset = previous['byte_offset'] if previous else 0
                if previous and offset:
                    # An atomic snapshot replacement can retain the same prefix.
                    expected = previous['prefix_digest'] if previous else None
                    offset = offset if expected and _prefix_digest(stream, offset) == expected else 0
                stream.seek(offset)
                events, malformed, lines = [], 0, 0
                ingested_at = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
                while lines < self.batch_size:
                    start = stream.tell()
                    raw = stream.readline(MAX_LINE + 1)
                    if not raw:
                        break
                    if len(raw) > MAX_LINE:
                        # Discard an oversized line in bounded reads; retry partial tail.
                        while raw and not raw.endswith(b'\n'):
                            raw = stream.readline(MAX_LINE + 1)
                        if not raw:
                            stream.seek(start)
                            break
                        malformed += 1
                        lines += 1
                        continue
                    if not raw.endswith(b'\n'):
                        stream.seek(start)
                        break
                    lines += 1
                    try:
                        record = json.loads(raw.decode('utf-8'))
                        event = normalize_record(record, key=self.key, ingested_at=ingested_at)
                        if event:
                            event['synthetic'] = int(self.synthetic)
                            events.append(event)
                    except (UnicodeError, ValueError, TypeError, KeyError):
                        malformed += 1
                offset = stream.tell()
                digest = _prefix_digest(stream, offset)
                checkpoint = {'source_path': str(self.path), 'file_identity': identity,
                              'byte_offset': offset, 'prefix_digest': digest,
                              'last_success': ingested_at,
                              'error_count': (previous['error_count'] if previous else 0) + malformed}
                inserted, alerts = self.store.ingest(events, checkpoint,
                    lambda conn, new: detect_findings(conn, new, self.detection_config))
                audit_added = self._collect_audit()
                return {'state': 'reading', 'lines': lines, 'inserted': inserted,
                        'alerts_generated': alerts, 'malformed': malformed, 'audit_added': audit_added}
        except (FileNotFoundError, PermissionError, OSError):
            self.store.record_error(self.path)
            return {'state': 'unavailable', 'lines': 0, 'inserted': 0,
                    'alerts_generated': 0, 'malformed': 0, 'audit_added': False}

    def _collect_audit(self):
        if not self.audit_path:
            return False
        try:
            with self.audit_path.open('rb') as stream:
                raw = stream.read(1048577)
            if len(raw) > 1048576:
                return False
            summary = audit_summary(json.loads(raw.decode('utf-8')))
        except (OSError, UnicodeError, ValueError):
            return False
        audit_id = hashlib.sha256(raw).hexdigest()
        return self.store.add_audit(summary, audit_id, synthetic=self.synthetic)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Local LSI-SIEM collector')
    parser.add_argument('--log', required=True, help='Cowrie JSONL or existing sanitized Windows export')
    parser.add_argument('--db', help='SQLite path outside the repository')
    parser.add_argument('--audit', help='optional independent C1-C6 JSON report')
    parser.add_argument('--batch-size', type=int, default=200)
    parser.add_argument('--retention-days', type=int, default=14)
    parser.add_argument('--interval', type=float, default=2.0)
    parser.add_argument('--synthetic-fixture', action='store_true', help='label all imported records as synthetic')
    parser.add_argument('--window-seconds', type=int, default=60)
    parser.add_argument('--failure-threshold', type=int, default=5)
    parser.add_argument('--auth-rate-threshold', type=int, default=10)
    parser.add_argument('--cooldown-seconds', type=int, default=60)
    args = parser.parse_args(argv)
    if args.interval < 1:
        parser.error('--interval must be at least one second')
    key = os.environ.get('LSI_SIEM_KEY', '').encode()
    if len(key) < 32:
        parser.error('set LSI_SIEM_KEY to a private, stable value of at least 32 bytes')
    store = SIEMStore(args.db, retention_days=args.retention_days)
    try:
        detection = DetectionConfig(window_seconds=args.window_seconds, failures=args.failure_threshold,
                                    high_frequency=args.auth_rate_threshold,
                                    cooldown_seconds=args.cooldown_seconds)
    except ValueError as exc:
        parser.error(str(exc))
    collector = SIEMCollector(args.log, store, key=key, batch_size=args.batch_size,
                              audit_path=args.audit, synthetic=args.synthetic_fixture,
                              detection_config=detection)
    last_prune = 0.0
    try:
        while True:
            result = collector.collect_once()
            print(f"SIEM collector: {result['state']} lines={result['lines']} new={result['inserted']} "
                  f"alerts={result['alerts_generated']} malformed={result['malformed']}", flush=True)
            if time.monotonic() - last_prune > 3600:
                store.prune()
                last_prune = time.monotonic()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print('SIEM collector stopped', flush=True)


if __name__ == '__main__':
    main()
