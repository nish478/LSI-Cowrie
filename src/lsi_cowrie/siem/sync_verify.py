"""Read-only aggregate verification across sanitized JSONL and SIEM SQLite."""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3


ALLOWED = {'eventid', 'timestamp', 'session', 'input', 'username', 'src_ip'}


def jsonl_counts(path):
    file = Path(path)
    counts = Counter()
    last = None
    with file.open('rb') as stream:
        for raw in stream:
            if len(raw) > 16384 or not raw.endswith(b'\n'):
                raise ValueError('invalid sanitized JSONL framing')
            event = json.loads(raw)
            if (not isinstance(event, dict) or set(event) - ALLOWED
                    or not isinstance(event.get('eventid'), str)
                    or not isinstance(event.get('timestamp'), str)):
                raise ValueError('unexpected fields; supply only the sanitized export')
            stamp = datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00'))
            if stamp.tzinfo is None:
                raise ValueError('event timestamp must be timezone aware')
            last = max(last, stamp) if last else stamp
            counts[event['eventid']] += 1
    return {'bytes': file.stat().st_size, 'events': sum(counts.values()),
            'session_open_events': counts['cowrie.session.connect'],
            'session_close_events': counts['cowrie.session.closed'],
            'command_events': counts['cowrie.command.input'],
            'last_event_utc': last.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z') if last else None}


def sqlite_counts(path, source=None):
    file = Path(path).resolve()
    with closing(sqlite3.connect(file.as_uri() + '?mode=ro', uri=True, timeout=5)) as conn:
        one = lambda sql, params=(): conn.execute(sql, params).fetchone()[0]
        checkpoint = (one('SELECT last_success FROM ingestion_checkpoints WHERE source_path=?', (str(Path(source).resolve()),))
                      if source and one('SELECT COUNT(*) FROM ingestion_checkpoints WHERE source_path=?',
                                        (str(Path(source).resolve()),)) else None)
        return {'events': one('SELECT COUNT(*) FROM events'),
                'session_open_events': one("SELECT COUNT(*) FROM events WHERE event_type='cowrie.session.connect'"),
                'session_close_events': one("SELECT COUNT(*) FROM events WHERE event_type='cowrie.session.closed'"),
                'command_events': one("SELECT COUNT(*) FROM events WHERE event_type='cowrie.command.input'"),
                'open_session_rows': one('SELECT COUNT(*) FROM sessions WHERE opened_at IS NOT NULL AND closed_at IS NULL'),
                'closed_session_rows': one('SELECT COUNT(*) FROM sessions WHERE closed_at IS NOT NULL'),
                'last_event_utc': one('SELECT MAX(event_timestamp) FROM events'),
                'last_collector_scan_utc': checkpoint}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Print aggregate SOC sync counts without event payloads')
    sub = parser.add_subparsers(dest='kind', required=True)
    jsonl = sub.add_parser('jsonl')
    jsonl.add_argument('path')
    database = sub.add_parser('db')
    database.add_argument('path')
    database.add_argument('--source')
    args = parser.parse_args(argv)
    result = jsonl_counts(args.path) if args.kind == 'jsonl' else sqlite_counts(args.path, args.source)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
