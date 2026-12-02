"""Stable sanitized JSONL export for future external SIEM adapters."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import tempfile

from .storage import SIEMStore

FIELDS = frozenset(('event_id', 'event_timestamp', 'ingested_at', 'session_id', 'category',
                    'event_type', 'source_id', 'severity', 'rule_id', 'description',
                    'subsystem', 'command', 'synthetic'))


def export_events(store, destination, *, mapping=None, limit=500):
    if mapping is None:
        mapping = {field: field for field in sorted(FIELDS)}
    if (not isinstance(mapping, dict) or not mapping or any(
            source not in FIELDS or not isinstance(target, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,63}', target)
            for source, target in mapping.items()) or len(set(mapping.values())) != len(mapping)):
        raise ValueError('mapping must use distinct safe names for approved fields')
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=path.parent,
                                         prefix='.siem-export-', delete=False) as stream:
            temporary = Path(stream.name)
            os.chmod(temporary, 0o600)
            for event in reversed(store.query_events(limit=limit)):
                stream.write(json.dumps({target: event[source] for source, target in mapping.items()},
                                        separators=(',', ':'), ensure_ascii=True) + '\n')
        os.replace(temporary, path)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Export local sanitized SIEM events as JSONL')
    parser.add_argument('--db')
    parser.add_argument('--output', required=True)
    parser.add_argument('--mapping', help='optional JSON object of approved source field to output field')
    parser.add_argument('--limit', type=int, default=500)
    args = parser.parse_args(argv)
    mapping = json.loads(Path(args.mapping).read_text(encoding='utf-8')) if args.mapping else None
    export_events(SIEMStore(args.db), args.output, mapping=mapping, limit=args.limit)


if __name__ == '__main__':
    main()
