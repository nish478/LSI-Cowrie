"""Bounded, read-only comparison of two separately configured sanitized feeds."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re

from .soc_live import safe_event
from .cloud_soc import COMMANDS as SAFE_COMMANDS

MAX_TAIL_BYTES = 1_048_576
MAX_LINE_BYTES = 16_384
MAX_ROWS = 50
KINDS = {'cowrie.command.input', 'cowrie.session.connect', 'cowrie.session.closed'}


def _timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def _safe_text(value, limit):
    if not isinstance(value, str):
        return ''
    value = re.sub(r'[\x00-\x1f\x7f]', ' ', value)
    value = re.sub(r'(?i)\b(password|passwd|token|secret)\s*=\s*([^\s;]+)',
                   r'\1=[REDACTED]', value)
    value = re.sub(r'(?i)(--(?:password|token|secret)\s+)(\S+)',
                   r'\1[REDACTED]', value)
    value = re.sub(r'(?i)\b(?:\d{1,3}\.){3}\d{1,3}\b', '[address]', value)
    return value[:limit]


def read_feed(path, label, *, now=None):
    """Read a bounded tail of a sanitized JSONL snapshot without storing it."""
    empty = {'source': label, 'status': 'DISCONNECTED', 'last_event': None,
             'commands': [], 'sessions': [], 'malformed': 0, 'note': 'Waiting for sanitized data',
             '_fingerprint': None}
    if not path:
        return empty
    current = datetime.now(timezone.utc) if now is None else now
    try:
        file = Path(path)
        with file.open('rb') as stream:
            stat = os.fstat(stream.fileno())
            start = max(0, stat.st_size - MAX_TAIL_BYTES)
            stream.seek(start)
            chunk = stream.read(MAX_TAIL_BYTES)
            if start:
                boundary = chunk.find(b'\n')
                chunk = chunk[boundary + 1:] if boundary >= 0 else b''
            raw_lines = chunk.splitlines(keepends=True)
    except (OSError, ValueError):
        return empty
    rows, seen, malformed = [], set(), 0
    for raw in raw_lines[-1000:]:
        if not raw.endswith(b'\n') or len(raw) > MAX_LINE_BYTES:
            malformed += 1
            continue
        digest = hashlib.sha256(raw).digest()
        if digest in seen:
            continue
        seen.add(digest)
        try:
            record = json.loads(raw)
            if not isinstance(record, dict) or record.get('target', label) != label:
                raise ValueError('source label mismatch')
            clean = safe_event(record)
            if clean['eventid'] not in KINDS:
                continue
            stamp = _timestamp(clean['timestamp'])
            if stamp is None or not isinstance(clean.get('session'), str):
                raise ValueError('missing timestamp or session')
            rows.append((stamp, clean))
        except (UnicodeError, ValueError, KeyError, TypeError):
            malformed += 1
    if not rows:
        return dict(empty, status='STALE', malformed=malformed,
                    note='No valid session or command events in the bounded source tail')
    rows.sort(key=lambda item: item[0])
    last = rows[-1][0]
    file_age = (current - datetime.fromtimestamp(stat.st_mtime, timezone.utc)).total_seconds()
    event_age = (current - last).total_seconds()
    # Recent file modification alone cannot establish a healthy upstream feed.
    live = -5 <= file_age <= 30 and -5 <= event_age <= 60
    sessions = {}
    commands = []
    for stamp, event in rows:
        sid = _safe_text(event['session'], 80)
        kind = event['eventid']
        if kind == 'cowrie.session.connect':
            sessions[sid] = {'session': sid, 'status': 'Observed connected',
                             'last_event': stamp.isoformat(), 'source': label}
        elif kind == 'cowrie.session.closed':
            sessions[sid] = {'session': sid, 'status': 'Observed disconnected',
                             'last_event': stamp.isoformat(), 'source': label}
        else:
            entered = event.get('input', '')
            commands.append({'timestamp': stamp.isoformat(), 'session': sid,
                             'command': entered if entered in SAFE_COMMANDS or entered == 'hostname'
                                        else '[command text omitted]',
                             'source': label})
    if not live:
        for session in sessions.values():
            if session['status'] == 'Observed connected':
                session['status'] = 'Last seen connected; current state unconfirmed'
    return {'source': label, 'status': 'LIVE' if live else 'STALE',
            'last_event': last.isoformat(), 'commands': commands[-MAX_ROWS:][::-1],
            'sessions': list(sessions.values())[-MAX_ROWS:][::-1], 'malformed': malformed,
            '_fingerprint': hashlib.sha256(chunk).hexdigest(),
            'note': 'Recent sanitized events observed' if live else 'Source or events are stale; current sessions unconfirmed'}


def comparison_view(stock_path, lsi_path, *, now=None):
    """Keep feeds separate and refuse configuration pointing both at one file."""
    if stock_path and lsi_path and Path(stock_path).resolve() == Path(lsi_path).resolve():
        raise ValueError('Stock and LSI event sources must be different files')
    stock = read_feed(stock_path, 'stock', now=now)
    lsi = read_feed(lsi_path, 'lsi', now=now)
    if stock['_fingerprint'] is not None and stock['_fingerprint'] == lsi['_fingerprint']:
        raise ValueError('Stock and LSI event sources contain identical data')
    common = sorted(({row['command'] for row in stock['commands']} &
                     {row['command'] for row in lsi['commands']}) - {'[command text omitted]'})
    return {'stock': stock, 'lsi': lsi, 'common_commands': common}
