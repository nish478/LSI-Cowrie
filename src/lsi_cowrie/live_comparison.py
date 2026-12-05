"""Bounded, read-only comparison of two separately configured sanitized feeds."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import re

from .soc_live import safe_event
from .cloud_soc import COMMANDS as SAFE_COMMANDS
from .siem.dashboard import transfer_status_view

MAX_TAIL_BYTES = 1_048_576
MAX_LINE_BYTES = 16_384
MAX_ROWS = 50
ACTIVE_WINDOW_SECONDS = 60
KINDS = {'cowrie.command.input', 'cowrie.session.connect', 'cowrie.session.closed',
         'cowrie.login.success', 'cowrie.login.failed'}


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
    return html.escape(value[:limit], quote=True)


def read_feed(path, label, *, now=None, transfer_status_path=None):
    """Read a bounded tail of a sanitized JSONL snapshot without storing it."""
    empty = {'source': label, 'status': 'DISCONNECTED', 'session_status': 'NO ACTIVE SESSION',
             'active_count': 0, 'last_event': None,
             'commands': [], 'sessions': [], 'malformed': 0, 'note': 'Waiting for sanitized data',
             'error': 'source_not_configured' if not path else 'source_file_missing',
             'last_successful_transfer': None, 'last_local_file_update': None,
             'transfer_health': 'unavailable',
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
    except FileNotFoundError:
        return empty
    except (OSError, ValueError):
        return dict(empty, error='source_unreadable', note='Sanitized source cannot be read')
    has_status = bool(transfer_status_path and Path(transfer_status_path).is_file())
    transfer = transfer_status_view(transfer_status_path, now=current) if has_status else None
    transfer_health = transfer['health'] if transfer else 'unavailable'
    last_success = transfer['last_success_utc'] if transfer else None
    local_update = datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()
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
                    error='no_valid_events', transfer_health=transfer_health,
                    last_successful_transfer=last_success, last_local_file_update=local_update,
                    note='No valid Cowrie events in the bounded source tail')
    rows.sort(key=lambda item: item[0])
    last = rows[-1][0]
    file_age = (current - datetime.fromtimestamp(stat.st_mtime, timezone.utc)).total_seconds()
    event_age = (current - last).total_seconds()
    # Recent file modification alone cannot establish a healthy upstream feed.
    if has_status:
        healthy = transfer_health == 'healthy'
    else:
        healthy = -5 <= file_age <= 30 and -5 <= event_age <= 60
    session_events = {}
    commands = []
    for stamp, event in rows:
        sid = _safe_text(event['session'], 80)
        kind = event['eventid']
        session_events.setdefault(sid, []).append((stamp, kind))
        if kind == 'cowrie.command.input':
            entered = event.get('input', '')
            commands.append({'timestamp': stamp.isoformat(), 'session': sid,
                             'command': entered if entered in SAFE_COMMANDS or entered == 'hostname'
                                        else '[command text omitted]',
                             'source': label})
    sessions = []
    for sid, entries in session_events.items():
        opened = [stamp for stamp, kind in entries if kind == 'cowrie.session.connect']
        closed = [stamp for stamp, kind in entries if kind == 'cowrie.session.closed']
        if not opened and not closed:
            continue  # A command or login alone does not establish a connection lifecycle.
        latest = max(stamp for stamp, _ in entries)
        age = (current - latest).total_seconds()
        state = ('CLOSED' if closed else
                 'ACTIVE' if healthy and opened and -5 <= age <= ACTIVE_WINDOW_SECONDS else
                 'OPEN, UNVERIFIED')
        sessions.append({'session': sid, 'status': state, 'last_event': latest.isoformat(),
                         'opened_at': min(opened).isoformat() if opened else None,
                         'closed_at': max(closed).isoformat() if closed else None,
                         'source': label})
    sessions.sort(key=lambda item: item['last_event'], reverse=True)
    active_count = sum(item['status'] == 'ACTIVE' for item in sessions)
    return {'source': label, 'status': 'HEALTHY' if healthy else 'STALE',
            'session_status': 'ACTIVE' if active_count else 'NO ACTIVE SESSION',
            'active_count': active_count,
            'last_event': last.isoformat(), 'commands': commands[-MAX_ROWS:][::-1],
            'sessions': sessions[:MAX_ROWS], 'malformed': malformed,
            'error': None if healthy else ('transfer_stale' if has_status else 'source_stale'),
            'last_successful_transfer': last_success, 'last_local_file_update': local_update,
            'transfer_health': transfer_health,
            '_fingerprint': hashlib.sha256(chunk).hexdigest(),
            'note': ('Recent successful transfer; session activity is evaluated separately' if healthy and has_status
                     else 'Recent sanitized events observed' if healthy
                     else 'Transfer or source update is stale; current sessions unconfirmed')}


def comparison_view(stock_path, lsi_path, *, now=None,
                    stock_transfer_status_path=None, lsi_transfer_status_path=None):
    """Keep feeds separate and refuse configuration pointing both at one file."""
    lsi = read_feed(lsi_path, 'lsi', now=now, transfer_status_path=lsi_transfer_status_path)
    same_path = bool(stock_path and lsi_path and Path(stock_path).resolve() == Path(lsi_path).resolve())
    stock = read_feed(None if same_path else stock_path, 'stock', now=now,
                      transfer_status_path=stock_transfer_status_path)
    if same_path or (stock['_fingerprint'] is not None and stock['_fingerprint'] == lsi['_fingerprint']):
        stock = dict(stock, status='DISCONNECTED', session_status='NO ACTIVE SESSION',
                     active_count=0, commands=[], sessions=[],
                     error='source_collision', note='Stock source matches LSI source; check Stock-only export configuration',
                     last_event=None, _fingerprint=None)
    common = sorted(({row['command'] for row in stock['commands']} &
                     {row['command'] for row in lsi['commands']}) - {'[command text omitted]'})
    return {'stock': stock, 'lsi': lsi, 'common_commands': common}
