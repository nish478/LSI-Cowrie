"""Read-only, bounded command-coverage summaries for Research Analytics.

Cowrie command-input events establish observations, never C1-C6 verdicts.
Only existing independent, observed SSH audit records can provide verdicts.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path

from .audit_runner import CONTRACT_COMMANDS
from .auditor import COMMANDS, CONTRACTS
from .soc_live import safe_event

MAX_SOURCE_BYTES = 2_097_152
MAX_LINE_BYTES = 16_384
MAX_LINES = 10_000
RECENT_SECONDS = 3_600


def _utc(value):
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None


def _empty(label, reason='source_not_configured'):
    return {'source': label, 'available': False, 'error': reason,
            'diagnostic_count': 0, 'distinct_sessions': 0, 'recent_diagnostic_count': 0,
            'latest_diagnostic_utc': None, 'command_counts': {}, 'malformed_lines': 0,
            'duplicate_lines': 0, 'bounded_tail': False, '_fingerprint': None}


def summarize_source(path, label, *, now=None):
    """Count only validated diagnostic command-input events in a bounded tail."""
    if label not in ('stock', 'lsi'):
        raise ValueError('source must be stock or lsi')
    if not path:
        return _empty(label)
    try:
        with Path(path).open('rb') as stream:
            stat = os.fstat(stream.fileno())
            start = max(0, stat.st_size - MAX_SOURCE_BYTES)
            stream.seek(start)
            chunk = stream.read(MAX_SOURCE_BYTES)
    except FileNotFoundError:
        return _empty(label, 'source_file_missing')
    except (OSError, ValueError):
        return _empty(label, 'source_unreadable')
    if start:
        boundary = chunk.find(b'\n')
        chunk = chunk[boundary + 1:] if boundary >= 0 else b''
    lines = chunk.splitlines(keepends=True)
    bounded = bool(start or len(lines) > MAX_LINES)
    current = datetime.now(timezone.utc) if now is None else now
    cutoff = current - timedelta(seconds=RECENT_SECONDS)
    counts, sessions, seen = Counter(), set(), set()
    recent = malformed = duplicates = 0
    latest = None
    for line in lines[-MAX_LINES:]:
        if not line.endswith(b'\n') or len(line) > MAX_LINE_BYTES:
            malformed += 1
            continue
        fingerprint = hashlib.sha256(line).digest()
        if fingerprint in seen:
            duplicates += 1
            continue
        seen.add(fingerprint)
        try:
            record = json.loads(line)
            if not isinstance(record, dict) or record.get('target', label) != label:
                raise ValueError('source mismatch')
            clean = safe_event(record)
            stamp = _utc(clean.get('timestamp'))
            if stamp is None:
                raise ValueError('invalid timestamp')
            if clean['eventid'] != 'cowrie.command.input':
                continue
            command = clean.get('input')
            if command not in COMMANDS:
                continue
            counts[command] += 1
            session = clean.get('session')
            if isinstance(session, str) and session:
                sessions.add(hashlib.sha256(session.encode('utf-8')).digest())
            if cutoff <= stamp <= current + timedelta(seconds=5):
                recent += 1
            latest = stamp if latest is None or stamp > latest else latest
        except (UnicodeError, ValueError, TypeError, KeyError):
            malformed += 1
    return {'source': label, 'available': True, 'error': None,
            'diagnostic_count': sum(counts.values()), 'distinct_sessions': len(sessions),
            'recent_diagnostic_count': recent,
            'latest_diagnostic_utc': latest.isoformat().replace('+00:00', 'Z') if latest else None,
            'command_counts': dict(sorted(counts.items())), 'malformed_lines': malformed,
            'duplicate_lines': duplicates, 'bounded_tail': bounded,
            '_fingerprint': hashlib.sha256(chunk).hexdigest() if chunk else None}


def _latest_observed_audits(audits):
    selected = {}
    for audit in audits:
        if (not isinstance(audit, dict) or audit.get('target_category') not in ('stock', 'lsi')
                or audit.get('measurement_status') != 'observed'
                or audit.get('synthetic') not in (0, False)):
            continue
        target = audit['target_category']
        if target not in selected or str(audit.get('audited_at', '')) > str(selected[target].get('audited_at', '')):
            selected[target] = audit
    return selected


def build_research_observations(stock_path, lsi_path, audits=(), *, now=None):
    """Keep source observations distinct from stored independent audit verdicts."""
    lsi = summarize_source(lsi_path, 'lsi', now=now)
    same_path = bool(stock_path and lsi_path and Path(stock_path).resolve() == Path(lsi_path).resolve())
    stock = summarize_source(None if same_path else stock_path, 'stock', now=now)
    if same_path or (stock['_fingerprint'] is not None and stock['_fingerprint'] == lsi['_fingerprint']):
        stock = _empty('stock', 'source_collision')
    observed_audits = _latest_observed_audits(audits)
    matrix = []
    for code, name in CONTRACTS.items():
        required = CONTRACT_COMMANDS[code]
        row = {'contract': code, 'name': name, 'required_commands': ', '.join(required)}
        for label, feed in (('stock', stock), ('lsi', lsi)):
            seen = [command for command in required if feed['command_counts'].get(command)]
            missing = [command for command in required if not feed['command_counts'].get(command)]
            audit = observed_audits.get(label)
            verdict = audit.get('contracts', {}).get(code) if audit else None
            row[label + '_observed'] = ', '.join(seen) or 'None'
            row[label + '_missing_commands'] = ', '.join(missing) or 'None in source window'
            row[label + '_evaluated'] = bool(verdict in ('PASS', 'FAIL', 'INCONCLUSIVE'))
            row[label + '_result'] = verdict if row[label + '_evaluated'] else 'NOT EVALUATED'
            row[label + '_audit_utc'] = audit.get('audited_at') if row[label + '_evaluated'] else None
            row[label + '_output_evidence'] = (
                'Audited SSH outputs; fingerprints retained' if verdict in ('PASS', 'FAIL') else
                'Audit attempted; evidence inconclusive' if verdict == 'INCONCLUSIVE' else
                'No command-output capture')
        matrix.append(row)
    for feed in (stock, lsi):
        feed['coverage_by_contract'] = {code: sum(bool(feed['command_counts'].get(command))
                                                  for command in commands)
                                        for code, commands in CONTRACT_COMMANDS.items()}
        feed.pop('_fingerprint', None)
    return {'stock': stock, 'lsi': lsi, 'contracts': matrix,
            'missing_evidence': ('Actual stdout, stderr, exit status, and client-side UTC timestamps '
                                 'are required for each diagnostic command. C6 also needs at least '
                                 'two timed samples. Command-input events alone cannot establish consistency.')}
