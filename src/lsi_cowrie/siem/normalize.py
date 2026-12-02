"""Allowlisted normalization of Cowrie records; no raw credentials persist."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json

from ..cloud_soc import COMMANDS, KINDS
from ..soc_live import safe_event


def _alias(prefix, value, key):
    return prefix + '-' + hmac.new(key, value.encode('utf-8'), hashlib.sha256).hexdigest()[:16]


def normalize_record(record, *, key, ingested_at):
    """Return a fixed schema. Unknown commands retain only an omitted marker."""
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError('LSI_SIEM_KEY must contain at least 32 bytes')
    clean = safe_event(record)
    kind = clean['eventid']
    if kind not in KINDS:
        return None
    try:
        parsed = datetime.fromisoformat(clean['timestamp'].replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError('timezone required')
        timestamp = parsed.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    except (ValueError, OverflowError):
        raise ValueError('invalid timestamp') from None
    session = clean.get('session')
    source = clean.get('src_ip')
    command = clean.get('input') if kind == 'cowrie.command.input' else None
    command = command if command in COMMANDS else None
    category = ('authentication' if kind.startswith('cowrie.login.') else
                'session' if kind.startswith('cowrie.session.') else 'command')
    description = {'cowrie.login.failed': 'Failed SSH authentication',
                   'cowrie.login.success': 'Successful SSH authentication',
                   'cowrie.session.connect': 'SSH session opened',
                   'cowrie.session.closed': 'SSH session closed',
                   'cowrie.command.input': 'Diagnostic command: ' + command if command else 'Command observed; text omitted'}[kind]
    event_id = hmac.new(key, json.dumps(clean, sort_keys=True, separators=(',', ':')).encode(), hashlib.sha256).hexdigest()
    return {'event_id': event_id, 'event_timestamp': timestamp, 'ingested_at': ingested_at,
            'session_id': _alias('session', session, key) if isinstance(session, str) and session else None,
            'category': category, 'event_type': kind,
            'source_id': _alias('source', source, key) if isinstance(source, str) and source else None,
            'severity': 'notice' if kind == 'cowrie.login.failed' else 'info',
            'rule_id': None, 'description': description,
            'subsystem': 'cowrie', 'command': command, 'synthetic': 0}


def audit_summary(report):
    """Discard auditor raw observations and credentials; retain verdicts only."""
    if not isinstance(report, dict) or not isinstance(report.get('contracts'), dict):
        raise ValueError('invalid audit report')
    verdicts = {}
    for contract in ('C1', 'C2', 'C3', 'C4', 'C5', 'C6'):
        item = report['contracts'].get(contract)
        verdict = item.get('verdict') if isinstance(item, dict) else None
        if verdict not in ('PASS', 'FAIL', 'INCONCLUSIVE'):
            raise ValueError('invalid audit verdict')
        verdicts[contract] = verdict
    return {'overall': report.get('overall') if report.get('overall') in ('PASS', 'FAIL', 'INCONCLUSIVE') else 'INCONCLUSIVE',
            'contracts': verdicts}
