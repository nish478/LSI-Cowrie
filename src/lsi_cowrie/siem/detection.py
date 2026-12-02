"""Map existing probe/BF findings into explainable local SIEM alerts."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json

from ..analyzer import ProbeAnalyzer
from ..bruteforce_detector import BruteForceDetector
from ..parallel_analyzer import normalize_events


def _iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace('+00:00', 'Z')


def _id(*parts):
    return hashlib.sha256('|'.join(map(str, parts)).encode()).hexdigest()


def _alert(rule_id, category, severity, description, stamp, session, source, evidence, scope, synthetic=False):
    return {'alert_id': _id(rule_id, scope), 'rule_id': rule_id, 'category': category,
            'severity': severity, 'description': description, 'event_timestamp': stamp,
            'session_id': session, 'source_id': source,
            'evidence_json': json.dumps(evidence, separators=(',', ':')),
            'status': 'open', 'source_subsystem': 'lsi_rule_engine', 'synthetic': int(synthetic)}


def detect_findings(conn, inserted, config=None):
    if not inserted:
        return []
    low = min(e['event_timestamp'] for e in inserted)
    high = max(e['event_timestamp'] for e in inserted)
    horizon = max(180, (config.window_seconds if config else 60) * 2)
    low_time = datetime.fromisoformat(low.replace('Z', '+00:00')) - timedelta(seconds=horizon)
    high_time = datetime.fromisoformat(high.replace('Z', '+00:00')) + timedelta(seconds=horizon)
    rows = [dict(row) for row in conn.execute('''SELECT * FROM events
        WHERE event_timestamp BETWEEN ? AND ? ORDER BY event_timestamp,event_id LIMIT 2000''',
        (low_time.isoformat().replace('+00:00', 'Z'), high_time.isoformat().replace('+00:00', 'Z')))]
    source_by_session = {row['session_id']: row['source_id'] for row in conn.execute(
        'SELECT session_id,source_id FROM sessions WHERE source_id IS NOT NULL')}
    records = [{'eventid': row['event_type'], 'timestamp': row['event_timestamp'],
                'session': row['session_id'], 'src_ip': row['source_id'] or source_by_session.get(row['session_id']),
                'input': row['command'] or ''} for row in rows]
    alerts = []
    # SQLite already deduplicates exact event IDs. Preserve separate attempts
    # that share a timestamp, source and session but differ in sanitized origin.
    normalized = normalize_events(records, deduplicate=False)
    for finding in BruteForceDetector(config).detect(normalized):
        if finding['rule_id'] not in ('BF-01', 'BF-02'):
            continue
        rule_id = {'BF-01': 'LSI-SIEM-001', 'BF-02': 'LSI-SIEM-002'}[finding['rule_id']]
        indexes = finding['evidence']
        evidence = [rows[index]['event_id'] for index in indexes if 0 <= index < len(rows)]
        synthetic = bool(evidence) and all(rows[index]['synthetic'] for index in indexes if 0 <= index < len(rows))
        sessions = {rows[index]['session_id'] for index in indexes if 0 <= index < len(rows)}
        session = next(iter(sessions)) if len(sessions) == 1 else None
        bucket = int(finding['timestamp'] // 60)
        alerts.append(_alert(rule_id, 'authentication_pattern', 'review', finding['explanation'],
                             _iso(finding['timestamp']), session, finding['source'], evidence,
                             finding['source'] + ':' + str(bucket), synthetic))
    for finding in ProbeAnalyzer().analyze(records):
        evidence = [rows[item['event_index']]['event_id'] for item in finding['evidence']
                    if 0 <= item['event_index'] < len(rows)]
        synthetic = bool(evidence) and all(rows[item['event_index']]['synthetic'] for item in finding['evidence']
                                       if 0 <= item['event_index'] < len(rows))
        alerts.append(_alert('LSI-SIEM-003', 'inspection_pattern', 'notice',
                             finding['rule_id'] + ': correlated diagnostic commands; intent unknown',
                             _iso(finding['timestamp']), finding['session'], None, evidence,
                             finding['rule_id'] + ':' + finding['session'] + ':' + ':'.join(evidence), synthetic))
    by_session = {}
    for alert in alerts:
        if alert['session_id']:
            by_session.setdefault(alert['session_id'], []).append(alert)
    for session, group in by_session.items():
        rules = {alert['rule_id'] for alert in group}
        if len(rules) >= 2:
            evidence = sorted({event_id for alert in group for event_id in json.loads(alert['evidence_json'])})
            stamp = max(alert['event_timestamp'] for alert in group)
            alerts.append(_alert('LSI-SIEM-004', 'session_correlation', 'review',
                                 'Multiple distinct rule patterns observed in one session; analyst review needed',
                                 stamp, session, None, evidence, session + ':' + ':'.join(sorted(rules)),
                                 all(alert['synthetic'] for alert in group)))
    # SQLite uniqueness handles re-evaluation after a rotated snapshot.
    return alerts
