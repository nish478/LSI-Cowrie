"""Testable, read-only queries for the Streamlit presentation layer."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import json

from ..decoy_noise import CATALOG, MODES, PID_BASE


def overview_view(store, source_path=None, *, now=None):
    view = store.overview(source_path)
    stamp = view['last_successful_scan']
    if stamp:
        current = datetime.now(timezone.utc) if now is None else now
        try:
            age = (current - datetime.fromisoformat(stamp.replace('Z', '+00:00'))).total_seconds()
            view['collector_health'] = 'healthy' if age <= 15 else 'stale'
        except ValueError:
            view['collector_health'] = 'unknown'
    else:
        view['collector_health'] = 'disconnected'
    view['dataset_label'] = ('MIXED SYNTHETIC AND OBSERVED DATA' if 0 < view['synthetic_events'] < view['total_events'] else
                             'SYNTHETIC FIXTURE' if view['synthetic_events'] else 'OBSERVED DATA')
    return view


def transfer_status_view(path=None, *, now=None):
    """Validated transport metadata only; event payloads never enter this file."""
    empty = {'health': 'unavailable', 'last_success_utc': None, 'last_changed_utc': None,
             'transferred_bytes': None, 'event_count': None, 'error_count': None,
             'source_last_event_utc': None, 'source_event_age_seconds': None,
             'last_error_code': None}
    if not path:
        return empty
    try:
        file = Path(path)
        if file.stat().st_size > 4096:
            return empty
        data = json.loads(file.read_text(encoding='utf-8'))
        if data.get('schema_version') != 1 or data.get('state') not in {'updated', 'unchanged', 'error', 'waiting'}:
            return empty
        success = data.get('last_success_utc')
        changed = data.get('last_changed_utc')
        current = datetime.now(timezone.utc) if now is None else now
        parsed_success = datetime.fromisoformat(success.replace('Z', '+00:00')) if isinstance(success, str) else None
        parsed_changed = datetime.fromisoformat(changed.replace('Z', '+00:00')) if isinstance(changed, str) else None
        if any(value is not None and value.tzinfo is None for value in (parsed_success, parsed_changed)):
            return empty
        healthy = (data['state'] in {'updated', 'unchanged'} and parsed_success is not None
                   and -5 <= (current - parsed_success).total_seconds() <= 15)
        code = data.get('last_error_code')
        if code is not None and (not isinstance(code, str) or len(code) > 48
                                 or not all(char.isalnum() or char == '_' for char in code)):
            code = 'transfer_error'
        for key in ('transferred_bytes', 'event_count', 'error_count'):
            if type(data.get(key)) is not int or data[key] < 0:
                return empty
        event_time = data.get('source_last_event_utc')
        event_age = None
        if event_time is not None:
            if not isinstance(event_time, str) or len(event_time) > 40:
                return empty
            parsed_event = datetime.fromisoformat(event_time.replace('Z', '+00:00'))
            if parsed_event.tzinfo is None:
                return empty
            event_age = max(0, int((current - parsed_event).total_seconds()))
            event_time = parsed_event.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
        return {'health': 'healthy' if healthy else 'stale', 'last_success_utc': success,
                'last_changed_utc': changed, 'transferred_bytes': data['transferred_bytes'],
                'event_count': data['event_count'], 'error_count': data['error_count'],
                'source_last_event_utc': event_time, 'source_event_age_seconds': event_age,
                'last_error_code': code,
                '_changed_at': parsed_changed}
    except (OSError, ValueError, TypeError, AttributeError, OverflowError):
        return empty


def decoy_observer_view(store, source_path=None, *, now=None, transfer_status_path=None):
    """One bounded presentation snapshot from the existing sanitized SIEM store."""
    summary = overview_view(store, source_path, now=now)
    current = datetime.now(timezone.utc) if now is None else now
    transport = transfer_status_view(transfer_status_path, now=current) if transfer_status_path else None
    scan = summary['last_successful_scan']
    caught_up = True
    if transport is not None:
        caught_up = transport['health'] == 'healthy'
        changed = transport.get('_changed_at')
        if caught_up and changed is not None:
            try:
                scanned = datetime.fromisoformat(scan.replace('Z', '+00:00')) if scan else None
                caught_up = scanned is not None and scanned >= changed
            except ValueError:
                caught_up = False
    trusted = summary['collector_health'] == 'healthy' and caught_up
    cutoff = (current - timedelta(seconds=60)).isoformat().replace('+00:00', 'Z')
    upper = (current + timedelta(seconds=5)).isoformat().replace('+00:00', 'Z')
    summary['confirmed_active_sessions'] = store.recent_open_sessions(cutoff, upper) if trusted else None
    summary['last_observed_open_sessions'] = summary['active_sessions']
    summary['transport_health'] = transport['health'] if transport else 'not_configured'
    if summary['synthetic_events']:
        status = 'DEMO'
    elif trusted:
        status = 'OBSERVED'
    elif summary['collector_health'] == 'stale' or (transport is not None and summary['total_events']):
        status = 'STALE'
    else:
        status = 'DISCONNECTED'
    sessions = store.sessions(limit=40)
    for row in sessions:
        if row['closed_at']:
            row['connection_state'] = 'closed'
        elif trusted and row['opened_at'] and cutoff <= row['last_event_at'] <= upper:
            row['connection_state'] = 'recently observed open'
        else:
            row['connection_state'] = 'open in last snapshot; current state unconfirmed'
    if transport is not None:
        transport.pop('_changed_at', None)
    return {'summary': summary, 'status': status, 'transport': transport,
            'sessions': sessions,
            'timeline': timeline_view(store, limit=40),
            'commands': timeline_view(store, category='command', limit=40),
            'findings': threat_view(store, category='inspection_pattern')[:40]}


def noise_dashboard_view(path=None, *, now=None):
    """Read a small explicit synthetic handoff; never query Cowrie or SIEM events."""
    empty = {'health': 'unavailable', 'mode': 'off' if not path else 'unknown',
             'active_workloads': [], 'timeline': [], 'synthetic_rss_kib': None,
             'synthetic_cpu_percent': None, 'virtual_timestamp': None, 'last_export_timestamp': None}
    if not path:
        return empty
    def clean_timestamp(value):
        if not isinstance(value, str) or len(value) > 40:
            raise ValueError('invalid virtual timestamp')
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError('virtual timestamp must be timezone aware')
        return parsed.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    try:
        file = Path(path)
        if file.stat().st_size > 65536:
            return empty
        data = json.loads(file.read_text(encoding='utf-8'))
        if (data.get('schema_version') != 1 or data.get('provenance') != 'synthetic_decoy'
                or data.get('mode') not in MODES or not isinstance(data.get('active_workloads'), list)
                or not isinstance(data.get('timeline'), list)):
            return empty
        virtual_stamp = clean_timestamp(data.get('virtual_timestamp'))
        commands = {item.command for item in CATALOG}
        active = [row for row in data['active_workloads'][:len(CATALOG)]
                  if isinstance(row, dict) and row.get('command') in commands
                  and type(row.get('virtual_pid')) is int
                  and PID_BASE <= row['virtual_pid'] < PID_BASE + len(CATALOG)
                  and type(row.get('rss_kib')) is int and 0 <= row['rss_kib'] <= 8192
                  and type(row.get('cpu_percent')) in (int, float) and 0 <= row['cpu_percent'] <= 1.5]
        phases = {'start', 'steady', 'stop'}
        timeline = [row for row in data['timeline'][-24:]
                    if isinstance(row, dict) and row.get('provenance') == 'synthetic_decoy'
                    and row.get('phase') in phases and row.get('workload_category') in {'service', 'maintenance'}
                    and type(row.get('virtual_pid')) is int
                    and PID_BASE <= row['virtual_pid'] < PID_BASE + len(CATALOG)
                    and isinstance(row.get('virtual_timestamp'), str)]
        cleaned_timeline = []
        for row in timeline:
            try:
                timestamp = clean_timestamp(row['virtual_timestamp'])
            except ValueError:
                continue
            cleaned_timeline.append({'virtual_timestamp': timestamp,
                                     'workload_category': row['workload_category'],
                                     'virtual_pid': row['virtual_pid'], 'phase': row['phase'],
                                     'provenance': 'synthetic_decoy'})
        current = datetime.now(timezone.utc) if now is None else now
        exported = datetime.fromtimestamp(file.stat().st_mtime, timezone.utc)
        return {'health': 'ready' if (current - exported).total_seconds() <= 30 else 'stale',
                'mode': data['mode'],
                'active_workloads': [{key: row[key] for key in ('virtual_pid', 'command', 'rss_kib',
                                     'cpu_percent')} for row in active],
                'timeline': cleaned_timeline,
                'synthetic_rss_kib': sum(row['rss_kib'] for row in active),
                'synthetic_cpu_percent': round(sum(row['cpu_percent'] for row in active), 3),
                'virtual_timestamp': virtual_stamp,
                'last_export_timestamp': exported.isoformat()}
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        return empty


def timeline_view(store, *, search='', session=None, category=None, since=None, until=None, limit=200):
    return store.query_events(search=search, session=session, category=category,
                              since=since, until=until, limit=limit)


def threat_view(store, *, status=None, category=None):
    return store.query_alerts(status=status, category=category)


def session_view(store, session_id):
    return store.session_detail(session_id)


def research_view(store, benchmark=None):
    audits = store.audits(limit=100)
    comparisons = {}
    for audit in audits:
        group = audit.get('comparison_id')
        if not group:
            continue
        key = (group, audit.get('trial'))
        row = comparisons.setdefault(key, {'comparison_id': group, 'trial': audit.get('trial')})
        row[audit['target_category'] + '_overall'] = audit['overall']
        row[audit['target_category'] + '_status'] = audit['measurement_status']
        row[audit['target_category'] + '_version'] = audit['software_version']
    return {'audits': audits, 'comparisons': list(comparisons.values()),
            'probes': store.query_alerts(category='inspection_pattern'),
            'benchmark': benchmark if isinstance(benchmark, dict) and benchmark.get('synthetic') is True else None}
