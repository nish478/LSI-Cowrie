"""Testable, read-only queries for the Streamlit presentation layer."""
from __future__ import annotations

from datetime import datetime, timezone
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


def decoy_observer_view(store, source_path=None, *, now=None):
    """One bounded presentation snapshot from the existing sanitized SIEM store."""
    summary = overview_view(store, source_path, now=now)
    if summary['synthetic_events']:
        status = 'DEMO'
    elif summary['collector_health'] == 'healthy':
        status = 'OBSERVED'
    elif summary['collector_health'] == 'stale':
        status = 'STALE'
    else:
        status = 'DISCONNECTED'
    return {'summary': summary, 'status': status,
            'sessions': store.sessions(limit=40),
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
