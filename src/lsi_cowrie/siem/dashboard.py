"""Testable, read-only queries for the Streamlit presentation layer."""
from __future__ import annotations

from datetime import datetime, timezone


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
