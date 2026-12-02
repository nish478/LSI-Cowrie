"""Streamlit UI entry point. All displayed rows come from the local SQLite store."""
from __future__ import annotations

import json
import os
from pathlib import Path

from lsi_cowrie.siem.storage import SIEMStore
from lsi_cowrie.siem.dashboard import overview_view, timeline_view, threat_view, session_view, research_view


def main():
    import streamlit as st

    st.set_page_config(page_title='LSI-SIEM | Deception Intelligence Center',
                       page_icon='🛡️', layout='wide', initial_sidebar_state='expanded')
    st.markdown('''<style>
      .stApp {background:#080d17;color:#e8eef9}
      [data-testid="stSidebar"] {background:#101c2c}
      [data-testid="stMetric"] {background:#111e2d;border:1px solid #2b4154;
        border-radius:12px;padding:16px}
      h1,h2,h3 {color:#d9f4ee} a {color:#68d9c8}
      </style>''', unsafe_allow_html=True)
    path = os.environ.get('LSI_SIEM_DB')
    source = os.environ.get('LSI_SIEM_SOURCE')
    store = SIEMStore(path)
    st.sidebar.caption('LOCAL / READ ONLY SENSOR DATA')
    st.sidebar.write('Database:', str(store.path))

    @st.fragment(run_every=5)
    def overview():
        view = overview_view(store, source)
        st.caption(view['dataset_label'])
        if view['collector_health'] != 'healthy':
            st.warning('Collector ' + view['collector_health'] + ' · waiting for current data')
        cols = st.columns(5)
        for col, (label, value) in zip(cols, (
            ('Events', view['total_events']), ('Active sessions', view['active_sessions']),
            ('Completed sessions', view['completed_sessions']),
            ('Auth failures', view['authentication_failures']), ('Open alerts', view['open_alerts']))):
            col.metric(label, value)
        st.write('Last event:', view['last_event_timestamp'] or 'No observed events')
        st.write('Last ingestion:', view['last_successful_ingestion'] or 'Never')
        st.write('Last collector scan:', view['last_successful_scan'] or 'Never')
        st.dataframe(timeline_view(store, limit=25), use_container_width=True, hide_index=True)

    @st.fragment(run_every=5)
    def monitor():
        st.caption(overview_view(store, source)['dataset_label'])
        search = st.text_input('Search sanitized description or event type', key='event_search')
        options = [row['session_id'] for row in store.sessions()]
        session = st.selectbox('Session', ['All'] + options)
        category = st.selectbox('Category', ['All', 'authentication', 'session', 'command'])
        since = st.text_input('From UTC (ISO timestamp, optional)')
        until = st.text_input('Through UTC (ISO timestamp, optional)')
        st.dataframe(timeline_view(store, search=search, session=None if session == 'All' else session,
                                   category=None if category == 'All' else category,
                                   since=since or None, until=until or None),
                     use_container_width=True, hide_index=True)

    @st.fragment(run_every=5)
    def threats():
        st.caption('Deterministic pattern matches; intent is unknown')
        category = st.selectbox('Alert category', ['All', 'authentication_pattern', 'inspection_pattern',
                                                   'session_correlation', 'honeypot_quality'])
        alerts = threat_view(store, category=None if category == 'All' else category)
        st.dataframe(alerts, use_container_width=True, hide_index=True)
        if alerts:
            selected = st.selectbox('Review alert', [item['alert_id'] for item in alerts])
            current = next(item for item in alerts if item['alert_id'] == selected)
            st.write('Rule:', current['rule_id'], 'Severity:', current['severity'], 'Status:', current['status'])
            st.write('Explanation:', current['description'])
            st.write('Supporting event IDs:', current['evidence'])
            with st.form('investigation'):
                status = st.selectbox('Status', ['open', 'reviewing', 'closed'])
                note = st.selectbox('Analyst note code', ['review_started', 'false_positive',
                                                         'confirmed_pattern', 'resolved'])
                if st.form_submit_button('Save review'):
                    store.set_alert_status(selected, status, note)
                    st.success('Review saved')

    @st.fragment(run_every=5)
    def sessions():
        rows = store.sessions()
        if not rows:
            st.info('No observed sessions')
            return
        selected = st.selectbox('SSH session alias', [row['session_id'] for row in rows])
        detail = session_view(store, selected)
        st.write('Lifecycle:', detail['session'])
        st.subheader('Authentication and command timeline')
        st.dataframe(detail['events'], use_container_width=True, hide_index=True)
        st.subheader('Associated findings')
        st.dataframe(detail['alerts'], use_container_width=True, hide_index=True)

    @st.fragment(run_every=10)
    def research():
        benchmark = None
        benchmark_path = os.environ.get('LSI_SIEM_BENCHMARK')
        if benchmark_path:
            try:
                benchmark = json.loads(Path(benchmark_path).read_text(encoding='utf-8'))
            except (OSError, ValueError):
                pass
        view = research_view(store, benchmark)
        st.subheader('Independent C1–C6 auditor')
        summaries = [{key: audit[key] for key in ('audited_at', 'target_category', 'software_version',
                      'overall', 'measurement_status', 'comparison_id', 'trial')}
                     for audit in view['audits']]
        st.dataframe(summaries, use_container_width=True, hide_index=True)
        if view['audits']:
            selected = st.selectbox('Audit record', [item['audit_id'] for item in view['audits']])
            audit = next(item for item in view['audits'] if item['audit_id'] == selected)
            st.caption('Command output is not stored. Digests identify the observed responses.')
            st.dataframe([{'contract': code, 'verdict': verdict,
                           'reasons': '; '.join(check['reason'] for check in audit['evidence'].get(code, [])),
                           'commands': ', '.join(sorted({command for check in audit['evidence'].get(code, [])
                                                         for command in check['observed_commands']}))}
                          for code, verdict in audit['contracts'].items()],
                         use_container_width=True, hide_index=True)
            st.write('Sanitized evidence:', audit['evidence'])
        st.subheader('Stock versus LSI comparison')
        st.dataframe(view['comparisons'], use_container_width=True, hide_index=True)
        st.subheader('Rule-based probe findings')
        st.dataframe(view['probes'], use_container_width=True, hide_index=True)
        st.subheader('Sequential vs parallel benchmark')
        if view['benchmark']:
            st.caption('OFFLINE SYNTHETIC MEASUREMENT · not live sensor performance')
            st.dataframe(view['benchmark'].get('results', []), use_container_width=True, hide_index=True)
        else:
            st.info('No measured synthetic benchmark supplied')

    @st.fragment(run_every=5)
    def health():
        view = overview_view(store, source)
        st.caption(view['dataset_label'])
        st.metric('Collector', view['collector_health'])
        st.metric('Database size, MiB', round(view['database_bytes'] / 1048576, 2))
        st.metric('New events in last minute', view['ingested_last_minute'])
        st.metric('Processing errors', view['processing_errors'])
        st.write('Last successful ingestion:', view['last_successful_ingestion'] or 'Never')
        st.write('Last collector scan:', view['last_successful_scan'] or 'Never')
        st.write('SQLite schema:', 3)

    st.title('LSI-SIEM | Deception Intelligence Center')
    pages = [st.Page(overview, title='Overview', default=True),
             st.Page(monitor, title='Live Event Monitor'),
             st.Page(threats, title='Threat Detection'),
             st.Page(sessions, title='Session Investigation'),
             st.Page(research, title='Research Analytics'),
             st.Page(health, title='System Health')]
    st.navigation(pages).run()


if __name__ == '__main__':
    main()
