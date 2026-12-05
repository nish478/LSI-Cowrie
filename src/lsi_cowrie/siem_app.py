"""Streamlit UI entry point. All displayed rows come from the local SQLite store."""
from __future__ import annotations

import json
import os
from pathlib import Path

from lsi_cowrie.siem.storage import SIEMStore
from lsi_cowrie.siem.dashboard import (overview_view, timeline_view, threat_view,
                                       session_view, research_view, decoy_observer_view)
from lsi_cowrie.siem.dashboard import noise_dashboard_view
from lsi_cowrie.comparison_app import render_comparison_page
from lsi_cowrie.live_comparison import comparison_view, read_feed
from lsi_cowrie.research_observations import build_research_observations


def main():
    import streamlit as st

    st.set_page_config(page_title='LSI-Cowrie | Decoy Observer',
                       page_icon='🛡️', layout='wide', initial_sidebar_state='expanded')
    st.markdown('''<style>
      .stApp {background:#080d17;color:#e8eef9}
      [data-testid="stSidebar"] {background:#101c2c}
      [data-testid="stMetric"] {background:#111e2d;border:1px solid #2b4154;
        border-radius:12px;padding:16px}
      h1,h2,h3 {color:#d9f4ee} a {color:#68d9c8}
      .stApp {background:radial-gradient(circle at 75% -20%,#18345a 0,transparent 37%),#080d17}
      [data-testid="stSidebar"] {border-right:1px solid #26364b}
      [data-testid="stMetric"] label {color:#94a9c4}
      </style>''', unsafe_allow_html=True)
    path = os.environ.get('LSI_SIEM_DB')
    source = os.environ.get('LSI_SIEM_SOURCE')
    transfer_status = os.environ.get('LSI_SIEM_TRANSFER_STATUS')
    if transfer_status is None and os.name == 'nt' and source:
        expected = Path(os.environ.get('LOCALAPPDATA', '')) / 'lsi-cowrie-soc' / 'events.jsonl'
        if Path(source).resolve() == expected.resolve():
            transfer_status = str(expected.with_name('transfer-status.json'))
    store = SIEMStore(path)
    st.sidebar.markdown('**NULL-FORGERS**  \nLSI-COWRIE / BLUE TEAM')
    st.sidebar.caption('LOCAL / READ ONLY SENSOR DATA')
    st.sidebar.write('Database:', str(store.path))

    @st.fragment(run_every=5)
    def decoy_observer():
        view = decoy_observer_view(store, source, transfer_status_path=transfer_status)
        source_feed = read_feed(source, 'lsi', transfer_status_path=transfer_status)
        summary = view['summary']
        st.caption('LIVE SENSOR OVERVIEW  ·  ' + summary['dataset_label'])
        st.title('Decoy Observer')
        st.write('Observed SSH activity from the LSI-Cowrie sensor. Every displayed record comes from the sanitized SIEM database.')
        st.subheader('Sensor status: ' + view['status'])
        if view['status'] == 'DISCONNECTED':
            st.info('Disconnected / Waiting for data. Start the SIEM collector with a configured sanitized source.')
        elif summary['total_events'] == 0:
            st.info('Collector is scanning; waiting for the first observed event.')
        elif view['status'] == 'STALE':
            st.warning('Collector scan is stale. Historical records remain available below.')
        elif view['status'] == 'DEMO':
            st.warning('Demo or mixed synthetic data. Counts include labeled fixture records.')
        columns = st.columns(5)
        for col, label, value in zip(columns,
            ('Recently observed open sessions', 'Total observed sessions', 'Commands recorded',
             'Probe-pattern findings', 'Completed sessions'),
            (summary['confirmed_active_sessions'] if summary['confirmed_active_sessions'] is not None else '—',
             summary['total_sessions'], summary['commands_recorded'],
             summary['probe_findings'], summary['completed_sessions'])):
            col.metric(label, value)
        st.caption('Last observed open sessions: ' + str(summary['last_observed_open_sessions']) +
                   ' · Connection state is unconfirmed when transfer, collection, or session activity is stale.')
        if view['transport'] is not None:
            transfer = view['transport']
            st.caption('Windows transfer: ' + transfer['health'] +
                       ' · Last success: ' + (transfer['last_success_utc'] or 'Never') +
                       ' · Bytes: ' + str(transfer['transferred_bytes'] if transfer['transferred_bytes'] is not None else 'Unknown') +
                       ' · Events: ' + str(transfer['event_count'] if transfer['event_count'] is not None else 'Unknown') +
                       ' · Errors: ' + str(transfer['error_count'] if transfer['error_count'] is not None else 'Unknown'))
            st.caption('Last source event: ' + (transfer['source_last_event_utc'] or 'Unknown') +
                       ' · Event age: ' + (str(transfer['source_event_age_seconds']) + 's'
                                          if transfer['source_event_age_seconds'] is not None else 'Unknown') +
                       ' · Last transfer error: ' + (transfer['last_error_code'] or 'None'))
            st.caption('Event age shows the latest observed command/session record; an idle sensor may have no new events.')
        st.caption('Last received event: ' + (summary['last_event_timestamp'] or 'Waiting for data'))
        st.subheader('Active Sessions · recent source evidence')
        st.metric('Recently observed active SSH sessions', source_feed['active_count'])
        st.caption('Monitoring feed: ' + source_feed['status'] +
                   ' · SSH session: ' + source_feed['session_status'] +
                   ' · Source observations are separate from the SIEM collector.')
        st.dataframe(source_feed['sessions'], use_container_width=True, hide_index=True)
        st.subheader('Live session timeline')
        st.dataframe(view['timeline'], use_container_width=True, hide_index=True)
        st.subheader('Sanitized command activity')
        st.dataframe(view['commands'], use_container_width=True, hide_index=True)
        st.subheader('Sessions and inspection')
        st.dataframe(view['sessions'], use_container_width=True, hide_index=True)
        st.subheader('Probe findings · intent unknown')
        st.dataframe(view['findings'], use_container_width=True, hide_index=True)
        activity = noise_dashboard_view(os.environ.get('LSI_NOISE_REPORT_PATH'))
        st.subheader('Decoy Activity · synthetic virtual workload')
        st.caption('Separate from observed SSH events and SIEM threat alerts')
        st.write('Engine mode:', activity['mode'], '· Telemetry health:', activity['health'])
        if activity['health'] == 'unavailable':
            st.info('No LDNE telemetry report configured or available. Noise is off by default.')
        else:
            if activity['health'] == 'stale':
                st.warning('LDNE telemetry is stale; showing its last recorded virtual snapshot.')
            st.write('Last virtual snapshot:', activity['virtual_timestamp'] or 'Unavailable')
            st.write('Last report export:', activity['last_export_timestamp'] or 'Unavailable')
            st.write('Modeled synthetic CPU:', activity['synthetic_cpu_percent'],
                     '% · Synthetic RSS:', activity['synthetic_rss_kib'], 'KiB')
            st.dataframe(activity['active_workloads'], use_container_width=True, hide_index=True)
            st.dataframe(activity['timeline'], use_container_width=True, hide_index=True)

    @st.fragment(run_every=5)
    def overview():
        view = overview_view(store, source)
        st.caption(view['dataset_label'])
        if view['collector_health'] != 'healthy':
            st.warning('Collector ' + view['collector_health'] + ' · waiting for current data')
        cols = st.columns(5)
        for col, (label, value) in zip(cols, (
            ('Events', view['total_events']), ('Last observed open sessions', view['active_sessions']),
            ('Completed sessions', view['completed_sessions']),
            ('Auth failures', view['authentication_failures']), ('Open alerts', view['open_alerts']))):
            col.metric(label, value)
        st.write('Last event:', view['last_event_timestamp'] or 'No observed events')
        st.write('Last ingestion:', view['last_successful_ingestion'] or 'Never')
        st.write('Last collector scan:', view['last_successful_scan'] or 'Never')
        st.caption('Open-session rows are historical observations; Decoy Observer checks transfer and activity freshness.')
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
    def live_sessions():
        view = decoy_observer_view(store, source, transfer_status_path=transfer_status)
        source_feed = read_feed(source, 'lsi', transfer_status_path=transfer_status)
        st.subheader('Recent source session observations')
        st.metric('Recently observed active SSH sessions', source_feed['active_count'])
        st.caption('Monitoring feed: ' + source_feed['status'] +
                   ' · SSH session: ' + source_feed['session_status'])
        st.dataframe(source_feed['sessions'], use_container_width=True, hide_index=True)
        st.subheader('SIEM collector session history')
        st.caption(view['summary']['dataset_label'] + ' · ' + view['status'])
        rows = view['sessions']
        st.dataframe(rows, use_container_width=True, hide_index=True)
        if not rows:
            st.info('No observed sessions')

    @st.fragment(run_every=5)
    def command_activity():
        st.caption(overview_view(store, source)['dataset_label'])
        st.dataframe(timeline_view(store, category='command', limit=100),
                     use_container_width=True, hide_index=True)

    @st.fragment(run_every=5)
    def probe_intelligence():
        st.caption('Deterministic inspection patterns; intent is unknown')
        st.dataframe(threat_view(store, category='inspection_pattern'),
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
        stock_source = os.environ.get('LSI_STOCK_EVENTS_SOURCE')
        if stock_source is None and os.name == 'nt':
            stock_source = str(Path(os.environ.get('LOCALAPPDATA', '')) /
                               'lsi-cowrie-stock-soc' / 'stock-events.jsonl')
        observed = build_research_observations(stock_source, source, view['audits'])
        st.title('C1–C6 Research Analytics')
        st.caption('OBSERVED COMMANDS ARE NOT COMMAND OUTPUTS OR AUDIT VERDICTS')
        st.write('These counts come from bounded, sanitized command-input records. The independent SSH auditor alone evaluates response consistency.')
        for column, label, value in zip(st.columns(4),
            ('LSI diagnostic commands', 'Stock diagnostic commands',
             'Diagnostic sessions across both sources', 'Independent SSH audits'),
            (observed['lsi']['diagnostic_count'], observed['stock']['diagnostic_count'],
             observed['lsi']['distinct_sessions'] + observed['stock']['distinct_sessions'],
             len(view['audits']))):
            column.metric(label, value)
        st.subheader('Observed diagnostic activity · separate sources')
        for column, label in zip(st.columns(2), ('stock', 'lsi')):
            feed = observed[label]
            with column:
                st.write('**' + ('WITHOUT LSI · Stock Cowrie' if label == 'stock' else
                                'WITH LSI · LSI-Cowrie') + '**')
                if not feed['available']:
                    st.info('Sanitized source unavailable: ' + feed['error'])
                else:
                    st.caption('Diagnostic entries: ' + str(feed['diagnostic_count']) +
                               ' · Distinct sessions: ' + str(feed['distinct_sessions']) +
                               ' · Past hour: ' + str(feed['recent_diagnostic_count']))
                    st.caption('Latest diagnostic: ' + (feed['latest_diagnostic_utc'] or 'None observed'))
                    if feed['bounded_tail']:
                        st.warning('Showing a bounded source tail; counts are not all-time totals.')
                    if feed['malformed_lines']:
                        st.caption(str(feed['malformed_lines']) + ' malformed lines excluded')
                    if feed['command_counts']:
                        st.dataframe([{'Diagnostic entered': command, 'Observed entries': count}
                                      for command, count in feed['command_counts'].items()],
                                     use_container_width=True, hide_index=True)
                    else:
                        st.info('No documented diagnostic command observed in this source window.')
        st.subheader('C1–C6 evidence matrix')
        st.caption('Coverage counts distinct documented command names; contracts share some commands. PASS/FAIL requires an independent audit of actual SSH responses.')
        st.dataframe([{'Contract': row['contract'] + ' · ' + row['name'],
                       'Required commands': row['required_commands'],
                       'Stock types seen': observed['stock']['coverage_by_contract'][row['contract']],
                       'LSI types seen': observed['lsi']['coverage_by_contract'][row['contract']],
                       'Stock observed': row['stock_observed'],
                       'LSI observed': row['lsi_observed'],
                       'Stock result': row['stock_result'],
                       'LSI result': row['lsi_result']}
                      for row in observed['contracts']], use_container_width=True, hide_index=True)
        with st.expander('Missing command and output evidence by contract'):
            st.write(observed['missing_evidence'])
            st.dataframe([{'Contract': row['contract'],
                           'Stock commands missing': row['stock_missing_commands'],
                           'LSI commands missing': row['lsi_missing_commands'],
                           'Stock outputs': row['stock_output_evidence'],
                           'LSI outputs': row['lsi_output_evidence'],
                           'Stock evaluated': row['stock_evaluated'],
                           'LSI evaluated': row['lsi_evaluated'],
                           'Stock audit UTC': row['stock_audit_utc'],
                           'LSI audit UTC': row['lsi_audit_utc']}
                          for row in observed['contracts']], use_container_width=True, hide_index=True)
        st.subheader('Independent C1–C6 auditor')
        summaries = [{key: audit[key] for key in ('audited_at', 'target_category', 'software_version',
                      'overall', 'measurement_status', 'comparison_id', 'trial')}
                     for audit in view['audits']]
        if summaries:
            st.dataframe(summaries, use_container_width=True, hide_index=True)
        else:
            st.info('No independent C1–C6 audit has been performed. Recorded SSH commands alone cannot establish response consistency.')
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
        if view['comparisons']:
            st.dataframe(view['comparisons'], use_container_width=True, hide_index=True)
        else:
            st.info('No paired Stock and LSI audit reports are stored. Use the separate Stock vs LSI Comparison page to import private SSH command-output captures for evaluation.')
        st.subheader('Rule-based probe findings')
        if view['probes']:
            st.dataframe([{key: item.get(key) for key in
                           ('event_timestamp', 'rule_id', 'severity', 'description', 'session_id', 'status')}
                          for item in view['probes']], use_container_width=True, hide_index=True)
        else:
            st.info('No stored inspection-pattern findings. A finding describes observed behavior, not intent or C1–C6 quality.')
        st.subheader('Sequential vs parallel benchmark')
        if view['benchmark'] and view['benchmark'].get('results'):
            st.caption('OFFLINE SYNTHETIC MEASUREMENT · not live sensor performance')
            st.dataframe(view['benchmark'].get('results', []), use_container_width=True, hide_index=True)
        else:
            st.info('No measured benchmark supplied. Command-event counts do not measure latency or resource overhead.')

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

    def stock_lsi_comparison():
        render_comparison_page(st, key_prefix='decoy_comparison')

    @st.fragment(run_every=5)
    def live_stock_lsi():
        st.title('Live Stock vs LSI')
        st.caption('READ-ONLY SANITIZED COMMAND OBSERVATIONS')
        st.write('These records show what the SSH clients entered. They do not automatically prove what the honeypots returned.')
        stock_source = os.environ.get('LSI_STOCK_EVENTS_SOURCE')
        if stock_source is None and os.name == 'nt':
            stock_source = str(Path(os.environ.get('LOCALAPPDATA', '')) /
                               'lsi-cowrie-stock-soc' / 'stock-events.jsonl')
        stock_transfer_status = os.environ.get('LSI_STOCK_TRANSFER_STATUS')
        if stock_transfer_status is None and stock_source:
            stock_transfer_status = str(Path(stock_source).with_name('transfer-status.json'))
        try:
            feeds = comparison_view(stock_source, source,
                                    stock_transfer_status_path=stock_transfer_status,
                                    lsi_transfer_status_path=transfer_status)
        except ValueError:
            st.error('The comparison source configuration is invalid. Check the separate Stock path.')
            return
        for column, key, heading in zip(st.columns(2), ('stock', 'lsi'),
                                         ('WITHOUT LSI — Stock Cowrie', 'WITH LSI — LSI-Cowrie')):
            feed = feeds[key]
            with column:
                st.subheader(heading)
                st.metric('Monitoring feed', feed['status'])
                st.metric('SSH session', feed['session_status'])
                st.caption('Recently observed active sessions: ' + str(feed['active_count']))
                st.caption(feed['note'])
                if feed['error']:
                    st.warning('Source status: ' + feed['error'])
                st.caption('Transfer health: ' + feed['transfer_health'] +
                           ' · Last successful transfer: ' +
                           (feed['last_successful_transfer'] or 'Not verified'))
                st.caption('Last local file update: ' +
                           (feed['last_local_file_update'] or 'No file'))
                st.caption('Latest observed event: ' + (feed['last_event'] or 'Waiting for data'))
                if feed['malformed']:
                    st.warning(str(feed['malformed']) + ' malformed or mismatched record(s) skipped in the bounded tail')
                st.write('Latest recorded commands')
                st.dataframe(feed['commands'], use_container_width=True, hide_index=True)
                st.write('Observed session state')
                st.dataframe(feed['sessions'], use_container_width=True, hide_index=True)
                if not feed['commands'] and not feed['sessions']:
                    st.info('Waiting for sanitized events from this sensor.')
        st.subheader('Commands observed in both feeds')
        st.caption('Matching command text only; timestamps and sessions are not paired.')
        st.dataframe([{'command': command} for command in feeds['common_commands']],
                     use_container_width=True, hide_index=True)

    research_pages = [st.Page(research, title='C1–C6 Research Analytics'),
                      st.Page(stock_lsi_comparison, title='Stock vs LSI Comparison'),
                      st.Page(live_stock_lsi, title='Live Stock vs LSI')]
    benchmark_path = os.environ.get('LSI_SIEM_BENCHMARK')
    if benchmark_path:
        try:
            benchmark_data = json.loads(Path(benchmark_path).read_text(encoding='utf-8'))
            if benchmark_data.get('synthetic') is True and isinstance(benchmark_data.get('results'), list):
                @st.fragment(run_every=10)
                def benchmarks():
                    st.caption('OFFLINE SYNTHETIC MEASUREMENT · not live sensor performance')
                    st.dataframe(benchmark_data['results'], use_container_width=True, hide_index=True)
                research_pages.append(st.Page(benchmarks, title='Parallel Analysis Benchmarks'))
        except (OSError, ValueError, AttributeError):
            pass
    research_pages.append(st.Page(health, title='System Health'))
    st.navigation({
        'PRIMARY': [st.Page(decoy_observer, title='Decoy Observer', default=True),
                    st.Page(live_sessions, title='Live Sessions'),
                    st.Page(command_activity, title='Command Activity'),
                    st.Page(probe_intelligence, title='Probe Intelligence')],
        'SECURITY OPERATIONS': [st.Page(overview, title='SIEM Overview'),
                                st.Page(threats, title='Threat Detection'),
                                st.Page(monitor, title='Event Explorer'),
                                st.Page(sessions, title='Session Investigation')],
        'RESEARCH AND OPERATIONS': research_pages
    }).run()


if __name__ == '__main__':
    main()
