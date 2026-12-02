"""Read-only SOC projection of supplied Cowrie JSON records and audit reports."""
import json
from .analyzer import ProbeAnalyzer


class SOCService:
    def __init__(self, *, source='cowrie-json', synthetic=False):
        self.source, self.synthetic = source, synthetic
        self.events, self.audits = [], []
        self.analyzer = ProbeAnalyzer()

    def ingest(self, record):
        if isinstance(record, str):
            record = json.loads(record)
        if not isinstance(record, dict):
            raise ValueError('JSON record must be an object')
        if 'eventid' not in record or 'timestamp' not in record:
            raise ValueError('record requires eventid and timestamp')
        self.events.append(dict(record))

    def ingest_jsonl(self, stream):
        for line in stream:
            if line.strip():
                self.ingest(line)

    def add_audit(self, report, *, source='independent-ssh-auditor'):
        if not isinstance(report, dict) or 'contracts' not in report or 'overall' not in report:
            raise ValueError('invalid audit report')
        self.audits.append({'source': source, 'report': report})

    def dashboard(self):
        active, sessions, timeline, logins = {}, {}, [], []
        for index, event in enumerate(self.events):
            kind, session = event['eventid'], event.get('session')
            ref = {'event_index': index, 'timestamp': event['timestamp'], 'eventid': kind, 'session': session}
            if kind == 'cowrie.session.connect' and session:
                active[session] = index
                sessions.setdefault(session, []).append(ref)
            elif kind == 'cowrie.session.closed' and session:
                active.pop(session, None)
                sessions.setdefault(session, []).append(ref)
            elif kind == 'cowrie.command.input':
                timeline.append(dict(ref, command=event.get('input')))
                if session:
                    sessions.setdefault(session, []).append(ref)
            elif kind in ('cowrie.login.success', 'cowrie.login.failed'):
                logins.append(dict(ref, username=event.get('username'), src_ip=event.get('src_ip')))
                if session:
                    sessions.setdefault(session, []).append(ref)
        return {'source': self.source, 'synthetic': self.synthetic, 'sensor_status': {
                    'state': 'observed' if self.events else 'unknown', 'event_count': len(self.events),
                    'last_event_index': len(self.events) - 1 if self.events else None},
                'active_sessions': [{'session': key, 'connect_event_index': value} for key, value in active.items()],
                'session_timelines': sessions, 'login_timeline': logins, 'command_timeline': timeline,
                'probe_alerts': self.analyzer.analyze(self.events),
                'auditor_outcomes': [{'source': a['source'], 'overall': a['report']['overall'],
                                     'contracts': {k: v['verdict'] for k, v in a['report']['contracts'].items()}}
                                    for a in self.audits]}

    def dashboard_json(self):
        return json.dumps(self.dashboard(), indent=2, allow_nan=False)


def format_soc_dashboard(view):
    return ('SOC dashboard (' + ('synthetic fixture' if view['synthetic'] else view['source']) + ')\n'
            + f"Sensor: {view['sensor_status']['state']}; events: {view['sensor_status']['event_count']}\n"
            + f"Active sessions: {len(view['active_sessions'])}; commands: {len(view['command_timeline'])}; "
            + f"probe alerts: {len(view['probe_alerts'])}\n"
            + 'Rules: ' + ', '.join(a['rule_id'] for a in view['probe_alerts']) + '\n'
            + 'Audits: ' + ', '.join(a['overall'] for a in view['auditor_outcomes']))
