"""Deterministic classification of observed diagnostic command sequences."""
from datetime import datetime, timezone
import shlex

RULES = {'R1': {'commands': {'uname -a', 'cat /proc/version', 'free -m', 'uptime'}, 'seconds': 60, 'confidence': 0.9}, 'R2': {'commands': {'ps aux', 'ps -ef', 'who', 'w'}, 'seconds': 60, 'confidence': 0.8}}


def _time(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc).timestamp()


def _command(value):
    try:
        return shlex.join(shlex.split(value)).replace("'", '')
    except ValueError:
        return ''


class ProbeAnalyzer:
    """Rules report inspection patterns; confidence describes pattern fit only."""
    def analyze(self, events):
        commands = []
        for index, event in enumerate(events):
            if event.get('eventid') not in ('cowrie.command.input', 'command'):
                continue
            try:
                stamp = _time(event['timestamp'])
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
            commands.append((stamp, index, event.get('session'), _command(event.get('input', ''))))
        commands.sort()
        findings = []
        for session in sorted({c[2] for c in commands if isinstance(c[2], str)}):
            group = [c for c in commands if c[2] == session]
            for rule_id, rule in RULES.items():
                for end, item in enumerate(group):
                    if item[3] not in rule['commands']:
                        continue
                    window = [c for c in group[:end + 1] if item[0] - rule['seconds'] <= c[0] <= item[0]]
                    seen = {c[3] for c in window}
                    if rule['commands'] <= seen:
                        evidence = []
                        for name in sorted(rule['commands']):
                            matched = next(c for c in window if c[3] == name)
                            evidence.append({'event_index': matched[1], 'command': name})
                        findings.append({'classification': 'system_inspection_pattern', 'rule_id': rule_id,
                                         'session': session, 'confidence': rule['confidence'],
                                         'confidence_meaning': 'deterministic pattern match; no intent inferred',
                                         'explanation': 'Observed correlated diagnostic commands in one session within 60 seconds; intent is unknown',
                                         'timestamp': item[0],
                                         'first_timestamp': min(c[0] for c in window),
                                         'last_timestamp': item[0], 'evidence': evidence})
                        break
        return findings
