import json
import unittest
from lsi_cowrie import ProbeAnalyzer, SOCService


def event(second, command, session='s'):
    return {'eventid': 'cowrie.command.input', 'timestamp': f'2026-11-28T14:22:{second:02d}Z',
            'session': session, 'input': command}


class TestSOC(unittest.TestCase):
    def test_correlated_pattern_evidence(self):
        events = [event(i, c) for i, c in enumerate(('uname -a', 'cat /proc/version', 'free -m', 'uptime'))]
        findings = ProbeAnalyzer().analyze(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['rule_id'], 'R1')
        self.assertEqual([e['event_index'] for e in findings[0]['evidence']], [1, 2, 0, 3])
        self.assertIn('no intent inferred', findings[0]['confidence_meaning'])

    def test_unrelated_and_cross_session_commands_do_not_alert(self):
        events = [event(0, 'ls'), event(1, 'uname -a'), event(2, 'cat /proc/version', 'other'),
                  event(3, 'free -m'), event(4, 'uptime')]
        self.assertEqual(ProbeAnalyzer().analyze(events), [])

    def test_session_lifecycle_command_timeline_and_audit(self):
        service = SOCService(source='fixture', synthetic=True)
        service.ingest_jsonl([json.dumps({'eventid': 'cowrie.session.connect', 'timestamp': '2026-11-28T14:22:00Z', 'session': 's'}) + '\n',
                             json.dumps(event(1, 'uname -a')) + '\n'])
        service.add_audit({'overall': 'PASS', 'contracts': {'C1': {'verdict': 'PASS'}}})
        view = service.dashboard()
        self.assertEqual(view['active_sessions'][0]['connect_event_index'], 0)
        self.assertEqual(view['command_timeline'][0]['event_index'], 1)
        self.assertEqual(view['auditor_outcomes'][0]['contracts'], {'C1': 'PASS'})
        self.assertTrue(view['synthetic'])
        service.ingest({'eventid': 'cowrie.session.closed', 'timestamp': '2026-11-28T14:22:02Z', 'session': 's'})
        self.assertEqual(service.dashboard()['active_sessions'], [])

    def test_unknown_sensor_and_invalid_records(self):
        service = SOCService()
        self.assertEqual(service.dashboard()['sensor_status']['state'], 'unknown')
        with self.assertRaises(ValueError):
            service.ingest({'eventid': 'cowrie.command.input'})


if __name__ == '__main__':
    unittest.main()
