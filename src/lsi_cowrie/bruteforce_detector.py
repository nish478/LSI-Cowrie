"""Explainable authentication-pattern rules; alerts do not establish intent."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass

from .parallel_analyzer import AUTH_KINDS


@dataclass(frozen=True)
class DetectionConfig:
    window_seconds: int = 60
    failures: int = 5
    high_frequency: int = 10
    concurrent_sessions: int = 3
    distributed_sources: int = 3
    distributed_attempts_each: int = 3
    escalation_first: int = 2
    escalation_second: int = 5
    cooldown_seconds: int = 60

    def __post_init__(self):
        if any(not isinstance(value, int) or isinstance(value, bool) or value < 1
               for value in vars(self).values()):
            raise ValueError('all detection settings must be positive integers')


class BruteForceDetector:
    def __init__(self, config=None):
        self.config = config or DetectionConfig()

    def detect(self, events):
        """Evaluate one merged timeline; never infer malicious intent from scores."""
        cfg = self.config
        timeline = sorted(events, key=lambda e: (e['timestamp'], e['event_index']))
        auth = [e for e in timeline if e['eventid'] in AUTH_KINDS and e.get('src_ip')]
        alerts, last = [], {}

        def emit(rule, source, evidence, end, explanation):
            key = (rule, source)
            if not evidence or end - last.get(key, float('-inf')) < cfg.cooldown_seconds:
                return
            last[key] = end
            alerts.append({'rule_id': rule, 'category': 'authentication_pattern',
                           'severity': 'review', 'source': source, 'timestamp': end,
                           'evidence': [e['event_index'] for e in evidence],
                           'observed_count': len(evidence), 'explanation': explanation,
                           'confidence_meaning': 'deterministic threshold match; intent is unknown'})

        by_source = defaultdict(deque)
        recent_all = deque()
        for event in auth:
            source = event['src_ip']
            group = by_source[source]
            group.append(event)
            now = event['timestamp']
            while group and group[0]['timestamp'] < now - 2 * cfg.window_seconds:
                group.popleft()
            window = [e for e in group if now - cfg.window_seconds <= e['timestamp'] <= now]
            failures = [e for e in window if e['eventid'] == 'cowrie.login.failed']
            if len(failures) >= cfg.failures:
                emit('BF-01', source, failures, now, 'Repeated failed logins from one source in the configured window')
            if len(window) >= cfg.high_frequency:
                emit('BF-02', source, window, now, 'Authentication event rate exceeded the configured count per window')
            prior = [e for e in group if now - 2 * cfg.window_seconds <= e['timestamp'] < now - cfg.window_seconds]
            if len(prior) >= cfg.escalation_first and len(window) >= cfg.escalation_second and len(window) > len(prior):
                emit('BF-05', source, window, now, 'Current window has more attempts than the preceding window')

            recent_all.append(event)
            while recent_all and recent_all[0]['timestamp'] < now - cfg.window_seconds:
                recent_all.popleft()
            correlated = defaultdict(list)
            for candidate in recent_all:
                correlated[candidate['src_ip']].append(candidate)
            qualified = {s: values for s, values in correlated.items() if len(values) >= cfg.distributed_attempts_each}
            if len(qualified) >= cfg.distributed_sources:
                evidence = [e for values in qualified.values() for e in values]
                emit('BF-04', 'multiple sources', evidence, now,
                     'Several sources crossed the same activity threshold; correlation does not prove coordination')

        # Cowrie connect/close entries supply the only supported overlap evidence.
        open_sessions, authenticated_sessions = {}, defaultdict(set)
        for event in timeline:
            session = event.get('session')
            if not session:
                continue
            if event['eventid'] == 'cowrie.session.connect':
                open_sessions[session] = event
            elif event['eventid'] == 'cowrie.session.closed':
                open_sessions.pop(session, None)
                for active_set in authenticated_sessions.values():
                    active_set.discard(session)
            elif event['eventid'] in AUTH_KINDS and event.get('src_ip'):
                if session in open_sessions:
                    authenticated_sessions[event['src_ip']].add(session)
                overlapping = sorted(authenticated_sessions[event['src_ip']])
                if len(overlapping) >= cfg.concurrent_sessions:
                    evidence = [open_sessions[s] for s in overlapping]
                    emit('BF-03', event['src_ip'], evidence, event['timestamp'],
                         'Multiple observed open sessions from this source contain authentication activity')
        alerts.sort(key=lambda item: (item['timestamp'], item['rule_id'], item['source']))
        return alerts
