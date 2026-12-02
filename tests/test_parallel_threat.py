import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from lsi_cowrie.parallel_analyzer import ParallelEventAnalyzer, normalize_events, partition_events
from lsi_cowrie.bruteforce_detector import BruteForceDetector, DetectionConfig
from lsi_cowrie.parallel_demo import synthetic_events, run_benchmark
from lsi_cowrie.soc_live import LiveLogReader
from lsi_cowrie.soc_web import DashboardBackend


def event(second, kind='cowrie.login.failed', source='192.0.2.1', session='s'):
    return {'eventid': kind, 'timestamp': f'2026-01-01T00:{second // 60:02d}:{second % 60:02d}Z',
            'src_ip': source, 'session': session}


class TestParallelThreat(unittest.TestCase):
    def test_partition_and_equivalence_across_boundaries(self):
        records = [event(i, session=f's{i}') for i in range(20)]
        self.assertEqual([len(x) for x in partition_events(records, 3)], [3, 3, 3, 3, 3, 3, 2])
        with ParallelEventAnalyzer(2, 3) as analyzer:
            result, timing = analyzer.analyze(records)
        self.assertEqual(result, normalize_events(records, 3))
        self.assertEqual(timing['mode'], 'parallel')
        self.assertIn('BF-01', {a['rule_id'] for a in BruteForceDetector().detect(result)})

    def test_malformed_duplicate_and_out_of_order(self):
        records = [event(5), {'eventid': 'cowrie.login.failed', 'timestamp': 'bad'}, event(1), event(5)]
        result = normalize_events(records, 2)
        self.assertEqual(len(result), 2)
        self.assertLess(result[0]['timestamp'], result[1]['timestamp'])

    def test_source_inherited_only_from_observed_session(self):
        records = [event(0, 'cowrie.session.connect', session='known'),
                   {'eventid': 'cowrie.login.failed', 'timestamp': '2026-01-01T00:00:01Z', 'session': 'known'},
                   {'eventid': 'cowrie.login.failed', 'timestamp': '2026-01-01T00:00:02Z', 'session': 'unknown'}]
        normalized = normalize_events(records, 1)
        self.assertEqual(normalized[1]['src_ip'], '192.0.2.1')
        self.assertIsNone(normalized[2]['src_ip'])

    def test_all_rules_and_cooldown(self):
        records = [event(i, session=f'a{i}') for i in (0, 1, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71)]
        records += [event(68 + j, source=f'192.0.2.{source}', session=f'd{source}-{j}')
                    for source in (2, 3, 4) for j in range(3)]
        records += [event(80, 'cowrie.session.connect', session=f'c{i}') for i in range(3)]
        records += [event(81, session=f'c{i}') for i in range(3)]
        alerts = BruteForceDetector().detect(normalize_events(records))
        self.assertEqual({a['rule_id'] for a in alerts}, {f'BF-0{i}' for i in range(1, 6)})
        self.assertEqual(len([a for a in alerts if a['rule_id'] == 'BF-01' and a['source'] == '192.0.2.1']), 1)
        self.assertIn('does not prove coordination', next(a['explanation'] for a in alerts if a['rule_id'] == 'BF-04'))

    def test_worker_failure_falls_back_and_recovers(self):
        records = [event(i, session=f's{i}') for i in range(5)]
        with ParallelEventAnalyzer(2, 2) as analyzer:
            with patch('lsi_cowrie.parallel_analyzer.ProcessPoolExecutor', side_effect=OSError('secret credentials')):
                result, timing = analyzer.analyze(records)
            self.assertEqual(timing['mode'], 'sequential_fallback')
            self.assertEqual(result, normalize_events(records, 2))
            self.assertEqual(analyzer.analyze(records)[1]['mode'], 'parallel')

    def test_sanitization_and_dashboard_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            log, state = Path(tmp) / 'events.jsonl', Path(tmp) / 'state.json'
            records = [dict(event(i, session=f's{i}'), password='never-export', token='also-secret') for i in range(6)]
            log.write_text(''.join(json.dumps(x) + '\n' for x in records))
            backend = DashboardBackend(log, state, workers=1, chunk_size=2)
            try:
                for _ in range(50):
                    view = backend.snapshot()
                    if view['parallel_threat_intelligence']['status'] == 'ready':
                        break
                    time.sleep(.01)
                threat = view['parallel_threat_intelligence']
                self.assertEqual(threat['total_attempts'], 6)
                self.assertEqual(threat['failures'], 6)
                self.assertEqual(threat['benchmark'], None)
                self.assertNotIn('never-export', state.read_text())
                self.assertNotIn('also-secret', json.dumps(view))
            finally:
                backend.close()

    def test_parallel_dashboard_and_empty_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            log, state = Path(tmp) / 'events.jsonl', Path(tmp) / 'state.json'
            backend = DashboardBackend(log, state, workers=2, chunk_size=2)
            try:
                self.assertEqual(backend.snapshot()['parallel_threat_intelligence']['status'], 'waiting')
                log.write_text(''.join(json.dumps(event(i, session=f's{i}')) + '\n' for i in range(7)))
                for _ in range(100):
                    threat = backend.snapshot()['parallel_threat_intelligence']
                    if threat['status'] == 'ready' and threat['total_attempts'] == 7:
                        break
                    time.sleep(.02)
                self.assertEqual(threat['status'], 'ready')
                self.assertEqual(threat['total_attempts'], 7)
                self.assertEqual(threat['processing']['mode'], 'parallel')
                self.assertEqual(threat['active_workers'], 0)
            finally:
                backend.close()

    def test_synthetic_reproducible_benchmark_equivalence(self):
        self.assertEqual(synthetic_events(10, 3), synthetic_events(10, 3))
        report = run_benchmark(100, (1, 2), 16)
        self.assertTrue(report['synthetic'])
        self.assertTrue(all(row['equivalent'] for row in report['results']))


if __name__ == '__main__':
    unittest.main()
