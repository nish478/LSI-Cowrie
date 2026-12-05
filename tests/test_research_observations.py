"""Synthetic fixtures only; Research Analytics reads but never updates data."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from lsi_cowrie.audit_runner import CONTRACT_COMMANDS
from lsi_cowrie.research_observations import build_research_observations
from lsi_cowrie.siem.dashboard import decoy_observer_view, research_view, threat_view
from lsi_cowrie.siem.storage import SIEMStore


NOW = datetime.now(timezone.utc)


def line(command, session, *, target=None, stamp=NOW):
    record = {'eventid': 'cowrie.command.input', 'timestamp': stamp.isoformat(),
              'session': session, 'input': command}
    if target:
        record['target'] = target
    return (json.dumps(record) + '\n').encode()


class ResearchObservationTests(unittest.TestCase):
    def test_empty_sources_and_missing_outputs_never_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = build_research_observations(root / 'missing-stock.jsonl',
                                                 root / 'missing-lsi.jsonl', now=NOW)
            self.assertEqual(result['stock']['error'], 'source_file_missing')
            self.assertEqual(result['lsi']['diagnostic_count'], 0)
            self.assertEqual(len(result['contracts']), 6)
            for row in result['contracts']:
                self.assertEqual(row['stock_result'], 'NOT EVALUATED')
                self.assertEqual(row['lsi_result'], 'NOT EVALUATED')
                self.assertFalse(row['lsi_evaluated'])
                self.assertEqual(row['lsi_output_evidence'], 'No command-output capture')
            self.assertIn('two timed samples', result['missing_evidence'])

    def test_counts_sessions_recent_window_and_contract_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stock, lsi = root / 'stock.jsonl', root / 'lsi.jsonl'
            stock.write_bytes(line('hostname', 'stock-1', target='stock') +
                              line('uptime', 'stock-1', target='stock') +
                              line('uptime', 'stock-1', target='stock'))
            lsi.write_bytes(line('hostname', 'lsi-1', target='lsi') +
                            line('date -u', 'lsi-2', target='lsi', stamp=NOW-timedelta(hours=2)) +
                            line('cat /proc/uptime', 'lsi-2', target='lsi') +
                            line('cat /etc/shadow', 'lsi-2', target='lsi'))
            report = build_research_observations(stock, lsi, now=NOW)
            self.assertEqual(report['stock']['diagnostic_count'], 2)  # identical raw line deduplicated
            self.assertEqual(report['stock']['duplicate_lines'], 1)
            self.assertEqual(report['stock']['distinct_sessions'], 1)
            self.assertEqual(report['lsi']['diagnostic_count'], 3)
            self.assertEqual(report['lsi']['distinct_sessions'], 2)
            self.assertEqual(report['lsi']['recent_diagnostic_count'], 2)
            self.assertEqual(report['lsi']['coverage_by_contract']['C2'], 2)
            self.assertNotIn('shadow', str(report))
            self.assertTrue(all(row['stock_result'] == 'NOT EVALUATED' and
                                row['lsi_result'] == 'NOT EVALUATED' for row in report['contracts']))

    def test_all_command_names_still_do_not_produce_false_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'lsi.jsonl'
            file.write_bytes(b''.join(line(command, 'one') for commands in CONTRACT_COMMANDS.values()
                                      for command in commands))
            result = build_research_observations(None, file, now=NOW)
            self.assertTrue(all(row['lsi_missing_commands'] == 'None in source window'
                                for row in result['contracts']))
            self.assertTrue(all(row['lsi_result'] == 'NOT EVALUATED'
                                for row in result['contracts']))

    def test_malformed_and_cross_source_mix_are_isolated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stock, lsi = root / 'stock.jsonl', root / 'lsi.jsonl'
            stock.write_bytes(b'{bad}\n' + line('uptime', 'one', target='lsi') +
                              line('uptime', 'one', target='stock'))
            lsi.write_bytes(line('date -u', 'two', target='lsi'))
            result = build_research_observations(stock, lsi, now=NOW)
            self.assertEqual(result['stock']['malformed_lines'], 2)
            self.assertEqual(result['stock']['diagnostic_count'], 1)
            self.assertEqual(result['lsi']['diagnostic_count'], 1)
            self.assertEqual(build_research_observations(lsi, lsi, now=NOW)['stock']['error'],
                             'source_collision')

    def test_only_observed_audit_record_supplies_verdict(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'lsi.jsonl'
            file.write_bytes(line('hostname', 'one'))
            synthetic = {'target_category': 'lsi', 'measurement_status': 'injected_test',
                         'synthetic': 1, 'audited_at': NOW.isoformat(),
                         'contracts': {'C1': 'PASS'}}
            observed = dict(synthetic, measurement_status='observed', synthetic=0,
                            audited_at=(NOW+timedelta(seconds=1)).isoformat(),
                            contracts={'C1': 'INCONCLUSIVE'})
            result = build_research_observations(None, file, [synthetic, observed], now=NOW)
            self.assertEqual(result['contracts'][0]['lsi_result'], 'INCONCLUSIVE')
            self.assertEqual(result['contracts'][1]['lsi_result'], 'NOT EVALUATED')
            only_synthetic = build_research_observations(None, file, [synthetic], now=NOW)
            self.assertEqual(only_synthetic['contracts'][0]['lsi_result'], 'NOT EVALUATED')

    def test_no_siem_session_health_or_benchmark_side_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = SIEMStore(root / 'siem.sqlite3')
            lsi = root / 'lsi.jsonl'
            lsi.write_bytes(line('uptime', 'one'))
            before = decoy_observer_view(store, lsi, now=NOW)
            findings = threat_view(store)
            db_bytes = store.path.read_bytes()
            self.assertIsNone(research_view(store)['benchmark'])
            build_research_observations(None, lsi, now=NOW)
            self.assertEqual(store.path.read_bytes(), db_bytes)
            self.assertEqual(decoy_observer_view(store, lsi, now=NOW), before)
            self.assertEqual(threat_view(store), findings)


if __name__ == '__main__':
    unittest.main()
