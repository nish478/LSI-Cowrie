"""Deterministic LDNE snapshots, renderer consistency and provenance."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from lsi_cowrie.adapter import CowrieAdapter
from lsi_cowrie.auditor import SSHAuditor
from lsi_cowrie.decoy_noise import CATALOG, PID_BASE, LivingDecoyNoise, write_report
from lsi_cowrie.demo import AdapterSSHSimulation
from lsi_cowrie.persona import load_persona
from lsi_cowrie.noise_research import run_offline_noise_comparison
from lsi_cowrie.siem.normalize import normalize_record
from lsi_cowrie.renderers import audit_time_process, free_m, proc_meminfo, ps_aux, ps_ef, top_bn1, uptime
from lsi_cowrie.siem import SIEMStore
from lsi_cowrie.siem.dashboard import noise_dashboard_view
from lsi_cowrie.state_engine import VirtualMachine


class TestDecoyNoise(unittest.TestCase):
    def setUp(self):
        self.tick = [0.0]
        self.anchor = datetime(2026, 12, 2, tzinfo=timezone.utc)
        self.vm = VirtualMachine('decoy', 0, wall_now=lambda: self.anchor,
                                 monotonic_now=lambda: self.tick[0])

    def at(self, seconds):
        self.tick[0] = seconds
        return self.vm.snapshot()

    def test_off_mode_is_exact_zero_noise_control(self):
        ordinary = self.at(100)
        self.vm.set_noise_engine(LivingDecoyNoise('off', seed=7))
        self.assertEqual(self.at(100), ordinary)
        self.assertEqual(LivingDecoyNoise('off').timeline(ordinary), [])

    def test_replay_stable_pid_and_lifecycle_boundaries(self):
        engine = LivingDecoyNoise('high', seed=7)
        self.vm.set_noise_engine(engine)
        offset = engine._offset(CATALOG[1])
        before = self.at(offset - 0.01)
        self.assertNotIn(PID_BASE + 1, [p.pid for p in before.processes])
        started = self.at(offset)
        self.assertIn(PID_BASE + 1, [p.pid for p in started.processes])
        self.assertEqual(started, self.at(offset))
        stopped = self.at(offset + CATALOG[1].duration_seconds)
        self.assertNotIn(PID_BASE + 1, [p.pid for p in stopped.processes])
        later = self.at(offset + CATALOG[1].period_seconds)
        self.assertIn(PID_BASE + 1, [p.pid for p in later.processes])
        self.assertEqual([p for p in later.processes if p.pid == PID_BASE + 1][0].start_time,
                         later.boot_time + offset + CATALOG[1].period_seconds)
        replay_tick = [0.0]
        other = VirtualMachine('decoy', 0, wall_now=lambda: self.anchor,
                               monotonic_now=lambda: replay_tick[0])
        other.set_noise_engine(LivingDecoyNoise('high', seed=7))
        replay_tick[0] = self.tick[0]
        self.assertEqual(other.snapshot(), later)

    def test_memory_cpu_load_and_cross_command_snapshot(self):
        self.vm.set_noise_engine(LivingDecoyNoise('high', seed=3))
        base = VirtualMachine('decoy', 0, wall_now=lambda: self.anchor,
                              monotonic_now=lambda: self.tick[0])
        state = self.at(200)
        plain = base.snapshot()
        rss = sum(p.rss_kib for p in state.processes if p.pid >= PID_BASE)
        self.assertEqual(state.memory.process_rss_kib - plain.memory.process_rss_kib, rss)
        self.assertEqual(plain.memory.free_kib - state.memory.free_kib, rss)
        self.assertEqual(state.memory.total_kib,
                         state.memory.used_kib + state.memory.free_kib + state.memory.buff_cache_kib)
        self.assertLessEqual(state.idle_seconds, plain.idle_seconds)
        self.assertTrue(audit_time_process(state)['passed'])
        for renderer in (ps_aux, ps_ef, top_bn1):
            self.assertIn(str(PID_BASE), renderer(state))
        self.assertIn(str(state.memory.free_kib), proc_meminfo(state))
        self.assertIn(str(state.memory.free_kib // 1024), free_m(state))
        self.assertIn('load average:', uptime(state))
        self.assertIn(str(state.memory.total_kib), top_bn1(state))

    def test_intensity_limits_and_validation(self):
        with self.assertRaises(ValueError):
            LivingDecoyNoise('extreme')
        with self.assertRaises(ValueError):
            LivingDecoyNoise('low', seed=-1)
        for mode, maximum in (('off', 0), ('low', 1), ('medium', 2), ('high', 3)):
            self.vm.set_noise_engine(LivingDecoyNoise(mode))
            self.assertLessEqual(sum(p.pid >= PID_BASE for p in self.at(200).processes), maximum)

    def test_noise_reservation_protects_session_capacity(self):
        self.vm.set_noise_engine(LivingDecoyNoise('high'))
        free = self.vm.snapshot().memory.free_kib
        with self.assertRaises(ValueError):
            self.vm.add_process(20, 'root', '/bin/too-big', rss_kib=free)
        with self.assertRaises(ValueError):
            self.vm.open_session('oversized', sshd_rss_kib=free, shell_rss_kib=0)
        self.assertEqual(len(self.vm.snapshot().processes), 1)

    def test_pid_collision_rejected_before_enabling(self):
        self.vm.add_process(PID_BASE, 'root', '/bin/existing')
        with self.assertRaises(ValueError):
            self.vm.set_noise_engine(LivingDecoyNoise('low'))

    def test_sessions_remain_consistent_concurrently(self):
        self.vm.set_noise_engine(LivingDecoyNoise('high'))
        def one(index):
            session = self.vm.open_session(f'session-{index}')
            snap = self.vm.snapshot()
            self.assertIn(session.shell_pid, [p.pid for p in snap.processes])
            self.vm.close_session(session.session_id)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(one, range(12)))
        self.assertFalse(self.vm.snapshot().sessions)

    def test_event_provenance_deduplication_and_volume(self):
        engine = LivingDecoyNoise('high', seed=4)
        self.vm.set_noise_engine(engine)
        snapshot = self.at(1000)
        events = engine.timeline(snapshot, horizon_seconds=3600, limit=8)
        self.assertLessEqual(len(events), 8)
        self.assertEqual(len({row['event_id'] for row in events}), len(events))
        self.assertEqual(events, engine.timeline(snapshot, horizon_seconds=3600, limit=8))
        self.assertTrue(all(row['provenance'] == 'synthetic_decoy' for row in events))
        self.assertTrue(all(row['phase'] in {'start', 'steady', 'stop'} for row in events))
        with self.assertRaises(ValueError):
            engine.timeline(snapshot, horizon_seconds=3601)
        with self.assertRaises(ValueError):
            engine.timeline(snapshot, limit=101)
        for event in events:
            with self.assertRaises(ValueError):
                normalize_record(event, key=b'a' * 32, ingested_at='2026-12-02T00:00:00Z')

    def test_adapter_report_and_siem_separation(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / 'noise.json'
            db = SIEMStore(Path(root) / 'siem.sqlite3')
            self.vm.set_noise_engine(LivingDecoyNoise('medium', seed=5))
            self.at(100)
            adapter = CowrieAdapter(self.vm, noise_report_path=file)
            self.assertIn(str(PID_BASE), adapter.dispatch('ps', ['aux']))
            self.assertEqual(adapter.dispatch('top', ['-bn1']).count(str(PID_BASE)) >= 1, True)
            report = json.loads(file.read_text(encoding='utf-8'))
            self.assertEqual(report['provenance'], 'synthetic_decoy')
            self.assertEqual(db.overview()['total_events'], 0)
            self.assertEqual(db.overview()['open_alerts'], 0)
            display = noise_dashboard_view(file)
            self.assertEqual(display['mode'], 'medium')
            self.assertEqual(display['health'], 'ready')
            self.assertEqual(display['synthetic_rss_kib'], report['synthetic_rss_kib'])
            report['active_workloads'][0]['password'] = 'must-not-render'
            write_report(file, report)
            self.assertNotIn('must-not-render', json.dumps(noise_dashboard_view(file)))
            future = datetime.now(timezone.utc) + timedelta(seconds=31)
            self.assertEqual(noise_dashboard_view(file, now=future)['health'], 'stale')

    def test_report_bounds_and_invalid_file(self):
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / 'report.json'
            self.assertEqual(noise_dashboard_view(file)['health'], 'unavailable')
            self.vm.set_noise_engine(LivingDecoyNoise('low'))
            write_report(file, self.vm._noise_engine.report(self.at(100)))
            self.assertEqual(noise_dashboard_view(file)['health'], 'ready')
            file.write_text(json.dumps({'schema_version': 1, 'provenance': 'observed_ssh'}))
            self.assertEqual(noise_dashboard_view(file)['health'], 'unavailable')

    def test_existing_c1_c6_auditor_criteria_on_noise_simulation(self):
        persona = load_persona(Path(__file__).resolve().parents[1] / 'config' / 'persona.json')
        tick = [0.0]
        machine = VirtualMachine.from_persona(persona, wall_now=self.anchor.timestamp(),
                                               monotonic_fn=lambda: tick[0])
        machine.set_noise_engine(LivingDecoyNoise('high', seed=11))
        machine.open_session('offline-audit')
        transport = AdapterSSHSimulation(CowrieAdapter(machine), 'offline-audit')
        def advance(seconds):
            tick[0] += seconds
        report = SSHAuditor(transport, monotonic=lambda: tick[0], sleep=advance).run(samples=2, interval=15)
        self.assertEqual({code: row['verdict'] for code, row in report['contracts'].items()},
                         {f'C{index}': 'PASS' for index in range(1, 7)})

    def test_offline_research_report_labels_stock_unmeasured(self):
        persona = load_persona(Path(__file__).resolve().parents[1] / 'config' / 'persona.json')
        comparison = run_offline_noise_comparison(persona, seed=7, mode='medium')
        self.assertTrue(comparison['synthetic'])
        self.assertEqual(comparison['results'][0]['measurement'], 'NOT_MEASURED')
        for row in comparison['results'][1:]:
            self.assertEqual(row['measurement'], 'OFFLINE_SYNTHETIC')
            self.assertEqual(row['pass'] + row['fail'] + row['inconclusive'], 6)
            self.assertNotIn('raw_observations', row)
        self.assertEqual(comparison['results'][1]['active_virtual_workloads'], 0)
        self.assertGreater(comparison['results'][2]['active_virtual_workloads'], 0)


if __name__ == '__main__':
    unittest.main()
