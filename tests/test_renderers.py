import unittest
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from lsi_cowrie import (VirtualMachine, Process, load_persona, date_u, uptime,
                        proc_uptime, ps_aux, audit_time_process, ClockRegressionError)

CONFIG = Path(__file__).resolve().parents[1] / 'config' / 'persona.json'
HEADER = 'USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND'


class TestFoundation(unittest.TestCase):
    def setUp(self):
        self.tick = 100.0
        self.persona = load_persona(CONFIG)
        self.anchor = datetime(2026, 11, 28, 14, 22, tzinfo=timezone.utc).timestamp()
        self.vm = VirtualMachine.from_persona(self.persona, wall_now=self.anchor,
                                             monotonic_fn=lambda: self.tick)

    def test_anchor_and_four_outputs(self):
        s = self.vm.snapshot()
        self.assertEqual(s.boot_at, datetime(2026, 9, 16, 16, 22, tzinfo=timezone.utc))
        self.assertEqual(date_u(s), 'Sat Nov 28 14:22:00 UTC 2026\n')
        self.assertEqual(uptime(s), '14:22:00 up 72 days, 22:00, 1 user, load average: 0.03, 0.02, 0.01\n')
        self.assertEqual(proc_uptime(s), '6300000.00 11844000.00\n')
        rows = ps_aux(s).splitlines()
        self.assertEqual(rows[0], HEADER)
        for row, process in zip(rows[1:], s.processes):
            fields = row.split(maxsplit=10)
            self.assertEqual(len(fields), 11)
            self.assertEqual(int(fields[1]), process.pid)
            self.assertEqual(fields[8], 'Sep16')
            self.assertEqual(fields[10], process.command)
        self.assertNotIn('Jul22', ps_aux(s))
        self.assertEqual(rows[1].split(maxsplit=10)[9], '2:05')
        self.assertTrue(audit_time_process(s)['passed'])

    def test_progression_and_renderer_purity(self):
        before = self.vm.snapshot()
        outputs = tuple(f(before) for f in (date_u, uptime, proc_uptime, ps_aux))
        self.tick += 15
        p = self.vm.add_process(1200, 'root', 'sshd: root@pts/0', cpu_time_seconds=65)
        after = self.vm.snapshot()
        self.assertEqual(after.current_time - before.current_time, 15)
        self.assertEqual(after.uptime_seconds - before.uptime_seconds, 15)
        self.assertEqual(after.boot_time, before.boot_time)
        self.assertAlmostEqual(after.idle_seconds - before.idle_seconds, 28.2)
        self.assertEqual(p.start_time, after.current_time)
        self.assertEqual(ps_aux(after).splitlines()[-1].split(maxsplit=10)[8:10], ['14:22', '1:05'])
        self.assertEqual(outputs, tuple(f(before) for f in (date_u, uptime, proc_uptime, ps_aux)))

    def test_regression_against_intermediate_readings(self):
        for operation in ('snapshot', 'add', 'remove'):
            with self.subTest(operation=operation):
                self.setUp()
                self.vm.add_process(900, 'root', 'worker')
                self.tick = 110
                self.vm.snapshot()
                self.tick = 105
                with self.assertRaises(ValueError) as caught:
                    if operation == 'snapshot':
                        self.vm.snapshot()
                    elif operation == 'add':
                        self.vm.add_process(901, 'root', 'worker')
                    else:
                        self.vm.remove_process(900)
                self.assertIsInstance(caught.exception, RuntimeError)
                self.tick = 110
                self.assertIn(900, [p.pid for p in self.vm.snapshot().processes])

    def test_operation_readings_update_high_water_mark(self):
        self.tick = 120
        self.vm.add_process(900, 'root', 'worker')
        self.tick = 119
        with self.assertRaises(ClockRegressionError):
            self.vm.snapshot()
        self.tick = 130
        self.vm.remove_process(900)
        self.tick = 129
        with self.assertRaises(ValueError):
            self.vm.snapshot()

    def test_nonfinite_clock_and_process_inputs(self):
        for value in (float('nan'), float('inf'), -float('inf')):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    VirtualMachine(initial_uptime_seconds=value)
                with self.assertRaises(ValueError):
                    VirtualMachine(monotonic_now=lambda: value)
                with self.assertRaises(ValueError):
                    VirtualMachine.from_persona(self.persona, wall_now=value)
                with self.assertRaises(ValueError):
                    Process(5, 'root', 'worker', value)
                self.tick = value
                with self.assertRaises(ValueError):
                    self.vm.snapshot()
                with self.assertRaises(ValueError):
                    self.vm.add_process(900, 'root', 'worker')
                with self.assertRaises(ValueError):
                    self.vm.remove_process(550)
                self.tick = 100
                for field in ('cpu_percent', 'mem_percent', 'cpu_time_seconds'):
                    with self.assertRaises(ValueError):
                        self.vm.add_process(900, 'root', 'worker', **{field: value})
        self.assertNotIn(900, [p.pid for p in self.vm.snapshot().processes])

    def test_lifecycle_and_immutable_sorted_snapshots(self):
        self.vm.add_process(900, 'root', 'worker')
        self.vm.add_process(800, 'root', 'worker')
        old = self.vm.snapshot()
        self.assertEqual([p.pid for p in old.processes], sorted(p.pid for p in old.processes))
        with self.assertRaises(ValueError):
            self.vm.add_process(900, 'root', 'duplicate')
        with self.assertRaises(ValueError):
            self.vm.remove_process(1)
        with self.assertRaises(KeyError):
            self.vm.remove_process(999)
        self.vm.remove_process(900)
        self.assertIn(900, [p.pid for p in old.processes])
        self.assertNotIn(900, [p.pid for p in self.vm.snapshot().processes])
        with self.assertRaises(FrozenInstanceError):
            old.uptime_seconds = 0
        with self.assertRaises(FrozenInstanceError):
            old.processes[0].pid = 2
        with self.assertRaises(ValueError):
            self.vm.add_process(True, 'root', 'bad')
        with self.assertRaises(ValueError):
            self.vm.add_process(900, 'root', 'bad', start_time=self.anchor + 1)

    def test_start_column_utc_midnight_and_day_boundary(self):
        s = self.vm.snapshot()
        now = datetime(2026, 11, 28, 0, 0, tzinfo=timezone.utc)
        for seconds, expected in ((0, '00:00'), (1, 'Nov27'), (86400, 'Nov27')):
            with self.subTest(seconds=seconds):
                p = Process(5, 'root', 'worker with args', now.timestamp() - seconds)
                sample = replace(s, now=now, processes=(p,))
                fields = ps_aux(sample).splitlines()[1].split(maxsplit=10)
                self.assertEqual(fields[8], expected)
                self.assertEqual(fields[10], 'worker with args')

    def test_idle_model_and_uptime_boundaries(self):
        for cores, ratio in ((1, 1.0), (2, 0.94), (4, 0.0), (1, 0.5)):
            vm = VirtualMachine.from_persona(replace(self.persona, cpu_cores=cores, idle_ratio=ratio),
                                             wall_now=self.anchor, monotonic_fn=lambda: 0)
            s = vm.snapshot()
            elapsed, idle = map(float, proc_uptime(s).split())
            self.assertEqual(idle, elapsed * cores * ratio)
            if cores * ratio != 1:
                self.assertNotEqual(elapsed, idle)
        s = self.vm.snapshot()
        for seconds, expected in ((0, '0 min'), (60, '1 min'), (3600, ' 1:00'), (86400, '1 day, 0 min')):
            self.assertIn(f'up {expected}, 0 users', uptime(replace(s, uptime_seconds=seconds, active_users=0)))

    def test_concurrent_registry_snapshots(self):
        def work(pid):
            self.vm.add_process(pid, 'root', 'worker')
            snapshot = self.vm.snapshot()
            self.vm.remove_process(pid)
            return snapshot
        with ThreadPoolExecutor(max_workers=4) as pool:
            snapshots = list(pool.map(work, range(2000, 2020)))
        for s in snapshots:
            self.assertTrue(audit_time_process(s)['passed'])
            self.assertEqual(len({p.pid for p in s.processes}), len(s.processes))
        self.assertEqual(len(self.vm.snapshot().processes), len(self.persona.baseline_processes))

    def test_naive_wall_clock_and_overflow_rejected(self):
        with self.assertRaises(ValueError):
            VirtualMachine(wall_now=lambda: datetime(2026, 1, 1))
        with self.assertRaises(ValueError):
            VirtualMachine(initial_uptime_seconds=1e300)
        self.tick = 1e300
        with self.assertRaises(ValueError):
            self.vm.snapshot()
