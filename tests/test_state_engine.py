import unittest
from datetime import datetime, timezone, timedelta
from lsi_cowrie.state_engine import VirtualMachine
from lsi_cowrie.renderers import audit_time_process, proc_uptime, ps_aux


class FakeClock:
    def __init__(self):
        self.tick = 100.0
        self.wall = datetime(2026, 11, 28, 18, 30, tzinfo=timezone.utc)

    def monotonic(self):
        return self.tick

    def now(self):
        return self.wall


class TestConsistency(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.vm = VirtualMachine(initial_uptime_seconds=72*86400,
                                 wall_now=self.clock.now,
                                 monotonic_now=self.clock.monotonic)

    def test_pid1_begins_after_boot(self):
        s = self.vm.snapshot()
        self.assertTrue(s.boot_at <= s.processes[0].started_at <= s.now)
        self.assertTrue(audit_time_process(s)["passed"])

    def test_uptime_advances_using_monotonic_time(self):
        before = self.vm.snapshot()
        self.clock.tick += 15
        after = self.vm.snapshot()
        self.assertEqual(after.uptime_seconds - before.uptime_seconds, 15)
        self.assertEqual(after.boot_at, before.boot_at)
        self.assertIn(f"{after.uptime_seconds:.2f}", proc_uptime(after))

    def test_process_start_is_not_before_boot(self):
        self.clock.tick += 30
        p = self.vm.add_process(1200, "root", "sshd")
        s = self.vm.snapshot()
        self.assertTrue(s.boot_at <= p.started_at <= s.now)
        self.assertIn("sshd", ps_aux(s))

    def test_reject_invalid_pid(self):
        with self.assertRaises(ValueError):
            self.vm.add_process(1, "root", "duplicate-init")

    def test_negative_uptime_rejected(self):
        with self.assertRaises(ValueError):
            VirtualMachine(initial_uptime_seconds=-1)

    def test_backward_monotonic_clock_rejected(self):
        self.clock.tick -= 2
        with self.assertRaises(RuntimeError):
            self.vm.snapshot()

    def test_same_snapshot_consistent(self):
        s = self.vm.snapshot()
        self.assertAlmostEqual((s.now - s.boot_at).total_seconds(), s.uptime_seconds)
        self.assertTrue(audit_time_process(s)["passed"])

if __name__ == "__main__":
    unittest.main()
