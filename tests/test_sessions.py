"""C4/C5/C6 checks against atomic state and independently parsed command output."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from pathlib import Path
from threading import Barrier
import unittest

from lsi_cowrie import Session, VirtualMachine, load_persona, ps_aux, ps_ef, who, w, uptime


CONFIG = Path(__file__).resolve().parents[1] / 'config' / 'persona.json'
EF_HEADER = 'UID        PID  PPID  C STIME TTY          TIME CMD'
W_HEADER = 'USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT'


class TestSessions(unittest.TestCase):
    def setUp(self):
        self.persona = load_persona(CONFIG)
        self.tick = 100.0
        self.anchor = datetime(2026, 11, 28, 14, 22, tzinfo=timezone.utc).timestamp()
        self.vm = self.machine()

    def machine(self, persona=None, anchor=None):
        return VirtualMachine.from_persona(persona or self.persona,
                                           wall_now=self.anchor if anchor is None else anchor,
                                           monotonic_fn=lambda: self.tick)

    def state(self):
        # Check failed operations without making another clock observation.
        return (dict(self.vm._processes), dict(self.vm._sessions), self.vm._highest_pid,
                self.vm._sessions_used, self.vm._last_monotonic)

    def assert_agreement(self, snapshot):
        n = len(snapshot.sessions)
        self.assertEqual(snapshot.active_users, n)
        self.assertIn(f", {n} {'user' if n == 1 else 'users'},", uptime(snapshot))
        w_lines = w(snapshot).splitlines()
        self.assertEqual(w_lines[0] + '\n', uptime(snapshot))
        self.assertEqual(w_lines[1], W_HEADER)
        self.assertEqual(len(w_lines) - 2, n)
        who_lines = who(snapshot).splitlines()
        self.assertEqual(len(who_lines), n)
        aux = [row.split(maxsplit=10) for row in ps_aux(snapshot).splitlines()[1:]]
        ef_lines = ps_ef(snapshot).splitlines()
        self.assertEqual(ef_lines[0], EF_HEADER)
        ef = [row.split(maxsplit=7) for row in ef_lines[1:]]
        self.assertTrue(all(len(row) == 8 for row in ef))
        self.assertEqual([int(row[1]) for row in ef], sorted(p.pid for p in snapshot.processes))
        shells_aux = [row for row in aux if row[10] == '-bash']
        shells_ef = [row for row in ef if row[7] == '-bash']
        self.assertEqual(len(shells_aux), n)
        self.assertEqual(len(shells_ef), n)
        processes = {p.pid: p for p in snapshot.processes}
        for session, who_line, w_line in zip(snapshot.sessions, who_lines, w_lines[2:]):
            self.assertEqual(who_line.split()[0:2], [session.user, session.tty])
            self.assertIn(f'({session.remote_host})', who_line)
            self.assertEqual(w_line.split(maxsplit=7)[0:3], [session.user, session.tty, session.remote_host])
            self.assertEqual(w_line.split(maxsplit=7)[7], session.current_command)
            worker, shell = processes[session.sshd_pid], processes[session.shell_pid]
            self.assertEqual(shell.ppid, worker.pid)
            self.assertEqual(shell.tty, session.tty)
            self.assertEqual(worker.command, f'sshd: {session.user}@{session.tty}')
            self.assertEqual(worker.start_time, session.login_time)
            self.assertEqual(shell.start_time, session.login_time)
            self.assertLessEqual(snapshot.boot_time, session.login_time)
            self.assertLessEqual(session.login_time, session.last_activity_time)
            self.assertLessEqual(session.last_activity_time, snapshot.current_time)
            self.assertEqual(next(row[6] for row in shells_aux if int(row[1]) == shell.pid), session.tty)
            self.assertEqual(next(row[5] for row in shells_ef if int(row[1]) == shell.pid), session.tty)
        memory = snapshot.memory
        self.assertEqual(memory.process_rss_kib, sum(p.rss_kib for p in snapshot.processes))
        self.assertEqual(memory.total_kib, memory.used_kib + memory.free_kib + memory.buff_cache_kib)

    def test_legacy_default_then_zero_after_final_close(self):
        initial = self.vm.snapshot()
        self.assertEqual(initial.active_users, 1)
        self.assertEqual(initial.sessions, ())
        self.assertEqual(who(initial), '')
        self.assertEqual(len(w(initial).splitlines()), 2)
        self.vm.open_session('first')
        self.assert_agreement(self.vm.snapshot())
        self.vm.close_session('first')
        closed = self.vm.snapshot()
        self.assert_agreement(closed)
        self.assertEqual(closed.memory, initial.memory)
        self.assertEqual(who(closed), '')

    def test_one_two_three_sessions_agree_across_all_renderers(self):
        for count in range(1, 4):
            self.tick += 15
            self.vm.open_session(f'sess-{count}', user=f'user{count}',
                                 remote_host=f'192.168.56.{100 + count}')
            snapshot = self.vm.snapshot()
            self.assertEqual(len(snapshot.sessions), count)
            self.assert_agreement(snapshot)
        for count in (3, 2, 1):
            self.vm.close_session(f'sess-{count}')
            self.assert_agreement(self.vm.snapshot())

    def test_process_hierarchy_timestamps_and_eight_column_format(self):
        session = self.vm.open_session('sess-1')
        snapshot = self.vm.snapshot()
        self.assertIsInstance(session, Session)
        self.assertEqual((session.sshd_pid, session.shell_pid), (601, 602))
        rows = {int(row[1]): row for row in
                (line.split(maxsplit=7) for line in ps_ef(snapshot).splitlines()[1:])}
        self.assertEqual(rows[601][2], '550')
        self.assertEqual(rows[602][2], '601')
        self.assertEqual(rows[601][4], '14:22')
        self.assertEqual(rows[602][4], '14:22')
        self.assertEqual(rows[1][4:7], ['Sep16', '?', '00:02:05'])
        self.assert_agreement(snapshot)

    def test_close_reaps_descendants_and_preserves_other_session(self):
        self.vm.open_session('keep')
        self.vm.add_process(1000, 'root', 'unrelated', rss_kib=17)
        baseline = self.vm.snapshot()
        target = self.vm.open_session('close')
        self.vm.add_process(2000, 'root', 'child with args', ppid=target.shell_pid, rss_kib=1024)
        self.vm.add_process(2001, 'root', 'worker child', ppid=target.sshd_pid, rss_kib=2048)
        self.vm.add_process(2002, 'root', 'grandchild', ppid=2000, rss_kib=4096)
        before_close = self.vm.snapshot()
        allocated = 5120 + 4096 + 1024 + 2048 + 4096
        self.assertEqual(baseline.memory.free_kib - before_close.memory.free_kib, allocated)
        self.vm.close_session('close')
        restored = self.vm.snapshot()
        self.assertEqual(restored.memory, baseline.memory)
        self.assertEqual(restored.processes, baseline.processes)
        self.assertEqual(restored.sessions, baseline.sessions)
        self.assert_agreement(restored)

    def test_pid_high_water_and_lowest_free_terminal_reuse(self):
        self.vm.add_process(10000, 'root', 'temporary')
        self.vm.remove_process(10000)
        first = self.vm.open_session('first')
        second = self.vm.open_session('second')
        self.assertEqual((first.sshd_pid, first.shell_pid), (10001, 10002))
        self.assertEqual(second.tty, 'pts/1')
        self.vm.close_session('first')
        # Explicit legacy PID calls remain supported without lowering the counter.
        self.vm.add_process(900, 'root', 'legacy')
        third = self.vm.open_session('third')
        self.assertEqual(third.tty, 'pts/0')
        self.assertGreater(third.sshd_pid, second.shell_pid)
        self.assert_agreement(self.vm.snapshot())

    def test_numeric_terminal_order_and_explicit_allocation(self):
        self.vm.open_session('ten', tty='pts/10')
        self.vm.open_session('two', tty='pts/2', remote_host='2001:db8::1')
        self.vm.open_session('zero')
        snapshot = self.vm.snapshot()
        self.assertEqual([s.tty for s in snapshot.sessions], ['pts/0', 'pts/2', 'pts/10'])
        self.assert_agreement(snapshot)

    def test_combined_memory_check_has_zero_side_effects(self):
        free = self.vm.snapshot().memory.free_kib
        before = self.state()
        self.tick += 1
        with self.assertRaisesRegex(ValueError, 'free RAM'):
            self.vm.open_session('too-large', sshd_rss_kib=free // 2 + 1, shell_rss_kib=free // 2 + 1)
        self.assertEqual(self.state(), before)
        opened = self.vm.open_session('valid')
        self.assertEqual((opened.tty, opened.sshd_pid), ('pts/0', 601))

    def test_invalid_inputs_and_duplicate_claims_are_atomic(self):
        cases = [dict(session_id=value) for value in ('', ' ', 'two ids', None, 2)]
        cases += [dict(user=value) for value in ('', 'two users', None)]
        cases += [dict(remote_host=value) for value in ('', 'bad\nhost', 'two hosts', None)]
        cases += [dict(tty=value) for value in ('pts/01', 'pts/-1', 'pts/1.0', 'tty0', '', 1)]
        for key in ('sshd_rss_kib', 'shell_rss_kib'):
            cases += [{key: value} for value in (-1, True, 1.0, '5', None, float('nan'), float('inf'))]
        for kwargs in cases:
            arguments = dict(session_id='valid')
            arguments.update(kwargs)
            with self.subTest(arguments=arguments):
                before = self.state()
                with self.assertRaises(ValueError):
                    self.vm.open_session(**arguments)
                self.assertEqual(self.state(), before)
        self.vm.open_session('active', tty='pts/2')
        for kwargs in (dict(session_id='active'), dict(session_id='another', tty='pts/2')):
            before = self.state()
            with self.assertRaises(ValueError):
                self.vm.open_session(**kwargs)
            self.assertEqual(self.state(), before)

    def test_touch_advances_activity_resets_idle_and_preserves_login(self):
        session = self.vm.open_session('active')
        self.tick += 65.75
        snapshot = self.vm.snapshot()
        self.assertEqual(w(snapshot).splitlines()[2].split(maxsplit=7)[4], '01:05')
        updated = self.vm.touch_session('active', 'ps -ef')
        self.assertEqual(updated.login_time, session.login_time)
        self.assertEqual(updated.last_activity_time, snapshot.current_time)
        row = w(self.vm.snapshot()).splitlines()[2].split(maxsplit=7)
        self.assertEqual(row[4], '0.00s')
        self.assertEqual(row[7], 'ps -ef')
        self.tick += 2
        self.assertEqual(self.vm.touch_session('active').current_command, 'ps -ef')
        self.assertEqual(self.vm.snapshot().memory, snapshot.memory)

    def test_unknown_sessions_and_invalid_commands_do_not_mutate_state(self):
        for operation in (self.vm.touch_session, self.vm.close_session):
            before = self.state()
            with self.assertRaises(KeyError):
                operation('missing')
            self.assertEqual(self.state(), before)
        self.vm.open_session('active')
        for command in ('', 'bad\ncommand', 1):
            before = self.state()
            with self.assertRaises(ValueError):
                self.vm.touch_session('active', command)
            self.assertEqual(self.state(), before)

    def test_clock_regression_and_nonfinite_readings_reject_lifecycle_changes(self):
        self.vm.open_session('active')
        self.tick = 110
        self.vm.snapshot()
        for tick in (105, float('nan'), float('inf'), -float('inf')):
            self.tick = tick
            for operation in (lambda: self.vm.open_session('another'),
                              lambda: self.vm.touch_session('active', 'w'),
                              lambda: self.vm.close_session('active')):
                before = self.state()
                with self.assertRaises(ValueError):
                    operation()
                self.assertEqual(self.state(), before)
        self.tick = 110
        self.assert_agreement(self.vm.snapshot())

    def test_session_records_and_prior_snapshots_are_immutable(self):
        session = self.vm.open_session('active')
        before = self.vm.snapshot()
        renderers = (who, w, ps_ef, ps_aux)
        outputs = tuple(render(before) for render in renderers)
        with self.assertRaises(FrozenInstanceError):
            session.current_command = 'w'
        for changes in ({'login_time': float('nan')}, {'last_activity_time': float('inf')},
                        {'last_activity_time': session.login_time - 1},
                        {'shell_pid': session.sshd_pid}, {'shell_pid': True}, {'sshd_pid': 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(session, **changes)
        self.tick += 15
        self.vm.touch_session('active', 'w')
        self.vm.close_session('active')
        self.assertEqual(outputs, tuple(render(before) for render in renderers))

    def test_utc_midnight_and_cpu_time_formats(self):
        anchor = datetime(2026, 11, 28, 23, 59, 50, tzinfo=timezone.utc).timestamp()
        vm = self.machine(anchor=anchor)
        session = vm.open_session('active')
        self.assertEqual(w(vm.snapshot()).splitlines()[2].split()[3], '23:59')
        self.tick += 20
        snapshot = vm.snapshot()
        self.assertIn('2026-11-28 23:59', who(snapshot))
        self.assertEqual(w(snapshot).splitlines()[2].split()[3:5], ['Nov28', '20.00s'])
        processes = tuple(replace(p, cpu_time_seconds=3661, cpu_percent=2.9)
                          if p.pid == session.shell_pid else p for p in snapshot.processes)
        sample = replace(snapshot, processes=tuple(reversed(processes)))
        rows = {int(row[1]): row for row in
                (line.split(maxsplit=7) for line in ps_ef(sample).splitlines()[1:])}
        self.assertEqual(rows[session.shell_pid][3:7], ['2', 'Nov28', 'pts/0', '01:01:01'])
        self.assertEqual(w(sample).splitlines()[2].split(maxsplit=7)[5:7], ['61:01', '61:01'])

    def test_baseline_daemon_selection_and_pid1_fallback(self):
        templates = tuple(replace(p, pid=777) if p.pid == 550 else p for p in self.persona.baseline_processes)
        vm = self.machine(replace(self.persona, baseline_processes=templates))
        session = vm.open_session('custom')
        worker = next(p for p in vm.snapshot().processes if p.pid == session.sshd_pid)
        self.assertEqual(worker.ppid, 777)
        self.vm.remove_process(550)
        session = self.vm.open_session('fallback')
        worker = next(p for p in self.vm.snapshot().processes if p.pid == session.sshd_pid)
        self.assertEqual(worker.ppid, 1)

    def test_direct_removal_cannot_orphan_session(self):
        session = self.vm.open_session('active')
        for pid in (session.sshd_pid, session.shell_pid, 550):
            before = self.state()
            with self.assertRaises(ValueError):
                self.vm.remove_process(pid)
            self.assertEqual(self.state(), before)
        self.vm.close_session('active')
        self.vm.remove_process(550)
        self.assert_agreement(self.vm.snapshot())

    def test_exact_capacity_and_zero_rss_sessions(self):
        baseline = self.vm.snapshot()
        self.vm.open_session('full', sshd_rss_kib=0, shell_rss_kib=baseline.memory.free_kib)
        self.assertEqual(self.vm.snapshot().memory.free_kib, 0)
        with self.assertRaises(ValueError):
            self.vm.open_session('too-large', sshd_rss_kib=1, shell_rss_kib=0)
        self.vm.open_session('zero', sshd_rss_kib=0, shell_rss_kib=0)
        self.assert_agreement(self.vm.snapshot())
        self.vm.close_session('full')
        self.vm.close_session('zero')
        self.assertEqual(self.vm.snapshot().memory, baseline.memory)

    def test_concurrent_opens_closes_and_observations_are_atomic(self):
        baseline = self.vm.snapshot()
        barrier = Barrier(6)

        def open_one(index):
            barrier.wait(timeout=5)
            session = self.vm.open_session(f'sess-{index}')
            return session, self.vm.snapshot()

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(open_one, range(6)))
        self.assertEqual(len({s.tty for s, _ in results}), 6)
        self.assertEqual(len({pid for s, _ in results for pid in (s.sshd_pid, s.shell_pid)}), 12)
        for _, snapshot in results:
            self.assert_agreement(snapshot)

        def close_one(index):
            self.vm.close_session(f'sess-{index}')
            return self.vm.snapshot()

        with ThreadPoolExecutor(max_workers=6) as pool:
            snapshots = list(pool.map(close_one, range(6)))
        for snapshot in snapshots:
            self.assert_agreement(snapshot)
        self.assertEqual(self.vm.snapshot().memory, baseline.memory)
        self.assertEqual(self.vm.snapshot().processes, baseline.processes)

    def test_concurrent_duplicate_claims_and_memory_limit(self):
        for mode in ('id', 'tty', 'memory'):
            vm = self.machine()
            free = vm.snapshot().memory.free_kib
            barrier = Barrier(2)

            def open_one(index):
                barrier.wait(timeout=5)
                kwargs = {'tty': 'pts/0'} if mode == 'tty' else {}
                if mode == 'memory':
                    kwargs.update(sshd_rss_kib=free // 2 + 1, shell_rss_kib=0)
                try:
                    vm.open_session('same' if mode == 'id' else f'sess-{index}', **kwargs)
                    return True
                except ValueError:
                    return False

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(open_one, range(2)))
            with self.subTest(mode=mode):
                self.assertEqual(sum(results), 1)
                self.assert_agreement(vm.snapshot())


if __name__ == '__main__':
    unittest.main()
