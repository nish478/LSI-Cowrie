"""Independent command transcripts, adapter simulation, and Paramiko-channel mocks."""
import ast
from collections import deque
from dataclasses import replace
from datetime import datetime, timezone
import inspect
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lsi_cowrie import (CommandResult, CowrieAdapter, SSHAuditor, ParamikoTransport,
                        VirtualMachine, load_persona, format_audit_report, audit_report_json)
from lsi_cowrie import auditor as auditor_module
from lsi_cowrie.auditor import COMMANDS
from lsi_cowrie.demo import AdapterSSHSimulation


class TranscriptFilter:
    def __init__(self, upstream, change=lambda command, result, sample: result):
        self.upstream, self.change = upstream, change
        self.commands = []
        self.sample = -1

    def execute(self, command, *, timeout):
        self.commands.append(command)
        if command == 'hostname':
            self.sample += 1
        return self.change(command, self.upstream.execute(command, timeout=timeout), self.sample)


def edit_ps(output, *, full, pid, column, value):
    lines = output.splitlines()
    for index in range(1, len(lines)):
        row = lines[index].split(maxsplit=7 if full else 10)
        if int(row[1]) == pid:
            row[column] = value
            lines[index] = ' '.join(row)
    return '\n'.join(lines) + '\n'


class TestAuditor(unittest.TestCase):
    def setUp(self):
        self.clock = 100.0
        persona = load_persona(Path(__file__).resolve().parents[1] / 'config' / 'persona.json')
        anchor = datetime(2026, 11, 28, 14, 22, tzinfo=timezone.utc).timestamp()
        self.machine = VirtualMachine.from_persona(persona, wall_now=anchor, monotonic_fn=lambda: self.clock)
        self.machine.open_session('audit', remote_host='192.168.56.101')
        self.transport = AdapterSSHSimulation(CowrieAdapter(self.machine), 'audit')

    def advance(self, seconds):
        self.clock += seconds

    def run_audit(self, change=None, *, samples=2, sleep=None, interval=15):
        transcript = TranscriptFilter(self.transport, change) if change else TranscriptFilter(self.transport)
        auditor = SSHAuditor(transcript, monotonic=lambda: self.clock, sleep=sleep or self.advance)
        return auditor.run(samples=samples, interval=interval), transcript

    def test_coherent_command_only_audit_passes_all_contracts(self):
        report, transport = self.run_audit()
        self.assertEqual(transport.commands, list(COMMANDS) * 2)
        self.assertEqual(report['overall'], 'PASS')
        self.assertEqual({v['verdict'] for v in report['contracts'].values()}, {'PASS'})
        self.assertEqual(json.loads(audit_report_json(report)), report)
        self.assertIn('C6', format_audit_report(report))
        for sample in report['samples']:
            for record in sample['commands'].values():
                self.assertIn('started_at_utc', record)
                self.assertIn('ended_at_utc', record)
                self.assertIn('stdout', record)
                self.assertIn('stderr', record)
                self.assertEqual(record['exit_status'], 0)

    def test_identity_hostname_release_and_version_contradictions(self):
        changes = {
            'hostname': lambda text: 'other-host\n',
            'uname -a': lambda text: text.replace('6.1.0-21-amd64', '9.9.9-wrong'),
            'cat /proc/version': lambda text: text.replace('#1 SMP', '#2 SMP'),
        }
        for target, edit in changes.items():
            with self.subTest(command=target):
                report, _ = self.run_audit(lambda command, result, sample:
                    replace(result, stdout=edit(result.stdout)) if command == target else result)
                self.assertEqual(report['contracts']['C1']['verdict'], 'FAIL')

    def test_time_skew_is_fail(self):
        def change(command, result, sample):
            if command == 'uptime':
                return replace(result, stdout='23:59:59' + result.stdout[8:])
            return result
        report, _ = self.run_audit(change)
        self.assertEqual(report['contracts']['C2']['verdict'], 'FAIL')

    def test_minute_resolution_and_same_boot_day_do_not_false_fail(self):
        self.clock += 59
        report, _ = self.run_audit(interval=1)
        self.assertEqual(report['contracts']['C2']['verdict'], 'PASS')
        self.assertEqual(report['contracts']['C4']['verdict'], 'PASS')
        self.assertEqual(report['overall'], 'PASS')

    def test_memory_pilot_style_double_count_is_fail(self):
        def change(command, result, sample):
            if command == 'free -m':
                lines = result.stdout.splitlines()
                row = lines[1].split()
                row[2] = str(int(row[2]) + int(row[5]))
                lines[1] = ' '.join(row)
                return replace(result, stdout='\n'.join(lines) + '\n')
            return result
        report, _ = self.run_audit(change)
        self.assertEqual(report['contracts']['C3']['verdict'], 'FAIL')

    def test_meminfo_bounds_and_swap_contradictions_are_fail(self):
        for target in ('MemFree', 'SwapFree'):
            def change(command, result, sample):
                if command == 'cat /proc/meminfo':
                    return replace(result, stdout='\n'.join(
                        f'{target}: 99999999 kB' if line.startswith(target + ':') else line
                        for line in result.stdout.splitlines()) + '\n')
                return result
            with self.subTest(target=target):
                report, _ = self.run_audit(change)
                self.assertEqual(report['contracts']['C3']['verdict'], 'FAIL')

    def test_process_predating_boot_and_future_start_are_fail(self):
        for label in ('Jul22', '23:59'):
            def change(command, result, sample):
                if command in ('ps aux', 'ps -ef'):
                    full = command == 'ps -ef'
                    return replace(result, stdout=edit_ps(result.stdout, full=full, pid=1,
                                                         column=4 if full else 8, value=label))
                return result
            with self.subTest(label=label):
                report, _ = self.run_audit(change)
                self.assertEqual(report['contracts']['C4']['verdict'], 'FAIL')

    def test_process_parent_cycle_is_fail_and_missing_parent_inconclusive(self):
        for parent, expected in (('602', 'FAIL'), ('99999', 'INCONCLUSIVE')):
            def change(command, result, sample):
                if command == 'ps -ef':
                    return replace(result, stdout=edit_ps(result.stdout, full=True, pid=601, column=2, value=parent))
                return result
            with self.subTest(parent=parent):
                report, _ = self.run_audit(change)
                self.assertEqual(report['contracts']['C4']['verdict'], expected)

    def test_process_observation_race_is_inconclusive(self):
        def change(command, result, sample):
            if command == 'ps aux':
                return replace(result, stdout='\n'.join(result.stdout.splitlines()[:-1]) + '\n')
            return result
        report, _ = self.run_audit(change)
        self.assertEqual(report['contracts']['C4']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(report['contracts']['C5']['verdict'], 'INCONCLUSIVE')

    def test_session_counts_and_identity_contradictions_are_fail(self):
        for content in ('', 'root pts/0 2026-11-28 14:22 (wrong-host)\n'):
            report, _ = self.run_audit(lambda command, result, sample:
                replace(result, stdout=content) if command == 'who' else result)
            self.assertEqual(report['contracts']['C5']['verdict'], 'FAIL')

    def test_sampling_frozen_uptime_is_fail(self):
        def change(command, result, sample):
            if command == 'cat /proc/uptime':
                return replace(result, stdout='6300000.00 11844000.00\n')
            return result
        report, _ = self.run_audit(change)
        self.assertEqual(report['contracts']['C6']['verdict'], 'FAIL')

    def test_sampling_accepts_session_spawn_and_release(self):
        def advance(seconds):
            self.clock += seconds
            self.machine.open_session('second')
        report, _ = self.run_audit(sleep=advance)
        self.assertEqual(report['overall'], 'PASS')

        def close(seconds):
            self.clock += seconds
            self.machine.close_session('second')
        report, _ = self.run_audit(sleep=close)
        self.assertEqual(report['overall'], 'PASS')

    def test_sampling_unexplained_memory_change_is_inconclusive(self):
        def change(command, result, sample):
            if sample == 1 and command == 'cat /proc/meminfo':
                lines = []
                for line in result.stdout.splitlines():
                    key, value, unit = line.split()
                    if key in ('MemFree:', 'MemAvailable:'):
                        value = str(int(value) - 2048)
                    lines.append(f'{key} {value} {unit}')
                return replace(result, stdout='\n'.join(lines) + '\n')
            if sample == 1 and command == 'free -m':
                lines = result.stdout.splitlines()
                row = lines[1].split()
                row[2], row[3], row[6] = str(int(row[2]) + 2), str(int(row[3]) - 2), str(int(row[6]) - 2)
                lines[1] = ' '.join(row)
                return replace(result, stdout='\n'.join(lines) + '\n')
            return result
        report, _ = self.run_audit(change)
        self.assertEqual(report['contracts']['C3']['verdict'], 'PASS')
        self.assertEqual(report['contracts']['C6']['verdict'], 'INCONCLUSIVE')

    def test_missing_malformed_and_failed_commands_are_inconclusive(self):
        for result in (CommandResult('garbage'), CommandResult('', 'not found', 127),
                       CommandResult('nan inf\n')):
            report, _ = self.run_audit(lambda command, original, sample:
                result if command == 'cat /proc/uptime' else original)
            self.assertEqual(report['contracts']['C2']['verdict'], 'INCONCLUSIVE')
            self.assertEqual(report['overall'], 'INCONCLUSIVE')

    def test_timeout_is_reported_without_secret_exception_text(self):
        def change(command, result, sample):
            if command == 'uname -a':
                raise TimeoutError('secret-password-must-not-appear')
            return result
        report, _ = self.run_audit(change)
        self.assertEqual(report['contracts']['C1']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(report['samples'][0]['commands']['uname -a']['error'], 'TimeoutError')
        self.assertNotIn('secret-password-must-not-appear', audit_report_json(report))

    def test_single_sample_and_slow_observation_window_are_inconclusive(self):
        report, _ = self.run_audit(samples=1)
        self.assertEqual(report['contracts']['C6']['verdict'], 'INCONCLUSIVE')

        def slow(command, result, sample):
            self.clock += 0.5
            return result
        report, _ = self.run_audit(slow)
        self.assertEqual(report['contracts']['C4']['verdict'], 'INCONCLUSIVE')
        self.assertEqual(report['contracts']['C5']['verdict'], 'INCONCLUSIVE')

    def test_auditor_module_has_no_engine_adapter_or_renderer_dependency(self):
        source = inspect.getsource(auditor_module)
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertFalse(node.level)
                self.assertNotIn(node.module, ('lsi_cowrie.state_engine', 'lsi_cowrie.adapter', 'lsi_cowrie.renderers'))
        for forbidden in ('VirtualMachine', '_processes', '_sessions', '_memory_base', '.snapshot('):
            self.assertNotIn(forbidden, source)


class FakeChannel:
    def __init__(self, stdout=(b'hello\n',), stderr=(b'warning\n',)):
        self.stdout, self.stderr = deque(stdout), deque(stderr)
        self.closed = False
        self.command = None

    def settimeout(self, timeout):
        self.timeout = timeout

    def exec_command(self, command):
        self.command = command

    def shutdown_write(self):
        self.stdin_closed = True

    def recv_ready(self):
        return bool(self.stdout)

    def recv_stderr_ready(self):
        return bool(self.stderr)

    def recv(self, size):
        return self.stdout.popleft()

    def recv_stderr(self, size):
        return self.stderr.popleft()

    def exit_status_ready(self):
        return True  # status may arrive before buffered output is consumed

    def recv_exit_status(self):
        if self.stdout or self.stderr:
            raise AssertionError('exit status read before draining both streams')
        return 0

    def close(self):
        self.closed = True


class FakeClient:
    def __init__(self, channel):
        self.channel = channel
        self.closed = False
        self.options = None

    def get_transport(self):
        return self

    def is_active(self):
        return True

    def open_session(self, timeout):
        return self.channel

    def close(self):
        self.closed = True

    def load_system_host_keys(self):
        self.system_keys_loaded = True

    def load_host_keys(self, path):
        self.host_keys_path = path

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def connect(self, **kwargs):
        self.options = kwargs


class TestParamikoTransport(unittest.TestCase):
    def test_drains_both_streams_before_status_and_closes_channel(self):
        channel = FakeChannel(stdout=(b'hel', b'lo\n'), stderr=(b'warn', b'ing\n'))
        client = FakeClient(channel)
        transport = ParamikoTransport(client=client)
        result = transport.execute('uptime', timeout=5)
        self.assertEqual(result, CommandResult('hello\n', 'warning\n', 0))
        self.assertEqual(channel.command, 'uptime')
        self.assertTrue(channel.closed)
        transport.close()
        self.assertFalse(client.closed)

    def test_deadline_and_output_limit_close_channel(self):
        channel = FakeChannel()
        with patch.object(auditor_module.time, 'monotonic', side_effect=[0, 10]):
            with self.assertRaises(TimeoutError):
                ParamikoTransport(client=FakeClient(channel)).execute('uptime', timeout=1)
        self.assertTrue(channel.closed)
        channel = FakeChannel(stdout=(b'x' * 100,), stderr=())
        with self.assertRaises(ValueError):
            ParamikoTransport(client=FakeClient(channel), max_bytes=10).execute('ps aux', timeout=1)
        self.assertTrue(channel.closed)

    def test_connection_uses_known_hosts_credentials_and_owned_cleanup(self):
        client, policy = FakeClient(FakeChannel()), object()
        module = SimpleNamespace(SSHClient=lambda: client, RejectPolicy=lambda: policy)
        with patch.dict(sys.modules, {'paramiko': module}):
            transport = ParamikoTransport(host='example.invalid', port=2222, username='root',
                                          password='test-secret', key_filename='id_test', known_hosts='trusted_hosts')
            transport.execute('date -u', timeout=3)
        self.assertTrue(client.system_keys_loaded)
        self.assertIs(client.policy, policy)
        self.assertEqual(client.host_keys_path, 'trusted_hosts')
        self.assertEqual(client.options['port'], 2222)
        self.assertEqual(client.options['password'], 'test-secret')
        self.assertEqual(client.options['key_filename'], 'id_test')
        transport.close()
        self.assertTrue(client.closed)


if __name__ == '__main__':
    unittest.main()
