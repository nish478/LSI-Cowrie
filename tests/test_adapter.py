"""Mock Cowrie call/write/start and filesystem/lifecycle boundary integration."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Barrier
from unittest import TestCase
from unittest.mock import patch

from lsi_cowrie import (CowrieAdapter, UnsupportedCommand, VirtualMachine, load_persona,
                        handle_uptime, handle_free, handle_uname, handle_date, handle_ps,
                        handle_who, handle_w, handle_proc_read)
from lsi_cowrie import renderers


class MockHoneyPotCommand:
    """Imitate only Cowrie's verified constructor/call/write/start contracts."""
    def __init__(self, protocol, *args):
        self.protocol = protocol
        self.fs = protocol.fs
        self.args = list(args)
        self.exit_code = 0
        self.exited = False

    def write(self, output):
        self.writeBytes(output.encode('utf-8'))

    def writeBytes(self, output):
        self.protocol.stdout.extend(output)
        self.protocol.events.append(('stdout', output))

    def errorWrite(self, output):
        self.protocol.stderr.extend(output.encode('utf-8'))
        self.protocol.events.append(('stderr', output))

    def start(self):
        self.call()
        self.exit()

    def exit(self):
        self.exited = True
        self.protocol.events.append(('exit', self.exit_code))


class StockCat(MockHoneyPotCommand):
    def call(self):
        for path in self.args:
            if self.fs.exists(path) and self.fs.isfile(path) and not self.fs.isdir(path):
                self.writeBytes(self.fs.file_contents(path))
            else:
                self.errorWrite('cat: No such file\n')


class StockEcho(MockHoneyPotCommand):
    def call(self):
        self.write(' '.join(self.args) + '\n')


class MockFilesystem:
    def __init__(self):
        self.files = {'/etc/motd': b'Stock welcome\n', '/proc/meminfo': b'stale fixture\n'}
        self.reads = []

    def file_contents(self, path):
        self.reads.append(path)
        return self.files[path]

    def exists(self, path):
        return path in self.files or path == '/etc'

    def isfile(self, path):
        return path in self.files

    def isdir(self, path):
        return path == '/etc'


class MockProtocol:
    # Class-level mapping mimics Cowrie; binding must not mutate this dictionary.
    commands = {'cat': StockCat, '/bin/cat': StockCat, 'echo': StockEcho, 'uptime': StockEcho}

    def __init__(self, adapter, *, authenticated=True, fs=None, transport=None):
        self.adapter = adapter
        self.authenticated = authenticated
        self.fs = fs if fs is not None else MockFilesystem()
        self.transport = transport if transport is not None else object()
        self.events = []
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.raise_on_disconnect = False

    def connectionMade(self, user='root', remote_host='192.168.56.101', session_id=None):
        # Existing authentication belongs to Cowrie, not the adapter.
        if not self.authenticated:
            raise PermissionError('stock authentication rejected')
        self.events.append(('stock.connectionMade', user))
        self.session = self.adapter.on_channel_open(
            self, MockHoneyPotCommand, user=user, remote_host=remote_host, session_id=session_id)
        return self.session

    def connectionLost(self, reason=None):
        self.events.append(('stock.connectionLost', reason))
        if self.raise_on_disconnect:
            raise RuntimeError('stock disconnect failure')
        return 'stock disconnected'

    def execute(self, command, args=()):
        self.stdout.clear()
        self.stderr.clear()
        self.events.append(('stock.command.input', command, tuple(args)))
        invocation = self.commands[command](self, *args)
        invocation.start()
        return self.stdout.decode('utf-8'), invocation


class TestAdapter(TestCase):
    def setUp(self):
        self.persona = load_persona(Path(__file__).resolve().parents[1] / 'config' / 'persona.json')
        self.tick = 100.0
        anchor = datetime(2026, 11, 28, 14, 22, tzinfo=timezone.utc).timestamp()
        self.vm = VirtualMachine.from_persona(self.persona, wall_now=anchor, monotonic_fn=lambda: self.tick)
        self.adapter = CowrieAdapter(self.vm)

    def channel(self, **kwargs):
        protocol = MockProtocol(self.adapter, **kwargs)
        protocol.connectionMade()
        self.addCleanup(self.adapter.on_channel_close, protocol)
        return protocol

    def test_wrappers_use_one_snapshot_and_the_expected_renderer(self):
        cases = [(handle_uptime, (), 'uptime'), (handle_free, (['-m'],), 'free_m'),
                 (handle_uname, (['-a'],), 'uname_a'), (handle_date, (['-u'],), 'date_u'),
                 (handle_ps, (['aux'],), 'ps_aux'), (handle_ps, (['-ef'],), 'ps_ef'),
                 (handle_who, (), 'who'), (handle_w, (), 'w'),
                 (handle_proc_read, ('/proc/uptime',), 'proc_uptime'),
                 (handle_proc_read, ('/proc/version',), 'proc_version'),
                 (handle_proc_read, ('/proc/meminfo',), 'proc_meminfo')]
        for handler, arguments, name in cases:
            with self.subTest(handler=handler.__name__, renderer=name):
                expected_snapshot = self.vm.snapshot()
                renderer = getattr(renderers, name)
                with patch.object(self.vm, 'snapshot', return_value=expected_snapshot) as capture:
                    with patch.object(renderers, name, wraps=renderer) as render:
                        self.assertEqual(handler(self.vm, *arguments), renderer(expected_snapshot))
                        capture.assert_called_once_with()
                        render.assert_called_once_with(expected_snapshot)

    def test_cowrie_command_dispatch_matches_all_lsi_renderers(self):
        protocol = self.channel()
        cases = [('uptime', [], 'uptime'), ('free', ['-m'], 'free_m'),
                 ('uname', ['-a'], 'uname_a'), ('date', ['-u'], 'date_u'),
                 ('ps', ['aux'], 'ps_aux'), ('ps', ['-ef'], 'ps_ef'),
                 ('who', [], 'who'), ('w', [], 'w')]
        for command, arguments, renderer in cases:
            with self.subTest(command=command, arguments=arguments):
                with patch.object(self.vm, 'snapshot', wraps=self.vm.snapshot) as capture:
                    output, invocation = protocol.execute(command, arguments)
                    capture.assert_called_once_with()
                self.assertEqual(output, getattr(renderers, renderer)(self.vm.snapshot()))
                self.assertIsInstance(invocation, MockHoneyPotCommand)
                self.assertTrue(invocation.exited)
                self.assertEqual(invocation.exit_code, 0)
                self.assertEqual(protocol.stderr, b'')

    def test_binary_aliases_and_long_options(self):
        protocol = self.channel()
        for prefix in ('', '/bin/', '/usr/bin/'):
            output, _ = protocol.execute(prefix + 'free', ['--mebi'])
            self.assertIn('Mem:', output)
            output, _ = protocol.execute(prefix + 'uname', ['--all'])
            self.assertIn(self.persona.kernel_release, output)
            output, _ = protocol.execute(prefix + 'date', ['--utc'])
            self.assertEqual(output, 'Sat Nov 28 14:22:00 UTC 2026\n')
        with self.assertRaises(UnsupportedCommand):
            self.adapter.dispatch('/tmp/uname', ['-a'])

    def test_proc_overlay_supplies_fresh_bytes_to_stock_cat(self):
        protocol = self.channel()
        original = protocol.fs._original
        self.assertIs(protocol.commands['cat'], StockCat)
        for path, renderer in (('/proc/uptime', renderers.proc_uptime),
                               ('/proc/version', renderers.proc_version),
                               ('/proc/meminfo', renderers.proc_meminfo)):
            with self.subTest(path=path):
                output, _ = protocol.execute('cat', [path])
                self.assertEqual(output, renderer(self.vm.snapshot()))
                self.assertIsInstance(protocol.fs.file_contents(path), bytes)
                self.assertTrue(protocol.fs.exists(path))
                self.assertTrue(protocol.fs.isfile(path))
                self.assertFalse(protocol.fs.isdir(path))
        self.assertEqual(original.reads, [])
        self.assertEqual(original.files['/proc/meminfo'], b'stale fixture\n')

    def test_clock_evolution_and_session_memory_are_not_cached(self):
        protocol = self.channel()
        before = protocol.execute('cat', ['/proc/uptime'])[0]
        memory = protocol.execute('cat', ['/proc/meminfo'])[0]
        self.tick += 15
        self.channel()
        after = protocol.execute('cat', ['/proc/uptime'])[0]
        self.assertEqual(float(after.split()[0]) - float(before.split()[0]), 15)
        self.assertNotEqual(protocol.execute('cat', ['/proc/meminfo'])[0], memory)
        self.assertIn('14:22:15', protocol.execute('date', ['-u'])[0])
        self.assertIn('2 users', protocol.execute('uptime')[0])

    def test_channel_login_and_disconnect_populate_and_reap_registry(self):
        baseline = self.vm.snapshot()
        protocol = self.channel()
        session = protocol.session
        snapshot = self.vm.snapshot()
        self.assertEqual(snapshot.sessions, (session,))
        self.assertEqual(snapshot.memory.used_kib - baseline.memory.used_kib, 9216)
        self.assertIn(session.sshd_pid, [p.pid for p in snapshot.processes])
        self.assertIn(session.shell_pid, [p.pid for p in snapshot.processes])
        self.assertEqual(protocol.connectionLost('normal'), 'stock disconnected')
        closed = self.vm.snapshot()
        self.assertEqual(closed.sessions, ())
        self.assertEqual(closed.active_users, 0)
        self.assertEqual(closed.memory, baseline.memory)
        self.assertEqual(closed.processes, baseline.processes)
        self.adapter.on_channel_close(protocol)  # explicit duplicate teardown is harmless

    def test_channels_on_one_transport_share_vm_but_not_session_ids(self):
        transport = object()
        filesystem = MockFilesystem()
        first = self.channel(fs=filesystem, transport=transport)
        second = self.channel(fs=filesystem, transport=transport)
        self.assertNotEqual(first.session.session_id, second.session.session_id)
        self.assertEqual([s.tty for s in self.vm.snapshot().sessions], ['pts/0', 'pts/1'])
        first.connectionLost()
        self.assertEqual(len(second.execute('who')[0].splitlines()), 1)
        self.assertIn('pts/1', second.execute('who')[0])
        self.assertIs(second.transport, transport)
        self.assertIsNot(second.fs, filesystem)

    def test_dispatch_updates_activity_and_what(self):
        first = self.channel()
        second = self.channel()
        self.tick += 15
        second.execute('ps', ['-ef'])
        sessions = {s.session_id: s for s in self.vm.snapshot().sessions}
        self.assertEqual(sessions[second.session.session_id].current_command, 'ps -ef')
        self.assertEqual(sessions[first.session.session_id].last_activity_time, first.session.login_time)
        rows = renderers.w(self.vm.snapshot()).splitlines()[2:]
        self.assertEqual(rows[0].split(maxsplit=7)[4], '15.00s')
        self.assertEqual(rows[1].split(maxsplit=7)[4], '0.00s')

    def test_unsupported_modes_are_explicit_and_do_not_sample_state(self):
        cases = [('free', []), ('free', ['-h']), ('uname', ['-r']), ('date', ['-s', 'now']),
                 ('ps', []), ('ps', ['aux', 'extra']), ('who', ['-a']), ('w', ['-h']), ('unknown', [])]
        with patch.object(self.vm, 'snapshot', wraps=self.vm.snapshot) as capture:
            for name, arguments in cases:
                with self.subTest(name=name, arguments=arguments), self.assertRaises(UnsupportedCommand):
                    self.adapter.dispatch(name, arguments)
            capture.assert_not_called()
        with self.assertRaises(TypeError):
            handle_free(self.vm, '-m')
        with self.assertRaises(TypeError):
            handle_ps(self.vm, [None])

    def test_command_errors_preserve_stock_exit_and_stderr_path(self):
        protocol = self.channel()
        output, invocation = protocol.execute('free', ['-h'])
        self.assertEqual(output, '')
        self.assertIn(b'unsupported', protocol.stderr)
        self.assertEqual(invocation.exit_code, 2)
        self.assertTrue(invocation.exited)
        self.assertIn(('exit', 2), protocol.events)

    def test_other_commands_files_and_stock_callbacks_are_preserved(self):
        protocol = MockProtocol(self.adapter)
        original_fs, original_commands = protocol.fs, protocol.commands
        original_transport, original_events = protocol.transport, protocol.events
        protocol.connectionMade()
        self.addCleanup(self.adapter.on_channel_close, protocol)
        self.assertIs(MockProtocol.commands, original_commands)
        self.assertIs(original_commands['uptime'], StockEcho)
        self.assertEqual(protocol.execute('echo', ['stock', 'echo'])[0], 'stock echo\n')
        self.assertEqual(protocol.execute('cat', ['/etc/motd'])[0], 'Stock welcome\n')
        self.assertEqual(original_fs.reads, ['/etc/motd'])
        self.assertTrue(protocol.fs.isdir('/etc'))
        self.assertIs(protocol.fs.files, original_fs.files)
        self.assertIs(protocol.events, original_events)
        self.assertIs(protocol.transport, original_transport)
        self.assertTrue(protocol.authenticated)
        protocol.connectionLost('reason')
        self.assertIs(protocol.fs, original_fs)
        self.assertIs(protocol.commands, original_commands)
        self.assertNotIn('commands', protocol.__dict__)
        self.assertNotIn('connectionLost', protocol.__dict__)
        self.assertIn(('stock.connectionLost', 'reason'), original_events)
        self.assertTrue(any(event[0] == 'stock.command.input' for event in original_events))
        self.assertTrue(any(event[0] == 'stdout' for event in original_events))

    def test_stock_disconnect_exception_still_cleans_up(self):
        protocol = self.channel()
        protocol.raise_on_disconnect = True
        with self.assertRaisesRegex(RuntimeError, 'stock disconnect failure'):
            protocol.connectionLost('error')
        self.assertEqual(self.vm.snapshot().sessions, ())
        self.assertNotIn('connectionLost', protocol.__dict__)

    def test_unknown_proc_paths_are_rejected_without_host_reads(self):
        for path in ('/etc/passwd', '/proc/unknown', 'proc/meminfo', '/proc/uptime/', '/proc/uptime\x00'):
            with self.subTest(path=path), self.assertRaises(FileNotFoundError):
                handle_proc_read(self.vm, path)
        self.assertEqual(handle_proc_read(self.vm, '/proc/../proc/uptime'), handle_proc_read(self.vm, '/proc/uptime'))

    def test_duplicate_channel_or_session_does_not_damage_existing_binding(self):
        protocol = self.channel()
        commands, filesystem = protocol.commands, protocol.fs
        before = self.vm.snapshot()
        with self.assertRaises(ValueError):
            protocol.connectionMade()
        another = MockProtocol(self.adapter)
        with self.assertRaises(ValueError):
            another.connectionMade(session_id=protocol.session.session_id)
        self.assertEqual(self.vm.snapshot(), before)
        self.assertIs(protocol.commands, commands)
        self.assertIs(protocol.fs, filesystem)
        self.assertNotIn('connectionLost', another.__dict__)

    def test_failed_authentication_and_insufficient_memory_do_not_bind(self):
        denied = MockProtocol(self.adapter, authenticated=False)
        with self.assertRaises(PermissionError):
            denied.connectionMade()
        self.assertEqual(self.vm.snapshot().sessions, ())
        free = self.vm.snapshot().memory.free_kib
        self.vm.add_process(1000, 'root', 'fills-memory', rss_kib=free)
        before = self.vm.snapshot()
        protocol = MockProtocol(self.adapter)
        original_fs = protocol.fs
        with self.assertRaises(ValueError):
            protocol.connectionMade()
        self.assertEqual(self.vm.snapshot(), before)
        self.assertIs(protocol.fs, original_fs)
        self.assertNotIn('commands', protocol.__dict__)
        self.assertNotIn('connectionLost', protocol.__dict__)

    def test_concurrent_channels_and_reads_cleanup_without_leaks(self):
        baseline = self.vm.snapshot()
        barrier = Barrier(4)

        def client(index):
            protocol = MockProtocol(self.adapter)
            protocol.connectionMade(remote_host=f'192.168.56.{101 + index}')
            try:
                barrier.wait(timeout=5)
                output, _ = protocol.execute('ps', ['-ef'])
                self.assertIn(f'sshd: root@{protocol.session.tty}', output)
                memory, _ = protocol.execute('cat', ['/proc/meminfo'])
                self.assertIn('MemTotal:', memory)
                return protocol.session.session_id
            finally:
                protocol.connectionLost()

        with ThreadPoolExecutor(max_workers=4) as pool:
            ids = list(pool.map(client, range(4)))
        self.assertEqual(len(set(ids)), 4)
        after = self.vm.snapshot()
        self.assertEqual(after.sessions, ())
        self.assertEqual(after.processes, baseline.processes)
        self.assertEqual(after.memory, baseline.memory)
        self.assertEqual(self.adapter._bindings, {})
