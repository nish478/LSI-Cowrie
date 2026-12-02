"""Dependency-free bindings for Cowrie 3.1.8 command and channel boundaries.

Integration (after stock authenticated channel connectionMade has completed):

    adapter = CowrieAdapter(shared_vm)  # create once for the virtual host
    adapter.on_channel_open(protocol, HoneyPotCommand,
                            user=username, remote_host=client_ip)

Pass Cowrie's real cowrie.shell.command.HoneyPotCommand as the base. This
module deliberately does not import Cowrie/Twisted, authenticate clients,
schedule callbacks, or emit/replace Cowrie JSON events. The generated command
classes override only call(); stock start/exit and write/errorWrite remain in
charge of command execution and output. Bind on the reactor thread.

Only the bound protocol's commands/fs/connectionLost attributes are overlaid.
The original connectionLost runs first; finally, LSI processes are reaped and
the original attributes restored. Channel IDs are unique even on a shared SSH
transport. No Cowrie files, cmdoutput.json, or global dispatch tables are edited.

The filesystem overlay implements the file_contents bytes boundary (e.g. cat),
plus existence/type checks for the three dynamic files. Other filesystem calls
are delegated unchanged; this is not a replacement SFTP/stat implementation.
Unsupported command modes are explicit errors, not stale stock fixtures.
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import posixpath
import shlex
from threading import RLock
from types import MethodType
from uuid import uuid4

from . import renderers
from .state_engine import Session, VirtualMachine


class UnsupportedCommand(ValueError):
    """The requested command/option combination is outside the adapter contract."""


_NAMES = ('uptime', 'free', 'uname', 'date', 'ps', 'top', 'who', 'w', 'hostname')
_ALIASES = {prefix + name: name for name in _NAMES for prefix in ('', '/bin/', '/usr/bin/')}
_PROC = {'/proc/uptime': 'proc_uptime', '/proc/version': 'proc_version',
         '/proc/meminfo': 'proc_meminfo'}
_ABSENT = object()


def _select(command: str, args: list[str]):
    if not isinstance(command, str):
        raise TypeError('command must be a string')
    if not isinstance(args, list) or any(not isinstance(arg, str) for arg in args):
        raise TypeError('args must be a list of strings')
    name = _ALIASES.get(command)
    modes = {
        ('uptime', ()): 'uptime', ('who', ()): 'who', ('w', ()): 'w',
        ('hostname', ()): 'hostname',
        ('free', ('-m',)): 'free_m', ('free', ('--mebi',)): 'free_m',
        ('uname', ('-a',)): 'uname_a', ('uname', ('--all',)): 'uname_a',
        ('date', ('-u',)): 'date_u', ('date', ('--utc',)): 'date_u',
        ('ps', ('aux',)): 'ps_aux', ('ps', ('-ef',)): 'ps_ef',
        ('top', ('-bn1',)): 'top_bn1',
    }
    renderer = modes.get((name, tuple(args)))
    if renderer is None:
        raise UnsupportedCommand(f'unsupported command or arguments: {shlex.join([command, *args])}')
    return getattr(renderers, renderer)


def _proc_path(path: str) -> str:
    if not isinstance(path, str):
        raise TypeError('path must be a string')
    if not path.startswith('/') or path.endswith('/') or '\x00' in path:
        raise FileNotFoundError(errno.ENOENT, 'unsupported virtual proc file', path)
    normalized = posixpath.normpath('/' + path.lstrip('/'))
    if normalized not in _PROC:
        raise FileNotFoundError(errno.ENOENT, 'unsupported virtual proc file', path)
    return normalized


def handle_uptime(vm: VirtualMachine) -> str:
    return renderers.uptime(vm.snapshot())


def handle_free(vm: VirtualMachine, args: list[str]) -> str:
    return _select('free', args)(vm.snapshot())


def handle_uname(vm: VirtualMachine, args: list[str]) -> str:
    return _select('uname', args)(vm.snapshot())


def handle_date(vm: VirtualMachine, args: list[str]) -> str:
    return _select('date', args)(vm.snapshot())


def handle_ps(vm: VirtualMachine, args: list[str]) -> str:
    return _select('ps', args)(vm.snapshot())


def handle_who(vm: VirtualMachine) -> str:
    return renderers.who(vm.snapshot())


def handle_w(vm: VirtualMachine) -> str:
    return renderers.w(vm.snapshot())


def handle_proc_read(vm: VirtualMachine, path: str) -> str:
    return getattr(renderers, _PROC[_proc_path(path)])(vm.snapshot())


class _ProcFilesystem:
    """Per-protocol overlay; never mutate the shared Cowrie filesystem object."""
    def __init__(self, adapter, original, session_id):
        self._adapter = adapter
        self._original = original
        self._session_id = session_id

    def __getattr__(self, name):
        return getattr(self._original, name)

    @staticmethod
    def _dynamic(path):
        try:
            return _proc_path(path)
        except (FileNotFoundError, TypeError):
            return None

    def file_contents(self, path):
        dynamic = self._dynamic(path)
        if dynamic is not None:
            return self._adapter.read_proc(dynamic, session_id=self._session_id).encode('utf-8')
        return self._original.file_contents(path)

    def exists(self, path):
        return True if self._dynamic(path) is not None else self._original.exists(path)

    def isfile(self, path):
        return True if self._dynamic(path) is not None else self._original.isfile(path)

    def isdir(self, path):
        return False if self._dynamic(path) is not None else self._original.isdir(path)


@dataclass
class _Binding:
    protocol: object
    session_id: str
    originals: dict


class CowrieAdapter:
    """One adapter/shared VM per emulated host, with independently bound channels.

    The adapter lock orders activity/read/close operations. VM methods retain
    their own locks; every response is rendered from exactly one snapshot.
    """
    def __init__(self, vm: VirtualMachine, *, noise_report_path=None):
        if not isinstance(vm, VirtualMachine):
            raise TypeError('vm must be a VirtualMachine')
        self.vm = vm
        self._lock = RLock()
        self._bindings: dict[int, _Binding] = {}
        self._noise_report_path = noise_report_path

    def _snapshot(self):
        snapshot = self.vm.snapshot()
        if self._noise_report_path is not None and self.vm._noise_engine is not None:
            from .decoy_noise import write_report
            try:
                write_report(self._noise_report_path, self.vm._noise_engine.report(snapshot))
            except OSError:
                # Optional monitoring must not prevent read-only SSH responses.
                pass
        return snapshot

    def dispatch(self, command: str, args: list[str], *, session_id: str | None = None) -> str:
        renderer = _select(command, args)
        with self._lock:
            if session_id is not None:
                self.vm.touch_session(session_id, shlex.join([command, *args]))
            return renderer(self._snapshot())

    def read_proc(self, path: str, *, session_id: str | None = None) -> str:
        path = _proc_path(path)
        with self._lock:
            if session_id is not None:
                self.vm.touch_session(session_id, f'cat {path}')
            return getattr(renderers, _PROC[path])(self._snapshot())

    def _command_class(self, base, name, session_id):
        adapter = self

        class LSICommand(base):
            def call(self):
                try:
                    output = adapter.dispatch(name, self.args, session_id=session_id)
                except UnsupportedCommand as exc:
                    self.exit_code = 2
                    self.errorWrite(f'{name}: {exc}\n')
                    return
                self.write(output)

        LSICommand.__name__ = f'Command_lsi_{name}'
        return LSICommand

    @staticmethod
    def _restore(binding):
        for name, value in binding.originals.items():
            if value is _ABSENT:
                binding.protocol.__dict__.pop(name, None)
            else:
                setattr(binding.protocol, name, value)

    def on_channel_open(self, protocol, command_base: type, *, user: str,
                        remote_host: str, session_id: str | None = None) -> Session:
        """Call after stock authentication and channel initialization, not at TCP accept."""
        with self._lock:
            if id(protocol) in self._bindings:
                raise ValueError('protocol channel is already bound')
            if not isinstance(command_base, type):
                raise TypeError('command_base must be the HoneyPotCommand class')
            commands = dict(protocol.commands)
            original_fs = protocol.fs
            original_disconnect = protocol.connectionLost
            if not callable(original_disconnect):
                raise TypeError('protocol.connectionLost must be callable')
            session_id = uuid4().hex if session_id is None else session_id
            originals = {name: protocol.__dict__.get(name, _ABSENT)
                         for name in ('commands', 'fs', 'connectionLost')}
            classes = {name: self._command_class(command_base, name, session_id) for name in _NAMES}
            commands.update({alias: classes[name] for alias, name in _ALIASES.items()})
            filesystem = _ProcFilesystem(self, original_fs, session_id)

            def connection_lost(bound_protocol, *args, **kwargs):
                try:
                    return original_disconnect(*args, **kwargs)
                finally:
                    self.on_channel_close(bound_protocol)

            session = self.vm.open_session(session_id, user, remote_host)
            binding = _Binding(protocol, session_id, originals)
            try:
                protocol.commands = commands
                protocol.fs = filesystem
                protocol.connectionLost = MethodType(connection_lost, protocol)
                self._bindings[id(protocol)] = binding
            except Exception:
                self._restore(binding)
                self.vm.close_session(session_id)
                raise
            return session

    def on_channel_close(self, protocol) -> None:
        """Idempotent explicit teardown; also called by the wrapped stock callback."""
        with self._lock:
            binding = self._bindings.get(id(protocol))
            if binding is None:
                return
            self.vm.close_session(binding.session_id)
            self._restore(binding)
            del self._bindings[id(protocol)]
