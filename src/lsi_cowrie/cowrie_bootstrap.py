"""Optional Cowrie 3.1.8 process hook; loaded only by the demo container.

The base protocol's connectionMade is called by exec, stdin-shell and
interactive protocols after SSH authentication. Patch that single entry point
before the reactor starts, then bind the existing adapter after Cowrie's own
initialization and before command execution. Cowrie retains authentication,
command logging, and all command classes outside the adapter overlay.
"""
from __future__ import annotations

from functools import wraps
from pathlib import Path
import os

from .adapter import CowrieAdapter
from .persona import load_persona
from .state_engine import VirtualMachine
from .decoy_noise import LivingDecoyNoise


def install(*, persona_path: str | None = None):
    from cowrie.shell import protocol as cowrie_protocol
    from cowrie.shell.command import HoneyPotCommand

    base = cowrie_protocol.HoneyPotBaseProtocol
    if getattr(base, '_lsi_installed', False):
        return base._lsi_adapter
    expected = (cowrie_protocol.HoneyPotExecProtocol,
                cowrie_protocol.HoneyPotInteractiveProtocol)
    if any(base not in cls.__mro__[1:] for cls in expected):
        raise RuntimeError('Cowrie protocol inheritance changed; LSI hook not installed')
    if not all(hasattr(HoneyPotCommand, name) for name in ('call', 'write', 'errorWrite')):
        raise RuntimeError('Cowrie command interface changed; LSI hook not installed')
    path = Path(persona_path or os.environ.get('LSI_PERSONA_PATH',
        Path(__file__).resolve().parents[2] / 'config' / 'persona.json'))
    vm = VirtualMachine.from_persona(load_persona(path))
    mode = os.environ.get('LSI_NOISE_MODE', 'off')
    if mode != 'off':
        vm.set_noise_engine(LivingDecoyNoise(mode, seed=int(os.environ.get('LSI_NOISE_SEED', '0'))))
    report_path = os.environ.get('LSI_NOISE_REPORT_PATH') if mode != 'off' else None
    if report_path:
        runtime_root = Path(os.environ.get('LSI_NOISE_RUNTIME_DIR', '/home/cowrie/demo/var')).resolve()
        if not Path(report_path).is_absolute() or not Path(report_path).resolve().is_relative_to(runtime_root):
            raise ValueError('LSI_NOISE_REPORT_PATH must be within the private noise runtime directory')
    adapter = CowrieAdapter(vm, noise_report_path=report_path)
    original = base.connectionMade

    @wraps(original)
    def connection_made(self):
        original(self)
        user = getattr(self.user, 'username', None)
        remote = getattr(self, 'realClientIP', None)
        fs = getattr(self, 'fs', None)
        commands = getattr(self, 'commands', None)
        if not isinstance(user, str) or not user or not isinstance(remote, str) or not remote:
            raise RuntimeError('Cowrie avatar/client attributes changed; LSI session not bound')
        if not isinstance(commands, dict) or fs is None or not all(
                callable(getattr(fs, name, None)) for name in ('file_contents', 'exists', 'isfile', 'isdir')):
            raise RuntimeError('Cowrie command/filesystem interface changed; LSI session not bound')
        adapter.on_channel_open(self, HoneyPotCommand, user=user, remote_host=remote)

    base.connectionMade = connection_made
    base._lsi_installed = True
    base._lsi_adapter = adapter
    return adapter
