"""Synthetic decoupled handlers, not an implementation or benchmark of stock Cowrie.

The frozen starting transcript was captured once from the default C persona.
At runtime neither baseline imports or consults the shared state engine.
"""
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from .auditor import CommandResult


class BaselineA:
    """Frozen mock reference. Lifecycle events are recorded but outputs stay stale."""
    def __init__(self):
        path = Path(__file__).resolve().parents[2] / 'config' / 'comparison_fixture.json'
        self.outputs = json.loads(path.read_text(encoding='utf-8'))
        self.events = []

    def open_session(self, session_id, **kwargs):
        self.events.append(('open', session_id))

    def close_session(self, session_id):
        self.events.append(('close', session_id))

    def advance(self, seconds):
        pass

    def execute(self, command, *, timeout):
        if command not in self.outputs:
            return CommandResult('', 'unsupported command', 127)
        return CommandResult(self.outputs[command])


class BaselineB(BaselineA):
    """Independent update paths deliberately model stale subsystem integration.

    date follows elapsed time; uptime has a 90s offset and double-rate clock;
    proc uptime is cached. free allocates on each read but meminfo stays cached.
    ps moves PID 1's start to the date service's day, without updating children.
    who receives connection events, while w and uptime's user count stay cached.
    These are declared fault mechanisms; verdicts are exclusively auditor-owned.
    """
    def __init__(self):
        super().__init__()
        self.date_seconds = 0.
        self.uptime_seconds = 90.
        self.reads = Counter()
        self.connected = {}

    def advance(self, seconds):
        self.date_seconds += seconds
        self.uptime_seconds += seconds * 2

    def open_session(self, session_id, **kwargs):
        super().open_session(session_id, **kwargs)
        self.connected[session_id] = kwargs.get('remote_host', '192.168.56.101')

    def close_session(self, session_id):
        super().close_session(session_id)
        self.connected.pop(session_id, None)

    def execute(self, command, *, timeout):
        self.reads[command] += 1
        result = super().execute(command, timeout=timeout)
        text = result.stdout
        anchor = datetime(2026, 11, 28, 14, 22, tzinfo=timezone.utc)
        if command == 'date -u':
            text = (anchor + timedelta(seconds=self.date_seconds)).strftime('%a %b %d %H:%M:%S UTC %Y\n')
        elif command == 'uptime':
            text = (anchor + timedelta(seconds=self.uptime_seconds)).strftime('%H:%M:%S') + text[8:]
        elif command == 'free -m':
            lines = text.splitlines()
            row = lines[1].split()
            row[2] = str(int(row[2]) + 16 * self.reads[command])
            lines[1] = ' '.join(row)
            text = '\n'.join(lines) + '\n'
        elif command in ('ps aux', 'ps -ef'):
            lines = text.splitlines()
            row = lines[1].split(maxsplit=7 if command == 'ps -ef' else 10)
            row[4 if command == 'ps -ef' else 8] = (anchor + timedelta(seconds=self.date_seconds)).strftime('%H:%M')
            lines[1] = ' '.join(row)
            text = '\n'.join(lines) + '\n'
        elif command == 'who':
            text = ''.join(f'root pts/{i} 2026-11-28 14:22 ({host})\n'
                           for i, host in enumerate(self.connected.values()))
        return CommandResult(text, result.stderr, result.exit_status)
