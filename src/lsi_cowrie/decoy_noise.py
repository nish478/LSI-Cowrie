"""Pure, bounded virtual workload overlay; never executes host work."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json

from .state_engine import Process, Snapshot


SCHEMA_VERSION = 1
MODES = {'off': 0, 'low': 1, 'medium': 2, 'high': 3}
PID_BASE = 900_000


@dataclass(frozen=True)
class Workload:
    key: str
    category: str
    command: str
    rss_kib: int
    cpu_percent: float
    period_seconds: int
    duration_seconds: int
    base_offset_seconds: int


CATALOG = (
    Workload('timesync', 'service', '/lib/systemd/systemd-timesyncd', 2048, 0.2, 0, 0, 20),
    Workload('logrotate', 'maintenance', '/usr/sbin/logrotate /etc/logrotate.conf', 4096, 0.8, 300, 40, 45),
    Workload('updatedb', 'maintenance', '/usr/bin/updatedb', 8192, 1.5, 900, 90, 120),
)


def _stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace('+00:00', 'Z')


class LivingDecoyNoise:
    """Derive processes and telemetry solely from seed, boot time and virtual time.

    CPU percentages and load are illustrative virtual contributions. They are
    not a claim about host CPU scheduling or measured physical usage.
    """

    def __init__(self, mode='off', *, seed=0):
        if mode not in MODES:
            raise ValueError('noise mode must be off, low, medium or high')
        if type(seed) is not int or not 0 <= seed <= 2**32 - 1:
            raise ValueError('seed must be an unsigned 32-bit integer')
        self.mode, self.seed = mode, seed

    @property
    def catalog(self):
        return CATALOG[:MODES[self.mode]]

    @property
    def reserved_rss_kib(self):
        return sum(item.rss_kib for item in self.catalog)

    def _offset(self, workload):
        digest = hashlib.sha256(f'{self.seed}:{workload.key}'.encode('ascii')).digest()
        return workload.base_offset_seconds + int.from_bytes(digest[:2], 'big') % 11

    def _state(self, workload, elapsed):
        offset = self._offset(workload)
        if elapsed < offset:
            return None, 0.0
        if workload.period_seconds == 0:
            age = elapsed - offset
            return (offset, age), age * workload.cpu_percent / 100
        cycle = int((elapsed - offset) // workload.period_seconds)
        start = offset + cycle * workload.period_seconds
        age = elapsed - start
        cumulative = (cycle * workload.duration_seconds + min(age, workload.duration_seconds)) * workload.cpu_percent / 100
        return ((start, age) if age < workload.duration_seconds else None), cumulative

    def apply(self, snapshot: Snapshot) -> Snapshot:
        if self.mode == 'off':
            return snapshot
        elapsed = snapshot.uptime_seconds
        occupied = {process.pid for process in snapshot.processes}
        active = []
        cpu_seconds = 0.0
        for index, workload in enumerate(self.catalog):
            state, consumed = self._state(workload, elapsed)
            cpu_seconds += consumed
            if state is None:
                continue
            pid = PID_BASE + index
            if pid in occupied:
                raise ValueError('noise PID conflicts with virtual process registry')
            rss = workload.rss_kib
            if rss > snapshot.memory.free_kib - sum(p.rss_kib for p in active):
                raise ValueError('reserved noise memory is unavailable')
            start, age = state
            active.append(Process(pid, 'root', workload.command, snapshot.boot_time + start,
                                  ppid=1, cpu_percent=workload.cpu_percent,
                                  rss_kib=rss, vsz_kib=rss * 2,
                                  mem_percent=100 * rss / snapshot.memory.total_kib,
                                  cpu_time_seconds=int(age * workload.cpu_percent / 100),
                                  stat='Ss' if workload.category == 'service' else 'S'))
        rss_total = sum(process.rss_kib for process in active)
        memory = replace(snapshot.memory, used_kib=snapshot.memory.used_kib + rss_total,
                         free_kib=snapshot.memory.free_kib - rss_total,
                         available_kib=snapshot.memory.available_kib - rss_total,
                         process_rss_kib=snapshot.memory.process_rss_kib + rss_total)
        extra_load = sum(process.cpu_percent for process in active) / 100
        loads = tuple(round(value + extra_load, 4) for value in snapshot.load_average)
        return replace(snapshot, processes=tuple(sorted(snapshot.processes + tuple(active), key=lambda p: p.pid)),
                       memory=memory, load_average=loads,
                       idle_seconds=max(0.0, snapshot.idle_seconds - cpu_seconds))

    def timeline(self, snapshot: Snapshot, *, horizon_seconds=300, limit=24):
        """Recent deterministic events; bounded regardless of machine uptime."""
        if not 0 <= horizon_seconds <= 3600 or not 1 <= limit <= 100:
            raise ValueError('invalid timeline bounds')
        if self.mode == 'off':
            return []
        elapsed = snapshot.uptime_seconds
        low = max(0, elapsed - horizon_seconds)
        events = []
        for index, workload in enumerate(self.catalog):
            offset = self._offset(workload)
            period = workload.period_seconds
            first = max(0, int((low - offset) // period) - 1) if period else 0
            last = max(0, int((elapsed - offset) // period)) if period else 0
            for cycle in range(first, min(last, first + 16) + 1):
                start = offset + cycle * period
                phases = [('start', start), ('steady', start + (workload.duration_seconds // 2 if period else 60))]
                if period:
                    phases.append(('stop', start + workload.duration_seconds))
                for phase, moment in phases:
                    if low <= moment <= elapsed:
                        identity = f'{self.seed}:{workload.key}:{cycle}:{phase}'
                        events.append({'schema_version': SCHEMA_VERSION,
                                       'event_id': hashlib.sha256(identity.encode('ascii')).hexdigest(),
                                       'virtual_timestamp': _stamp(snapshot.boot_time + moment),
                                       'workload_category': workload.category,
                                       'virtual_pid': PID_BASE + index, 'phase': phase,
                                       'provenance': 'synthetic_decoy'})
        events.sort(key=lambda event: (event['virtual_timestamp'], event['event_id']))
        return events[-limit:]

    def report(self, snapshot: Snapshot):
        """Sanitized optional dashboard handoff, separate from Cowrie/SIEM events."""
        active = [process for process in snapshot.processes if PID_BASE <= process.pid < PID_BASE + len(CATALOG)]
        return {'schema_version': SCHEMA_VERSION, 'provenance': 'synthetic_decoy',
                'mode': self.mode, 'engine_state': 'off' if self.mode == 'off' else 'ready',
                'virtual_timestamp': _stamp(snapshot.current_time),
                'active_workloads': [{'virtual_pid': process.pid, 'command': process.command,
                                      'rss_kib': process.rss_kib, 'cpu_percent': process.cpu_percent}
                                     for process in active],
                'synthetic_rss_kib': sum(process.rss_kib for process in active),
                'synthetic_cpu_percent': round(sum(process.cpu_percent for process in active), 3),
                'timeline': self.timeline(snapshot)}


def write_report(path, report):
    """Explicit offline export; caller chooses a controlled writable runtime path."""
    from pathlib import Path
    import os
    import tempfile
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=destination.parent,
                                         prefix='.ldne-', delete=False) as stream:
            temporary = Path(stream.name)
            os.chmod(temporary, 0o600)
            json.dump(report, stream, separators=(',', ':'))
        os.replace(temporary, destination)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)
