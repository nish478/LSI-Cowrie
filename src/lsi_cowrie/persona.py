"""Strict immutable persona configuration."""
from dataclasses import dataclass, fields
import json
import math
from pathlib import Path


def number(value, name, minimum=0):
    if type(value) not in (int, float):
        raise ValueError(f'{name} must be a finite number')
    try:
        result = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f'{name} must be finite') from exc
    if not math.isfinite(result) or (minimum is not None and result < minimum):
        raise ValueError(f'{name} must be finite and >= {minimum}')
    return result


def integer(value, name, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(f'{name} must be an integer >= {minimum}')
    return value


def text(value, name, token=False):
    if (not isinstance(value, str) or not value.strip()
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or (token and any(c.isspace() for c in value))):
        raise ValueError(f'{name} must be nonempty printable text')
    return value


@dataclass(frozen=True)
class ProcessTemplate:
    pid: int
    ppid: int
    user: str
    command: str
    start_offset_seconds: float
    cpu_percent: float
    mem_percent: float
    vsz_kib: int
    rss_kib: int
    tty: str
    stat: str
    cpu_time_seconds: int

    def __post_init__(self):
        integer(self.pid, 'pid', 1)
        integer(self.ppid, 'ppid')
        for name in ('user', 'tty', 'stat'):
            text(getattr(self, name), name, token=True)
        text(self.command, 'command')
        for name in ('start_offset_seconds', 'cpu_percent', 'mem_percent'):
            object.__setattr__(self, name, number(getattr(self, name), name))
        for name in ('vsz_kib', 'rss_kib', 'cpu_time_seconds'):
            integer(getattr(self, name), name)


@dataclass(frozen=True)
class Persona:
    persona_id: str
    hostname: str
    distro: str
    kernel_release: str
    kernel_version: str
    architecture: str
    cpu_cores: int
    ram_total_kib: int
    swap_total_kib: int
    initial_uptime_seconds: float
    idle_ratio: float
    load_average: tuple[float, float, float]
    baseline_processes: tuple[ProcessTemplate, ...]
    ram_base_used_kib: int = 0
    ram_buffers_kib: int = 0
    ram_cached_kib: int = 0
    ram_shared_kib: int = 0
    ram_sreclaimable_kib: int = 0
    swap_used_kib: int = 0
    operating_system: str = 'GNU/Linux'

    def __post_init__(self):
        for name in ('persona_id', 'hostname', 'distro', 'kernel_release', 'kernel_version', 'architecture', 'operating_system'):
            text(getattr(self, name), name,
                 token=name in ('hostname', 'kernel_release', 'architecture', 'operating_system'))
        for name in ('cpu_cores', 'ram_total_kib'):
            integer(getattr(self, name), name, 1)
        for name in ('ram_base_used_kib', 'ram_buffers_kib', 'ram_cached_kib',
                     'ram_shared_kib', 'ram_sreclaimable_kib', 'swap_total_kib', 'swap_used_kib'):
            integer(getattr(self, name), name)
        if self.swap_used_kib > self.swap_total_kib:
            raise ValueError('swap_used_kib must not exceed swap_total_kib')
        # Shared/tmpfs pages are a subset of Cached, not an additional allocation.
        if self.ram_shared_kib > self.ram_cached_kib:
            raise ValueError('ram_shared_kib must not exceed ram_cached_kib')
        object.__setattr__(self, 'initial_uptime_seconds', number(self.initial_uptime_seconds, 'initial uptime'))
        ratio = number(self.idle_ratio, 'idle_ratio')
        if ratio > 1:
            raise ValueError('idle_ratio must be <= 1')
        object.__setattr__(self, 'idle_ratio', ratio)
        if not isinstance(self.load_average, (tuple, list)) or len(self.load_average) != 3:
            raise ValueError('load_average must contain three numbers')
        object.__setattr__(self, 'load_average', tuple(number(v, 'load') for v in self.load_average))
        if not isinstance(self.baseline_processes, (tuple, list)):
            raise ValueError('baseline_processes must be a sequence')
        processes = tuple(self.baseline_processes)
        if not processes or any(not isinstance(p, ProcessTemplate) for p in processes):
            raise ValueError('baseline requires ProcessTemplate records')
        if processes[0].pid != 1 or processes[0].start_offset_seconds != 0:
            raise ValueError('baseline must start with PID 1 at boot')
        if len({p.pid for p in processes}) != len(processes):
            raise ValueError('duplicate baseline PID')
        if any(p.start_offset_seconds > self.initial_uptime_seconds for p in processes):
            raise ValueError('baseline process starts after initial wall time')
        object.__setattr__(self, 'baseline_processes', processes)
        allocated = (self.ram_base_used_kib + self.ram_buffers_kib + self.ram_cached_kib
                     + self.ram_sreclaimable_kib + sum(p.rss_kib for p in processes))
        if allocated > self.ram_total_kib:
            raise ValueError('baseline allocated RAM exceeds ram_total_kib')


def load_persona(path: str | Path) -> Persona:
    with Path(path).open(encoding='utf-8-sig') as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise ValueError('persona must be a JSON object')
    allowed = {f.name for f in fields(Persona)}
    required = allowed - {'operating_system'}
    if required - data.keys():
        raise ValueError(f'missing persona keys: {sorted(required - data.keys())}')
    if data.keys() - allowed - {'distribution', 'memory_total_kib'}:
        raise ValueError('unknown persona keys')
    if 'distribution' in data:
        text(data['distribution'], 'distribution')
        if data['distribution'] != data['distro']:
            raise ValueError('distribution must match distro')
    if 'memory_total_kib' in data:
        integer(data['memory_total_kib'], 'memory_total_kib', 1)
        if data['memory_total_kib'] != data['ram_total_kib']:
            raise ValueError('memory_total_kib must match ram_total_kib')
    raw = data['baseline_processes']
    if not isinstance(raw, list):
        raise ValueError('baseline_processes must be a JSON list')
    keys = {f.name for f in fields(ProcessTemplate)}
    if any(not isinstance(p, dict) or p.keys() != keys for p in raw):
        raise ValueError('baseline process requires exactly the documented fields')
    values = {name: data[name] for name in allowed if name in data}
    values['baseline_processes'] = tuple(ProcessTemplate(**p) for p in raw)
    return Persona(**values)
