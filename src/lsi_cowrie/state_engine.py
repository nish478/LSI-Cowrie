"""Atomic synthetic clock and process registry; no host process data."""
from dataclasses import dataclass, asdict, field, fields, replace
from datetime import datetime, timezone
from threading import RLock
from typing import Callable
import re
import time
from .persona import Persona, ProcessTemplate, integer, number, text


class ClockRegressionError(ValueError, RuntimeError):
    """ValueError compatible with the starter's RuntimeError contract."""


def utc(epoch):
    epoch = number(epoch, 'timestamp', minimum=None)
    try:
        return datetime.fromtimestamp(epoch, timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError('timestamp outside supported datetime range') from exc


@dataclass(frozen=True)
class Process:
    pid: int
    user: str
    command: str
    start_time: float
    ppid: int = 1
    cpu_percent: float = 0.0
    mem_percent: float = 0.0
    vsz_kib: int = 0
    rss_kib: int = 0
    tty: str = '?'
    stat: str = 'Ss'
    cpu_time_seconds: int = 0

    def __post_init__(self):
        values = asdict(self)
        values.pop('start_time')
        ProcessTemplate(start_offset_seconds=0, **values)
        utc(self.start_time)
        object.__setattr__(self, 'start_time', float(self.start_time))

    @property
    def owner(self):
        return self.user

    @property
    def name(self):
        return self.command

    @property
    def started_at(self):
        return utc(self.start_time)


def tty_index(tty: str) -> int:
    """Require a canonical pts/N name so aliases cannot claim the same terminal."""
    if not isinstance(tty, str) or re.fullmatch(r'pts/(0|[1-9][0-9]*)', tty) is None:
        raise ValueError('tty must be a canonical pts/<nonnegative integer>')
    return int(tty[4:])


@dataclass(frozen=True)
class Session:
    session_id: str
    user: str
    tty: str
    remote_host: str
    login_time: float
    last_activity_time: float
    sshd_pid: int
    shell_pid: int
    current_command: str = '-bash'

    def __post_init__(self):
        for name in ('session_id', 'user', 'remote_host'):
            text(getattr(self, name), name, token=True)
        tty_index(self.tty)
        text(self.current_command, 'current_command')
        for name in ('login_time', 'last_activity_time'):
            value = number(getattr(self, name), name, minimum=None)
            utc(value)
            object.__setattr__(self, name, value)
        if self.last_activity_time < self.login_time:
            raise ValueError('activity must not precede login')
        integer(self.sshd_pid, 'sshd_pid', 2)
        integer(self.shell_pid, 'shell_pid', 2)
        if self.sshd_pid == self.shell_pid:
            raise ValueError('session processes require distinct PIDs')


@dataclass(frozen=True)
class MemorySnapshot:
    """Exact KiB accounting; process RSS is private, non-overlapping RAM.

    Shared pages are included in Cached. Availability excludes those pages,
    treating the other cache/buffer/reclaimable pages as fully reclaimable.
    Defaults provide an empty memory model for legacy direct constructors.
    """
    total_kib: int = 4054016
    free_kib: int = 4054016
    buffers_kib: int = 0
    cached_kib: int = 0
    sreclaimable_kib: int = 0
    shared_kib: int = 0
    used_kib: int = 0
    available_kib: int = 4054016
    swap_total_kib: int = 0
    swap_free_kib: int = 0
    swap_used_kib: int = 0
    process_rss_kib: int = 0

    def __post_init__(self):
        for item in fields(self):
            integer(getattr(self, item.name), item.name, 1 if item.name == 'total_kib' else 0)
        if self.total_kib != self.used_kib + self.free_kib + self.buff_cache_kib:
            raise ValueError('RAM total must equal used + free + buff/cache')
        if not self.free_kib <= self.available_kib <= self.total_kib - self.used_kib:
            raise ValueError('available RAM is outside accounting bounds')
        if self.shared_kib > self.cached_kib:
            raise ValueError('shared pages must be a subset of cached pages')
        if self.available_kib != self.free_kib + self.buff_cache_kib - self.shared_kib:
            raise ValueError('available RAM must exclude shared cached pages')
        if self.swap_total_kib != self.swap_used_kib + self.swap_free_kib:
            raise ValueError('swap total must equal used + free')
        if self.process_rss_kib > self.used_kib:
            raise ValueError('process RSS must not exceed used RAM')

    @property
    def buff_cache_kib(self) -> int:
        return self.buffers_kib + self.cached_kib + self.sreclaimable_kib


@dataclass(frozen=True)
class Snapshot:
    hostname: str
    now: datetime
    boot_at: datetime
    uptime_seconds: float
    processes: tuple[Process, ...]
    idle_seconds: float = 0.0
    cpu_cores: int = 1
    active_users: int = 1
    load_average: tuple[float, float, float] = (0.0, 0.0, 0.0)
    distro: str = 'Debian GNU/Linux'
    kernel_release: str = '6.1.0-21-amd64'
    kernel_version: str = '#1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1'
    architecture: str = 'x86_64'
    operating_system: str = 'GNU/Linux'
    memory: MemorySnapshot = field(default_factory=MemorySnapshot)
    sessions: tuple[Session, ...] = ()

    @property
    def boot_time(self):
        return self.boot_at.timestamp()

    @property
    def current_time(self):
        return self.now.timestamp()


class VirtualMachine:
    def __init__(self, hostname: str = 'svr04', initial_uptime_seconds: float = 72 * 86400, *,
                 wall_now: Callable[[], datetime] | None = None,
                 monotonic_now: Callable[[], float] | None = None) -> None:
        text(hostname, 'hostname', token=True)
        initial_uptime_seconds = number(initial_uptime_seconds, 'initial uptime')
        self._lock = RLock()
        self.hostname = hostname
        self._monotonic_now = monotonic_now or time.monotonic
        initial_now = (wall_now or (lambda: datetime.now(timezone.utc)))()
        if not isinstance(initial_now, datetime) or initial_now.utcoffset() is None:
            raise ValueError('wall_now must return timezone-aware datetime')
        self._initial_time = number(initial_now.timestamp(), 'wall time', minimum=None)
        self._initial_tick = number(self._monotonic_now(), 'monotonic time', minimum=None)
        self._last_monotonic = self._initial_tick
        self._boot_time = self._initial_time - initial_uptime_seconds
        utc(self._boot_time)
        self._cpu_cores = 1
        self._idle_ratio = 1.0
        self._active_users = 1
        self._load_average = (0.0, 0.0, 0.0)
        self._identity = {}
        # Base accounting excludes process RSS; every observation adds the live registry.
        self._memory_base = MemorySnapshot()
        self._processes = {1: Process(1, 'root', '/sbin/init', self._boot_time, ppid=0)}
        self._sessions: dict[str, Session] = {}
        self._sessions_used = False
        self._highest_pid = 1
        self._sshd_daemon_pids: set[int] = set()
        self._noise_engine = None

    def set_noise_engine(self, engine) -> None:
        """Opt in to a pure snapshot overlay; disabled unless explicitly set."""
        from .decoy_noise import LivingDecoyNoise, PID_BASE, CATALOG
        if engine is not None and not isinstance(engine, LivingDecoyNoise):
            raise TypeError('engine must be LivingDecoyNoise or None')
        with self._lock:
            if engine is not None and any(PID_BASE <= pid < PID_BASE + len(CATALOG)
                                          for pid in self._processes):
                raise ValueError('noise PID range overlaps virtual process registry')
            if engine is not None and engine.reserved_rss_kib > self._memory_for(self._processes.values()).free_kib:
                raise ValueError('insufficient virtual RAM for noise reservation')
            self._noise_engine = engine

    def _foreground_free_kib(self):
        free = self._memory_for(self._processes.values()).free_kib
        return free - (self._noise_engine.reserved_rss_kib if self._noise_engine is not None else 0)

    @classmethod
    def from_persona(cls, persona: Persona, *, wall_now: float | None = None,
                     monotonic_fn: Callable[[], float] = time.monotonic):
        if not isinstance(persona, Persona):
            raise ValueError('persona must be a validated Persona')
        initial = utc(time.time() if wall_now is None else wall_now)
        vm = cls(persona.hostname, persona.initial_uptime_seconds,
                 wall_now=lambda: initial, monotonic_now=monotonic_fn)
        vm._cpu_cores = persona.cpu_cores
        vm._idle_ratio = persona.idle_ratio
        vm._load_average = persona.load_average
        vm._identity = {name: getattr(persona, name) for name in
                        ('distro', 'kernel_release', 'kernel_version', 'architecture', 'operating_system')}
        buff_cache = persona.ram_buffers_kib + persona.ram_cached_kib + persona.ram_sreclaimable_kib
        free = persona.ram_total_kib - persona.ram_base_used_kib - buff_cache
        vm._memory_base = MemorySnapshot(
            total_kib=persona.ram_total_kib, free_kib=free,
            buffers_kib=persona.ram_buffers_kib, cached_kib=persona.ram_cached_kib,
            sreclaimable_kib=persona.ram_sreclaimable_kib, shared_kib=persona.ram_shared_kib,
            used_kib=persona.ram_base_used_kib,
            available_kib=free + buff_cache - persona.ram_shared_kib,
            swap_total_kib=persona.swap_total_kib, swap_used_kib=persona.swap_used_kib,
            swap_free_kib=persona.swap_total_kib - persona.swap_used_kib)
        for template in persona.baseline_processes:
            values = asdict(template)
            offset = values.pop('start_offset_seconds')
            values['mem_percent'] = 100 * (template.rss_kib / persona.ram_total_kib)
            vm._processes[template.pid] = Process(start_time=vm._boot_time + offset, **values)
            if template.command.split()[0] in ('/usr/sbin/sshd', '/sbin/sshd', 'sshd'):
                vm._sshd_daemon_pids.add(template.pid)
        vm._highest_pid = max(vm._processes)
        return vm

    def _memory_for(self, processes) -> MemorySnapshot:
        """Called while holding the registry lock; never stores mutable accounting."""
        rss = sum(p.rss_kib for p in processes)
        base = self._memory_base
        return replace(base, used_kib=base.used_kib + rss, free_kib=base.free_kib - rss,
                       available_kib=base.available_kib - rss, process_rss_kib=rss)

    def _now(self) -> datetime:
        with self._lock:
            tick = number(self._monotonic_now(), 'monotonic time', minimum=None)
            if tick < self._last_monotonic:
                raise ClockRegressionError('monotonic clock went backwards')
            self._last_monotonic = tick
            return utc(self._initial_time + (tick - self._initial_tick))

    def add_process(self, pid: int, owner: str, name: str, **metadata) -> Process:
        """Spawn at the synthetic current time; caller-supplied starts are disallowed."""
        with self._lock:
            integer(pid, 'pid', 2)
            if pid in self._processes:
                raise ValueError('PID must be unused')
            allowed = {'ppid', 'cpu_percent', 'mem_percent', 'vsz_kib', 'rss_kib',
                       'tty', 'stat', 'cpu_time_seconds'}
            if metadata.keys() - allowed:
                raise ValueError('unsupported process metadata')
            rss = integer(metadata.get('rss_kib', 0), 'rss_kib')
            if rss > self._foreground_free_kib():
                raise ValueError('process RSS exceeds current free RAM')
            process = Process(pid, owner, name, self._now().timestamp(), **metadata)
            process = replace(process, mem_percent=100 * (rss / self._memory_base.total_kib))
            self._processes[pid] = process
            # Legacy callers may supply lower/reused PIDs; automatic session IDs
            # must still exceed every successful allocation in the machine's life.
            self._highest_pid = max(self._highest_pid, pid)
            return process

    def remove_process(self, pid: int) -> None:
        with self._lock:
            integer(pid, 'pid', 1)
            if pid == 1:
                raise ValueError('cannot remove PID 1')
            if pid not in self._processes:
                raise KeyError(f'unknown PID: {pid}')
            if any(pid in (s.sshd_pid, s.shell_pid, self._processes[s.sshd_pid].ppid)
                   for s in self._sessions.values()):
                raise ValueError('process supports an active session; use close_session first')
            self._now()
            del self._processes[pid]
            self._sshd_daemon_pids.discard(pid)

    def open_session(self, session_id: str, user: str = 'root',
                     remote_host: str = '127.0.0.1', *, tty: str | None = None,
                     sshd_rss_kib: int = 5120, shell_rss_kib: int = 4096) -> Session:
        """Commit a session and both processes together after validation/capacity checks."""
        with self._lock:
            for name, value in (('session_id', session_id), ('user', user), ('remote_host', remote_host)):
                text(value, name, token=True)
            if session_id in self._sessions:
                raise ValueError('session_id is already active')
            integer(sshd_rss_kib, 'sshd_rss_kib')
            integer(shell_rss_kib, 'shell_rss_kib')
            occupied = {s.tty for s in self._sessions.values()}
            if tty is None:
                index = 0
                while f'pts/{index}' in occupied:
                    index += 1
                tty = f'pts/{index}'
            else:
                tty_index(tty)
                if tty in occupied:
                    raise ValueError('tty is already in use')
            if sshd_rss_kib + shell_rss_kib > self._foreground_free_kib():
                raise ValueError('session RSS exceeds current free RAM')
            sshd_pid, shell_pid = self._highest_pid + 1, self._highest_pid + 2
            daemon_pid = min(self._sshd_daemon_pids, default=1)
            now = self._now().timestamp()
            worker = Process(sshd_pid, user, f'sshd: {user}@{tty}', now, ppid=daemon_pid,
                             rss_kib=sshd_rss_kib, vsz_kib=sshd_rss_kib,
                             mem_percent=100 * (sshd_rss_kib / self._memory_base.total_kib))
            shell = Process(shell_pid, user, '-bash', now, ppid=sshd_pid, tty=tty,
                            rss_kib=shell_rss_kib, vsz_kib=shell_rss_kib,
                            mem_percent=100 * (shell_rss_kib / self._memory_base.total_kib))
            session = Session(session_id, user, tty, remote_host, now, now, sshd_pid, shell_pid)
            self._processes.update({sshd_pid: worker, shell_pid: shell})
            self._sessions[session_id] = session
            self._highest_pid = shell_pid
            self._sessions_used = True
            return session

    def touch_session(self, session_id: str, command: str | None = None) -> Session:
        with self._lock:
            text(session_id, 'session_id', token=True)
            session = self._sessions[session_id]
            if command is not None:
                text(command, 'command')
            updated = replace(session, last_activity_time=self._now().timestamp(),
                              current_command=session.current_command if command is None else command)
            self._sessions[session_id] = updated
            return updated

    def close_session(self, session_id: str) -> None:
        """Reap both session roots and all currently attached descendants atomically."""
        with self._lock:
            text(session_id, 'session_id', token=True)
            session = self._sessions[session_id]
            self._now()
            removed = {session.sshd_pid, session.shell_pid}
            while True:
                children = {p.pid for p in self._processes.values()
                            if p.ppid in removed and p.pid not in removed}
                if not children:
                    break
                removed.update(children)
            for pid in removed:
                self._processes.pop(pid, None)
            self._sshd_daemon_pids.difference_update(removed)
            del self._sessions[session_id]

    def snapshot(self) -> Snapshot:
        with self._lock:
            now = self._now()
            elapsed = number(now.timestamp() - self._boot_time, 'uptime')
            processes = tuple(self._processes[pid] for pid in sorted(self._processes))
            if any(not self._boot_time <= p.start_time <= now.timestamp() for p in processes):
                raise ValueError('process start outside machine lifetime')
            idle = number(elapsed * self._cpu_cores * self._idle_ratio, 'idle seconds')
            sessions = tuple(sorted(self._sessions.values(),
                                    key=lambda s: (tty_index(s.tty), s.login_time, s.session_id)))
            if any(not self._boot_time <= s.login_time <= s.last_activity_time <= now.timestamp()
                   for s in sessions):
                raise ValueError('session timestamp outside machine lifetime')
            active_users = len(sessions) if self._sessions_used else self._active_users
            snapshot = Snapshot(self.hostname, now, utc(self._boot_time), elapsed,
                                processes, idle, self._cpu_cores, active_users, self._load_average,
                                **self._identity, memory=self._memory_for(processes), sessions=sessions)
            return self._noise_engine.apply(snapshot) if self._noise_engine is not None else snapshot
