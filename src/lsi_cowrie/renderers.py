"""Pure, locale-independent UTC renderers of a single atomic Snapshot."""
import math
from .state_engine import Snapshot, utc

MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
WEEKDAYS = ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
PS_HEADER = 'USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND'
PS_EF_HEADER = 'UID        PID  PPID  C STIME TTY          TIME CMD'
W_HEADER = 'USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT'


def _start_label(epoch: float, current_time: float) -> str:
    started = utc(epoch)
    if started.date() == utc(current_time).date() and 0 <= current_time - epoch < 86400:
        return f'{started:%H:%M}'
    return f'{MONTHS[started.month-1]}{started.day:02d}'


def _elapsed_label(seconds: int) -> str:
    if seconds < 60:
        return f'{seconds:.2f}s'
    minutes, remainder = divmod(seconds, 60)
    return f'{minutes:02d}:{remainder:02d}'


def date_u(s: Snapshot) -> str:
    now = utc(s.current_time)
    return f'{WEEKDAYS[now.weekday()]} {MONTHS[now.month-1]} {now.day:02d} {now:%H:%M:%S} UTC {now.year:04d}\n'


def proc_uptime(s: Snapshot) -> str:
    return f'{s.uptime_seconds:.2f} {s.idle_seconds:.2f}\n'


def uptime(s: Snapshot) -> str:
    days, rem = divmod(int(s.uptime_seconds), 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    duration = f'{hours:2d}:{minutes:02d}' if hours else f'{minutes} min'
    if days:
        duration = f"{days} {'day' if days == 1 else 'days'}, {duration}"
    users = 'user' if s.active_users == 1 else 'users'
    loads = ', '.join(f'{v:.2f}' for v in s.load_average)
    return f'{utc(s.current_time):%H:%M:%S} up {duration}, {s.active_users} {users}, load average: {loads}\n'


def ps_aux(s: Snapshot) -> str:
    rows = [PS_HEADER]
    for p in s.processes:
        start = _start_label(p.start_time, s.current_time)
        minutes, seconds = divmod(p.cpu_time_seconds, 60)
        mem_percent = 100 * (p.rss_kib / s.memory.total_kib)
        rows.append(f'{p.user:<8} {p.pid:5d} {p.cpu_percent:4.1f} {mem_percent:4.1f} '
                    f'{p.vsz_kib:6d} {p.rss_kib:5d} {p.tty:<8} {p.stat:<4} '
                    f'{start:>5} {minutes:3d}:{seconds:02d} {p.command}')
    return '\n'.join(rows) + '\n'


def ps_ef(s: Snapshot) -> str:
    rows = [PS_EF_HEADER]
    for p in sorted(s.processes, key=lambda process: process.pid):
        hours, remainder = divmod(p.cpu_time_seconds, 3600)
        minutes, seconds = divmod(remainder, 60)
        start = _start_label(p.start_time, s.current_time)
        rows.append(f'{p.user:<8} {p.pid:5d} {p.ppid:5d} {int(p.cpu_percent):2d} '
                    f'{start:>5} {p.tty:<8} {hours:02d}:{minutes:02d}:{seconds:02d} {p.command}')
    return '\n'.join(rows) + '\n'


def top_bn1(s: Snapshot) -> str:
    """Single virtual snapshot; CPU is a modeled lifetime estimate, not host telemetry."""
    total_cpu = max(1.0, s.uptime_seconds * s.cpu_cores)
    idle_percent = min(100.0, max(0.0, 100 * s.idle_seconds / total_cpu))
    running = sum('R' in process.stat for process in s.processes)
    header = [uptime(s).rstrip('\n'),
              f'Tasks: {len(s.processes)} total, {running} running, {len(s.processes)-running} sleeping',
              f'%Cpu(s): {100-idle_percent:.1f} us, 0.0 sy, {idle_percent:.1f} id',
              f'KiB Mem : {s.memory.total_kib} total, {s.memory.free_kib} free, '
              f'{s.memory.used_kib} used, {s.memory.buff_cache_kib} buff/cache',
              '  PID USER      %CPU %MEM    VSZ    RES S COMMAND']
    for process in s.processes:
        header.append(f'{process.pid:5d} {process.user:<8} {process.cpu_percent:4.1f} '
                      f'{100*process.rss_kib/s.memory.total_kib:4.1f} {process.vsz_kib:6d} '
                      f'{process.rss_kib:6d} {process.stat:<2} {process.command}')
    return '\n'.join(header) + '\n'


def who(s: Snapshot) -> str:
    return ''.join(f'{session.user:<8} {session.tty:<8} '
                   f'{utc(session.login_time):%Y-%m-%d %H:%M} ({session.remote_host})\n'
                   for session in s.sessions)


def w(s: Snapshot) -> str:
    processes = {p.pid: p for p in s.processes}
    rows = [uptime(s).rstrip('\n'), W_HEADER]
    for session in s.sessions:
        login = _start_label(session.login_time, s.current_time)
        idle = _elapsed_label(max(0, int(s.current_time - session.last_activity_time)))
        cpu = _elapsed_label(processes[session.shell_pid].cpu_time_seconds)
        rows.append(f'{session.user:<8} {session.tty:<8} {session.remote_host:<16} '
                    f'{login:>6} {idle:>6} {cpu:>6} {cpu:>6} {session.current_command}')
    return '\n'.join(rows) + '\n'


def hostname(s: Snapshot) -> str:
    return s.hostname + '\n'


def uname_a(s: Snapshot) -> str:
    return (f'Linux {s.hostname} {s.kernel_release} {s.kernel_version} '
            f'{s.architecture} {s.operating_system}\n')


def proc_version(s: Snapshot) -> str:
    # Synthetic build attribution, not a read of the host compiler or kernel.
    return (f'Linux version {s.kernel_release} (build@{s.hostname}) '
            f'(gcc ({s.distro}) 12.2.0, GNU ld (GNU Binutils) 2.40) {s.kernel_version}\n')


def free_m(s: Snapshot) -> str:
    """Render the requested C3 partition: used = total - free - buff/cache."""
    memory = s.memory
    columns = ('total', 'used', 'free', 'shared', 'buff/cache', 'available')
    mem = (memory.total_kib, memory.used_kib, memory.free_kib,
           memory.shared_kib, memory.buff_cache_kib, memory.available_kib)
    swap = (memory.swap_total_kib, memory.swap_used_kib, memory.swap_free_kib)
    return (' ' * 7 + ''.join(f'{name:>11}' for name in columns) + '\n'
            + f"{'Mem:':<7}" + ''.join(f'{value // 1024:11d}' for value in mem) + '\n'
            + f"{'Swap:':<7}" + ''.join(f'{value // 1024:11d}' for value in swap) + '\n')


def proc_meminfo(s: Snapshot) -> str:
    """Deterministic memory subpartitions; all values are KiB (Linux label kB).

    RSS is modeled as private anonymous pages. Shared/tmpfs is within Cached.
    Half of nonshared cache is active; the other half and buffers are inactive.
    One eighth of non-process used RAM is unreclaimable slab. The remainder is
    other kernel overhead. No swap cache, dirty pages, writeback, or file mappings
    are simulated in M2.1. These categories overlap only as documented by name.
    """
    memory = s.memory
    file_cache = memory.cached_kib - memory.shared_kib
    active_file = file_cache // 2
    sunreclaim = (memory.used_kib - memory.process_rss_kib) // 8
    values = {
        'MemTotal': memory.total_kib,
        'MemFree': memory.free_kib,
        'MemAvailable': memory.available_kib,
        'Buffers': memory.buffers_kib,
        'Cached': memory.cached_kib,
        'SwapCached': 0,
        'Active': memory.process_rss_kib + memory.shared_kib + active_file,
        'Inactive': file_cache - active_file + memory.buffers_kib,
        'SwapTotal': memory.swap_total_kib,
        'SwapFree': memory.swap_free_kib,
        'Dirty': 0,
        'Writeback': 0,
        'AnonPages': memory.process_rss_kib,
        'Mapped': 0,
        'Shmem': memory.shared_kib,
        'KReclaimable': memory.sreclaimable_kib,
        'Slab': memory.sreclaimable_kib + sunreclaim,
        'SReclaimable': memory.sreclaimable_kib,
        'SUnreclaim': sunreclaim,
    }
    return ''.join(f'{name + ":":<16}{value:8d} kB\n' for name, value in values.items())


def audit_time_process(s: Snapshot) -> dict[str, object]:
    invalid = [p.pid for p in s.processes if not s.boot_time <= p.start_time <= s.current_time]
    rows = ps_aux(s).splitlines()
    proc = proc_uptime(s).split()
    formats_ok = (rows[0] == PS_HEADER and all(len(row.split(maxsplit=10)) == 11 for row in rows[1:])
                  and len(proc) == 2 and all(math.isfinite(float(v)) for v in proc))
    return {
        'contract': 'C2/C4',
        'passed': not invalid and s.uptime_seconds >= 0 and s.idle_seconds >= 0
                  and math.isclose(s.current_time - s.boot_time, s.uptime_seconds, abs_tol=1e-6)
                  and formats_ok,
        'invalid_pids': invalid,
        'boot_at_utc': s.boot_at.isoformat(),
        'observed_at_utc': s.now.isoformat(),
    }
