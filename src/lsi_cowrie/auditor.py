"""Independent C1-C6 auditor: only SSH command text and client-side timestamps.

No engine, adapter, persona or renderer imports are permitted here. PASS means
the observed outputs agree at their displayed precision, not proof of hidden
state or unobserved history. Missing data and sampling races are INCONCLUSIVE.
Memory checks use the project's locked total=used+free+buff/cache convention.
Paramiko is optional and imported only when a real connection is requested.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import re
import time
from typing import Protocol


COMMANDS = ('hostname', 'date -u', 'uptime', 'cat /proc/uptime', 'uname -a',
            'cat /proc/version', 'free -m', 'cat /proc/meminfo', 'ps aux', 'ps -ef', 'who', 'w')
CONTRACTS = {'C1': 'Identity', 'C2': 'Time', 'C3': 'Memory', 'C4': 'Processes',
             'C5': 'Sessions', 'C6': 'Sampling'}
MONTHS = {name: i + 1 for i, name in enumerate(
    ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'))}


@dataclass(frozen=True)
class CommandResult:
    stdout: str
    stderr: str = ''
    exit_status: int = 0


class SSHTransport(Protocol):
    def execute(self, command: str, *, timeout: float) -> CommandResult: ...


class ParamikoTransport:
    """Bounded SSH exec channels; drain stdout AND stderr before exit status.

    Server keys must already be trusted in system/explicit known_hosts. A client
    supplied by the caller stays caller-owned; internally created clients close
    with this transport. Exec channels may create transient server-side sessions;
    the auditor reports differing process/session observations as inconclusive.
    """
    def __init__(self, *, host=None, port=22, username=None, password=None,
                 key_filename=None, known_hosts=None, client=None, max_bytes=1048576):
        self.client = client
        self.owned = client is None
        self.connection = dict(hostname=host, port=port, username=username,
                               password=password, key_filename=key_filename)
        self.known_hosts = known_hosts
        self.max_bytes = max_bytes

    def connect(self, timeout):
        if self.client is not None:
            return
        if not self.connection['hostname']:
            raise ValueError('host is required for a real SSH connection')
        try:
            import paramiko
        except ImportError as exc:
            raise RuntimeError('Paramiko is not installed; supply an SSHTransport for offline tests') from exc
        client = paramiko.SSHClient()
        try:
            client.load_system_host_keys()
            if self.known_hosts:
                client.load_host_keys(self.known_hosts)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(**self.connection, timeout=timeout, banner_timeout=timeout,
                           auth_timeout=timeout, channel_timeout=timeout,
                           allow_agent=False, look_for_keys=False)
        except Exception:
            client.close()
            raise
        self.client = client

    def execute(self, command, *, timeout):
        self.connect(timeout)
        transport = self.client.get_transport()
        if transport is None or not transport.is_active():
            raise ConnectionError('SSH transport is not active')
        channel = transport.open_session(timeout=timeout)
        stdout, stderr = bytearray(), bytearray()
        deadline = time.monotonic() + timeout
        try:
            channel.settimeout(timeout)
            channel.exec_command(command)
            channel.shutdown_write()
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError('SSH command deadline exceeded')
                progressed = False
                if channel.recv_ready():
                    stdout.extend(channel.recv(32768))
                    progressed = True
                if channel.recv_stderr_ready():
                    stderr.extend(channel.recv_stderr(32768))
                    progressed = True
                if len(stdout) + len(stderr) > self.max_bytes:
                    raise ValueError('SSH command output limit exceeded')
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    return CommandResult(stdout.decode('utf-8', errors='replace'),
                                         stderr.decode('utf-8', errors='replace'), channel.recv_exit_status())
                if channel.closed and not progressed:
                    raise ConnectionError('SSH channel closed without exit status')
                if not progressed:
                    time.sleep(0.005)
        finally:
            channel.close()

    def close(self):
        if self.owned and self.client is not None:
            self.client.close()
            self.client = None


class EvidenceError(ValueError):
    """Evidence is absent, ambiguous, unsupported or malformed."""


class Contradiction(ValueError):
    """Successfully parsed observations contradict a locked contract."""


def require(condition, message):
    if not condition:
        raise Contradiction(message)


def integer(value):
    if re.fullmatch(r'-?\d+', value) is None:
        raise EvidenceError('expected an integer')
    result = int(value)
    require(result >= 0, 'negative numeric field')
    return result


def number(value):
    result = float(value)
    if not math.isfinite(result):
        raise EvidenceError('nonfinite numeric field')
    require(result >= 0, 'negative numeric field')
    return result


def parse_date(output):
    parts = output.strip().split()
    if len(parts) != 6 or parts[4] != 'UTC' or parts[1] not in MONTHS:
        raise EvidenceError('date -u must provide an English UTC timestamp')
    hours, minutes, seconds = map(int, parts[3].split(':'))
    return datetime(int(parts[5]), MONTHS[parts[1]], int(parts[2]), hours, minutes, seconds,
                    tzinfo=timezone.utc).timestamp()


def clock_seconds(value):
    hour, minute, second = map(int, value.split(':'))
    if not (0 <= hour < 24 and 0 <= minute < 60 and 0 <= second < 60):
        raise EvidenceError('invalid clock time')
    return hour * 3600 + minute * 60 + second


def parse_uptime(output):
    match = re.fullmatch(r'\s*(\d{2}:\d{2}:\d{2})\s+up\s+(.+?),\s+(\d+)\s+users?,\s+'
                         r'load average:\s*([^,]+),\s*([^,]+),\s*([^,]+)\s*', output)
    if not match:
        raise EvidenceError('unrecognized uptime format')
    duration = re.fullmatch(r'(?:(\d+) days?,\s*)?(?:(\d+):(\d{2})|(\d+) min)', match[2].strip())
    if not duration:
        raise EvidenceError('unrecognized uptime duration')
    days = int(duration[1] or 0)
    hours, minutes = int(duration[2] or 0), int(duration[3] or duration[4] or 0)
    if duration[3] and minutes >= 60:
        raise EvidenceError('invalid uptime minutes')
    return {'clock': clock_seconds(match[1]), 'duration': days * 86400 + hours * 3600 + minutes * 60,
            'users': int(match[3]), 'loads': [number(match[i]) for i in (4, 5, 6)]}


def parse_proc_uptime(output):
    values = output.split()
    if len(values) != 2:
        raise EvidenceError('/proc/uptime requires two fields')
    return tuple(number(value) for value in values)


def parse_meminfo(output):
    values = {}
    for line in output.splitlines():
        match = re.fullmatch(r'([A-Za-z][A-Za-z0-9_()]*):\s+(-?\d+)\s+kB\s*', line)
        if not match:
            # Real meminfo also contains unitless counters outside the required subset.
            if re.fullmatch(r'[A-Za-z][A-Za-z0-9_()]*:\s+\d+\s*', line):
                continue
            raise EvidenceError('unrecognized meminfo line')
        if match[1] in values:
            raise EvidenceError('duplicate meminfo key')
        values[match[1]] = integer(match[2])
    needed = ('MemTotal', 'MemFree', 'MemAvailable', 'Buffers', 'Cached', 'SReclaimable',
              'Shmem', 'SwapTotal', 'SwapFree')
    if any(key not in values for key in needed):
        raise EvidenceError('missing required meminfo keys')
    return values


def memory_values(info):
    cache = info['Buffers'] + info['Cached'] + info['SReclaimable']
    used = info['MemTotal'] - info['MemFree'] - cache
    require(info['MemTotal'] > 0 and used >= 0, 'RAM partition exceeds total')
    require(info['MemFree'] <= info['MemAvailable'] <= info['MemTotal'] - used,
            'MemAvailable outside free/reclaimable bounds')
    require(info['SwapFree'] <= info['SwapTotal'], 'SwapFree exceeds SwapTotal')
    if all(key in info for key in ('Slab', 'SReclaimable', 'SUnreclaim')):
        require(info['Slab'] == info['SReclaimable'] + info['SUnreclaim'], 'slab partition mismatch')
    return [info['MemTotal'], used, info['MemFree'], info['Shmem'], cache, info['MemAvailable']]


def parse_free(output):
    lines = output.splitlines()
    if len(lines) < 3 or lines[0].split() != ['total', 'used', 'free', 'shared', 'buff/cache', 'available']:
        raise EvidenceError('unrecognized free -m header')
    mem, swap = lines[1].split(), lines[2].split()
    if len(mem) != 7 or mem[0] != 'Mem:' or len(swap) != 4 or swap[0] != 'Swap:':
        raise EvidenceError('unrecognized free -m rows')
    return [integer(v) for v in mem[1:]], [integer(v) for v in swap[1:]]


def cpu_seconds(value):
    parts = value.split(':')
    if len(parts) not in (2, 3):
        raise EvidenceError('unrecognized CPU time')
    values = [integer(v) for v in parts]
    if values[-1] >= 60 or (len(values) == 3 and values[1] >= 60):
        raise EvidenceError('invalid CPU time')
    return sum(value * (60 ** i) for i, value in enumerate(reversed(values)))


def parse_ps(output, *, full=False):
    lines = output.splitlines()
    header = ['UID', 'PID', 'PPID', 'C', 'STIME', 'TTY', 'TIME', 'CMD'] if full else [
        'USER', 'PID', '%CPU', '%MEM', 'VSZ', 'RSS', 'TTY', 'STAT', 'START', 'TIME', 'COMMAND']
    if not lines or lines[0].split() != header:
        raise EvidenceError('unrecognized process header')
    result = {}
    for line in lines[1:]:
        row = line.split(maxsplit=len(header) - 1)
        if len(row) != len(header):
            raise EvidenceError('incomplete process row')
        pid = integer(row[1])
        require(pid > 0 and pid not in result, 'invalid or duplicate PID')
        entry = dict(user=row[0], start=row[4 if full else 8], tty=row[5 if full else 6],
                     cpu_time=cpu_seconds(row[6 if full else 9]), command=row[-1])
        if full:
            entry.update(ppid=integer(row[2]), cpu=integer(row[3]))
        else:
            entry.update(cpu=number(row[2]), mem=number(row[3]), vsz=integer(row[4]), rss=integer(row[5]))
        result[pid] = entry
    if not result:
        raise EvidenceError('empty process table')
    return result


def start_interval(label, now):
    """Display precision: a minute for HH:MM, a whole day for MmmDD."""
    current = datetime.fromtimestamp(now, timezone.utc)
    if re.fullmatch(r'\d{2}:\d{2}', label):
        hour, minute = map(int, label.split(':'))
        low = current.replace(hour=hour, minute=minute, second=0, microsecond=0).timestamp()
        return low, low + 60
    if re.fullmatch(r'[A-Z][a-z]{2}\d{2}', label) and label[:3] in MONTHS:
        for year in range(current.year, max(0, current.year - 5), -1):
            try:
                date = datetime(year, MONTHS[label[:3]], int(label[3:]), tzinfo=timezone.utc)
            except ValueError:
                continue
            if date.date() <= current.date():
                return date.timestamp(), (date + timedelta(days=1)).timestamp()
    raise EvidenceError('unsupported process/login date precision')


def parse_who(output):
    result = {}
    for line in output.splitlines():
        match = re.fullmatch(r'(\S+)\s+(\S+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2})\s+\(([^()]+)\)', line)
        if not match:
            raise EvidenceError('unrecognized who row')
        require(match[2] not in result, 'duplicate who terminal')
        login = datetime.fromisoformat(match[3]).replace(tzinfo=timezone.utc).timestamp()
        result[match[2]] = dict(user=match[1], host=match[4], login=login)
    return result


def parse_w(output):
    lines = output.splitlines()
    if len(lines) < 2 or lines[1].split() != ['USER', 'TTY', 'FROM', 'LOGIN@', 'IDLE', 'JCPU', 'PCPU', 'WHAT']:
        raise EvidenceError('unrecognized w header')
    rows = {}
    for line in lines[2:]:
        parts = line.split(maxsplit=7)
        if len(parts) != 8:
            raise EvidenceError('incomplete w row')
        require(parts[1] not in rows, 'duplicate w terminal')
        rows[parts[1]] = dict(user=parts[0], host=parts[2], login=parts[3], idle=parts[4], command=parts[7])
    return parse_uptime(lines[0]), rows


class SSHAuditor:
    def __init__(self, transport: SSHTransport | None = None, *, host=None, port=22,
                 username=None, password=None, key_filename=None, known_hosts=None,
                 client=None, timeout=5.0, tolerance_seconds=2.0,
                 monotonic=time.monotonic, sleep=time.sleep):
        if not math.isfinite(timeout) or timeout <= 0 or not math.isfinite(tolerance_seconds) or tolerance_seconds < 0:
            raise ValueError('timeout must be positive and tolerance nonnegative and finite')
        self.transport = transport if transport is not None else ParamikoTransport(
            host=host, port=port, username=username, password=password,
            key_filename=key_filename, known_hosts=known_hosts, client=client)
        self.timeout, self.tolerance = timeout, tolerance_seconds
        self.monotonic, self.sleep = monotonic, sleep
        self.endpoint = {'host': host, 'port': port, 'username': username}

    def close(self):
        if isinstance(self.transport, ParamikoTransport):
            self.transport.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _observe(self, command):
        started = self.monotonic()
        observation = {'started_at_utc': datetime.now(timezone.utc).isoformat(),
                       'started_monotonic': started, 'stdout': '', 'stderr': '', 'exit_status': None}
        try:
            result = self.transport.execute(command, timeout=self.timeout)
            if not isinstance(result, CommandResult):
                raise TypeError('transport must return CommandResult')
            if not isinstance(result.stdout, str) or not isinstance(result.stderr, str):
                raise TypeError('command output must be text')
            observation.update(asdict(result))
            if len(result.stdout) + len(result.stderr) > 1048576:
                observation.update(stdout=result.stdout[:524288], stderr=result.stderr[:524288], error='OutputLimit')
        except Exception as exc:
            # Do not copy exception messages, which can contain credentials.
            observation['error'] = type(exc).__name__
        observation['ended_monotonic'] = self.monotonic()
        observation['ended_at_utc'] = datetime.now(timezone.utc).isoformat()
        if observation['ended_monotonic'] - started > self.timeout:
            observation['error'] = 'TimeoutError'
        return observation

    def _outputs(self, sample, commands, *, timed=False):
        records = [sample['commands'][command] for command in commands]
        if any(record.get('error') or record['exit_status'] != 0 for record in records):
            raise EvidenceError('required command failed, timed out, or was unavailable')
        if timed and max(r['ended_monotonic'] for r in records) - min(r['started_monotonic'] for r in records) > self.tolerance:
            raise EvidenceError('command observation window exceeds sampling tolerance')
        return [record['stdout'] for record in records]

    def _c1(self, sample):
        host, uname, version = self._outputs(sample, ('hostname', 'uname -a', 'cat /proc/version'))
        host = host.strip()
        if not host or len(host.split()) != 1:
            raise EvidenceError('unrecognized hostname')
        system, node, release, rest = uname.strip().split(maxsplit=3)
        kernel_version, architecture, operating_system = rest.rsplit(maxsplit=2)
        match = re.match(r'Linux version (\S+)\s+', version)
        if not match:
            raise EvidenceError('unrecognized /proc/version')
        suffix = version[match.end():].strip()
        groups = 0
        while suffix.startswith('('):
            depth = 0
            for index, char in enumerate(suffix):
                depth += (char == '(') - (char == ')')
                if depth == 0:
                    suffix = suffix[index + 1:].strip()
                    groups += 1
                    break
            else:
                raise EvidenceError('unbalanced /proc/version attribution')
        if groups == 0:
            raise EvidenceError('missing /proc/version build attribution')
        require(system == 'Linux' and node == host, 'hostname/uname identity mismatch')
        require(match[1] == release, 'kernel release mismatch')
        require(suffix == kernel_version, 'kernel version string mismatch')
        return 'Hostname, kernel release and kernel version agree'

    def _c2(self, sample):
        date, uptime, proc = self._outputs(sample, ('date -u', 'uptime', 'cat /proc/uptime'), timed=True)
        epoch, up, (elapsed, idle) = parse_date(date), parse_uptime(uptime), parse_proc_uptime(proc)
        difference = (up['clock'] - epoch % 86400 + 43200) % 86400 - 43200
        require(abs(difference) <= self.tolerance, 'date/uptime clock skew exceeds tolerance')
        require(up['duration'] - self.tolerance <= elapsed < up['duration'] + 60 + self.tolerance,
                'uptime duration disagrees with /proc/uptime minute interval')
        return f'UTC clocks and elapsed time agree within {self.tolerance:g}s and display precision'

    def _c3(self, sample):
        free, proc = self._outputs(sample, ('free -m', 'cat /proc/meminfo'), timed=True)
        mem, swap = parse_free(free)
        info = parse_meminfo(proc)
        expected = memory_values(info)
        require(abs(mem[0] - mem[1] - mem[2] - mem[4]) <= 2, 'free -m RAM partition mismatch')
        require(mem[2] <= mem[5] <= mem[0] - mem[1] + 1, 'free -m available memory bounds violated')
        require(abs(swap[0] - swap[1] - swap[2]) <= 1, 'free -m swap partition mismatch')
        require(all(abs(actual - kib // 1024) <= 1 for actual, kib in zip(mem, expected)),
                'free -m and meminfo disagree beyond 1 MiB per field')
        swap_expected = [info['SwapTotal'], info['SwapTotal'] - info['SwapFree'], info['SwapFree']]
        require(all(abs(actual - kib // 1024) <= 1 for actual, kib in zip(swap, swap_expected)),
                'free -m and meminfo swap values disagree')
        return 'KiB partitions and MiB rounding bounds agree'

    def _c4(self, sample):
        date, proc, aux, ef = self._outputs(sample, ('date -u', 'cat /proc/uptime', 'ps aux', 'ps -ef'), timed=True)
        now = parse_date(date)
        boot = now - parse_proc_uptime(proc)[0]
        aux, ef = parse_ps(aux), parse_ps(ef, full=True)
        if aux.keys() != ef.keys():
            raise EvidenceError('PID sets changed between process observations')
        require(1 in ef and ef[1]['ppid'] == 0, 'PID 1/root hierarchy is invalid')
        intervals = {}
        for pid, process in ef.items():
            other = aux[pid]
            require(all(process[key] == other[key] for key in ('user', 'tty', 'command')),
                    f'PID {pid} identity differs across ps outputs')
            low, high = start_interval(process['start'], now)
            other_low, other_high = start_interval(other['start'], now)
            require(low < other_high and other_low < high, f'PID {pid} start labels disagree')
            require(high > boot - self.tolerance and low <= now + self.tolerance,
                    f'PID {pid} predates boot or starts in the future')
            require(pid != process['ppid'], f'PID {pid} is its own parent')
            intervals[pid] = (low, high)
        missing = False
        for pid, process in ef.items():
            parent = process['ppid']
            if parent and parent not in ef:
                missing = True
                continue
            if parent:
                require(intervals[parent][0] < intervals[pid][1] + self.tolerance,
                        f'PID {pid} starts before its parent')
            visited, current = set(), pid
            while current in ef:
                require(current not in visited, 'process parent cycle')
                visited.add(current)
                current = ef[current]['ppid']
        if missing:
            raise EvidenceError('parent absent; process exit/reparent race cannot be excluded')
        return 'Process identities, hierarchy and boot bounds agree at displayed precision'

    def _c5(self, sample):
        up, who, w, aux, ef, date = self._outputs(sample, ('uptime', 'who', 'w', 'ps aux', 'ps -ef', 'date -u'), timed=True)
        users, sessions, now = parse_uptime(up)['users'], parse_who(who), parse_date(date)
        w_up, w_rows = parse_w(w)
        aux, ef = parse_ps(aux), parse_ps(ef, full=True)
        if aux.keys() != ef.keys():
            raise EvidenceError('PID sets changed while observing sessions')
        require(users == w_up['users'] == len(sessions) == len(w_rows), 'session/user counts disagree')
        require(sessions.keys() == w_rows.keys(), 'who/w terminal sets disagree')
        for tty, session in sessions.items():
            row = w_rows[tty]
            require(session['user'] == row['user'] and session['host'] == row['host'], 'who/w session identity differs')
            low, high = start_interval(row['login'], now)
            require(low <= session['login'] < high, 'who/w login timestamps differ')
            require(session['login'] <= now + self.tolerance, 'session login is in the future')
        for table in (aux, ef):
            shells = [(p['user'], p['tty']) for p in table.values()
                      if p['tty'].startswith('pts/') and p['command'] in ('-bash', 'bash', '/bin/bash', '-sh', 'sh')]
            require(sorted(shells) == sorted((s['user'], tty) for tty, s in sessions.items()),
                    'interactive shells and reported sessions disagree')
        return 'who, w, uptime and interactive shell counts agree'

    def _c6(self, samples):
        if len(samples) < 2:
            raise EvidenceError('at least two samples are required')
        previous = None
        for sample in samples:
            date, proc, mem, aux, who = self._outputs(sample, ('date -u', 'cat /proc/uptime',
                                                              'cat /proc/meminfo', 'ps aux', 'who'), timed=True)
            info, processes = parse_meminfo(mem), parse_ps(aux)
            current = {'date': parse_date(date), 'uptime': parse_proc_uptime(proc)[0],
                       'info': info, 'memory': memory_values(info), 'rss': sum(p['rss'] for p in processes.values()),
                       'sessions': parse_who(who)}
            record = sample['commands']['cat /proc/uptime']
            current['observed'] = (record['started_monotonic'] + record['ended_monotonic']) / 2
            if previous is not None:
                local_delta = current['observed'] - previous['observed']
                if local_delta <= 0:
                    raise EvidenceError('no positive client-side sampling interval')
                delta = current['uptime'] - previous['uptime']
                require(delta >= -0.02, 'uptime moved backwards')
                require(abs(delta - local_delta) <= self.tolerance + 0.02, 'uptime progression differs from client elapsed time')
                require(abs((current['date'] - previous['date']) - delta) <= self.tolerance,
                        'wall clock and uptime evolve differently')
                if delta <= 0.01:
                    raise EvidenceError('sampling interval cannot establish positive uptime progression')
                require(current['info']['MemTotal'] == previous['info']['MemTotal']
                        and current['info']['SwapTotal'] == previous['info']['SwapTotal'],
                        'configured RAM/swap totals changed between samples')
                # RSS is observational evidence only: unobserved kernel activity can
                # also change used RAM, so unexplained changes are not proof of failure.
                used_delta = current['memory'][1] - previous['memory'][1]
                if abs(used_delta - (current['rss'] - previous['rss'])) > 1024:
                    raise EvidenceError('memory change not explained by observed RSS within 1024 KiB')
                for tty in current['sessions'].keys() & previous['sessions'].keys():
                    require(current['sessions'][tty]['login'] >= previous['sessions'][tty]['login'],
                            'terminal login time moved backwards')
            previous = current
        return 'Repeated clocks, memory totals, RSS changes and session timestamps evolve coherently'

    @staticmethod
    def _evaluate(function, evidence):
        try:
            return {'verdict': 'PASS', 'reason': function(evidence)}
        except Contradiction as exc:
            return {'verdict': 'FAIL', 'reason': str(exc)}
        except (EvidenceError, ValueError, KeyError, IndexError, OverflowError) as exc:
            return {'verdict': 'INCONCLUSIVE', 'reason': str(exc) or 'insufficient parseable evidence'}

    def run(self, *, samples=2, interval=1.0):
        if type(samples) is not int or samples < 1 or not math.isfinite(interval) or interval < 0:
            raise ValueError('samples must be positive and interval finite/nonnegative')
        observations = []
        for index in range(samples):
            if index:
                self.sleep(interval)
            observations.append({'index': index, 'commands': {cmd: self._observe(cmd) for cmd in COMMANDS}})
        contracts = {}
        for code in CONTRACTS:
            if code == 'C6':
                checks = [self._evaluate(self._c6, observations)]
            else:
                checks = [dict(sample=index, **self._evaluate(getattr(self, '_' + code.lower()), sample))
                          for index, sample in enumerate(observations)]
            verdict = 'FAIL' if any(c['verdict'] == 'FAIL' for c in checks) else (
                'INCONCLUSIVE' if any(c['verdict'] == 'INCONCLUSIVE' for c in checks) else 'PASS')
            contracts[code] = {'name': CONTRACTS[code], 'verdict': verdict, 'checks': checks}
        # Sampling cannot pass when a constituent sample contradicts identity,
        # time, memory, processes or sessions, or lacks sufficient evidence.
        prior = [contracts[code]['verdict'] for code in CONTRACTS if code != 'C6']
        if contracts['C6']['verdict'] != 'FAIL' and any(v != 'PASS' for v in prior):
            contracts['C6']['verdict'] = 'FAIL' if 'FAIL' in prior else 'INCONCLUSIVE'
            contracts['C6']['checks'].append({'verdict': contracts['C6']['verdict'],
                                             'reason': 'one or more constituent contracts did not pass'})
        statuses = [value['verdict'] for value in contracts.values()]
        overall = 'FAIL' if 'FAIL' in statuses else 'INCONCLUSIVE' if 'INCONCLUSIVE' in statuses else 'PASS'
        return {'schema_version': 1, 'endpoint': self.endpoint, 'overall': overall, 'contracts': contracts,
                'samples': observations, 'tolerances': {'sampling_seconds': self.tolerance,
                'uptime_display_seconds': 60, 'process_date_seconds': 86400,
                'ram_rounding_mib': 2, 'swap_rounding_mib': 1, 'cross_memory_field_mib': 1,
                'rss_transition_kib': 1024},
                'scope': 'Observed output consistency only; coarse timestamps cannot prove exact process ages.'}


def format_audit_report(report) -> str:
    lines = ['Contract  Name       Verdict', '--------  ---------  ------------']
    for code, item in report['contracts'].items():
        lines.append(f"{code:<8}  {item['name']:<9}  {item['verdict']}")
    lines.append(f"Overall: {report['overall']}")
    return '\n'.join(lines)


def audit_report_json(report) -> str:
    return json.dumps(report, indent=2, allow_nan=False)
