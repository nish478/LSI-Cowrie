"""Reproducible offline comparisons; measurements are local, not SSH benchmarks."""
from collections import Counter
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import shlex
import time
import tracemalloc

from .adapter import CowrieAdapter, UnsupportedCommand
from .auditor import COMMANDS, CONTRACTS, CommandResult, SSHAuditor
from .baseline_b import BaselineA, BaselineB
from .persona import load_persona
from .state_engine import VirtualMachine


class AdapterSSHSimulation:
    """Command-only boundary shared by the M4 tests and M5 harness."""
    def __init__(self, adapter, session_id):
        self.adapter, self.session_id = adapter, session_id

    def execute(self, command, *, timeout):
        args = shlex.split(command)
        try:
            if len(args) == 2 and args[0] == 'cat':
                output = self.adapter.read_proc(args[1], session_id=self.session_id)
            else:
                output = self.adapter.dispatch(args[0], args[1:], session_id=self.session_id)
            return CommandResult(output)
        except (UnsupportedCommand, FileNotFoundError) as exc:
            return CommandResult('', str(exc), 127)


class SharedStateSystem:
    def __init__(self):
        self.clock = 100.
        persona = load_persona(Path(__file__).resolve().parents[2] / 'config' / 'persona.json')
        anchor = datetime(2026, 11, 28, 14, 22, tzinfo=timezone.utc).timestamp()
        self.machine = VirtualMachine.from_persona(persona, wall_now=anchor,
                                                   monotonic_fn=lambda: self.clock)
        self.transport = AdapterSSHSimulation(CowrieAdapter(self.machine), 'audit')

    def advance(self, seconds):
        self.clock += seconds

    def open_session(self, session_id, **kwargs):
        self.machine.open_session(session_id, **kwargs)

    def close_session(self, session_id):
        self.machine.close_session(session_id)

    def execute(self, command, *, timeout):
        return self.transport.execute(command, timeout=timeout)


class MeasuredTransport:
    def __init__(self, upstream, *, memory=False):
        self.upstream, self.memory = upstream, memory
        self.records = []

    def execute(self, command, *, timeout):
        if self.memory:
            tracemalloc.reset_peak()
            before, _ = tracemalloc.get_traced_memory()
        started, cpu = time.perf_counter_ns(), time.process_time_ns()
        try:
            return self.upstream.execute(command, timeout=timeout)
        finally:
            elapsed = time.perf_counter_ns() - started
            cpu_elapsed = time.process_time_ns() - cpu
            record = dict(command=command, latency_us=elapsed / 1000, cpu_us=cpu_elapsed / 1000)
            if self.memory:
                current, peak = tracemalloc.get_traced_memory()
                record.update(peak_increment_bytes=max(0, peak - before), retained_delta_bytes=current - before)
            self.records.append(record)


def _scenario(factory, *, interval, memory=False):
    system = factory()
    transport = MeasuredTransport(system, memory=memory)
    clock = [0.]
    active = []
    events = []

    def open_session(name, host):
        system.open_session(name, remote_host=host)
        active.append(name)
        events.append(dict(at=clock[0], action='open', session=name))

    def advance(seconds):
        clock[0] += seconds
        system.advance(seconds)
        if len(active) == 1:
            open_session('second', '192.168.56.102')
        else:
            system.close_session('second')
            active.remove('second')
            events.append(dict(at=clock[0], action='close', session='second'))

    try:
        open_session('audit', '192.168.56.101')
        audit = SSHAuditor(transport, monotonic=lambda: clock[0], sleep=advance).run(samples=3, interval=interval)
    finally:
        for name in reversed(active):
            system.close_session(name)
            events.append(dict(at=clock[0], action='close', session=name))
    return audit, transport.records, events


def comparison_regressions(systems, budgets):
    """Explicit absolute budgets, plus observed per-command C/B latency ratios."""
    regressions = []
    c = systems['C']
    for metric, limit in budgets.items():
        if c['metrics'][metric] > limit:
            regressions.append(dict(kind='performance', metric=metric,
                                    observed=c['metrics'][metric], limit=limit))
    for run_index, audit in enumerate(c['audits']):
        for code, item in audit['contracts'].items():
            if item['verdict'] != 'PASS':
                regressions.append(dict(kind='consistency', run=run_index, contract=code,
                                        verdict=item['verdict']))
    if c['memory_replay_audit']['overall'] != 'PASS':
        regressions.append(dict(kind='memory_replay_consistency',
                                verdict=c['memory_replay_audit']['overall']))
    return regressions


def run_comparison(*, trials=3, interval=15., factories=None, budgets=None):
    """Three samples per trial with sessions 1 -> 2 -> 1, fresh systems per trial.

    Audit timing is a controlled logical clock. Actual handler latency/CPU use
    independent host clocks. A separate fresh replay measures Python traced peak
    incremental bytes per request, not RSS or total allocation counts. Baseline
    ordering rotates each trial. No timing subtraction, clipping or dropped runs.
    """
    if type(trials) is not int or trials < 1 or not math.isfinite(interval) or interval <= 2:
        raise ValueError('trials must be positive; interval must exceed the 2s audit tolerance')
    factories = dict(factories) if factories is not None else dict(A=BaselineA, B=BaselineB, C=SharedStateSystem)
    if set(factories) != {'A', 'B', 'C'}:
        raise ValueError('factories must provide A, B and C')
    budgets = dict(budgets) if budgets is not None else dict(mean_latency_us=10000., mean_cpu_us=10000.,
                                                           max_peak_increment_bytes=1048576)
    if set(budgets) != {'mean_latency_us', 'mean_cpu_us', 'max_peak_increment_bytes'} or any(
            not math.isfinite(v) or v < 0 for v in budgets.values()):
        raise ValueError('provide finite nonnegative latency, CPU and traced memory budgets')
    if tracemalloc.is_tracing():
        raise RuntimeError('comparison requires exclusive tracemalloc ownership; existing tracing is untouched')
    systems = {key: dict(audits=[], commands=[], memory_commands=[], events=[]) for key in factories}
    orders = []
    for trial in range(trials):
        order = list('ABC'[trial % 3:] + 'ABC'[:trial % 3])
        orders.append(order)
        for key in order:
            audit, records, events = _scenario(factories[key], interval=interval)
            systems[key]['audits'].append(audit)
            systems[key]['commands'].extend(records)
            systems[key]['events'].append(events)
    tracemalloc.start()
    try:
        for key in systems:
            audit, records, events = _scenario(factories[key], interval=interval, memory=True)
            systems[key]['memory_commands'] = records
            systems[key]['memory_replay_audit'] = audit
    finally:
        tracemalloc.stop()
    for key, result in systems.items():
        counts = Counter(item['verdict'] for audit in result['audits'] for item in audit['contracts'].values())
        checks = Counter(check['verdict'] for audit in result['audits']
                         for item in audit['contracts'].values() for check in item['checks'])
        n = trials * len(CONTRACTS)
        result['contract_tallies'] = {v: counts[v] for v in ('PASS', 'FAIL', 'INCONCLUSIVE')}
        result['check_tallies'] = {v: checks[v] for v in ('PASS', 'FAIL', 'INCONCLUSIVE')}
        result['pass_rate'] = counts['PASS'] / n
        result['contradiction_rate'] = counts['FAIL'] / n
        commands, mem = result['commands'], result['memory_commands']
        result['metrics'] = dict(mean_latency_us=sum(r['latency_us'] for r in commands) / len(commands),
                               mean_cpu_us=sum(r['cpu_us'] for r in commands) / len(commands),
                               max_peak_increment_bytes=max(r['peak_increment_bytes'] for r in mem),
                               mean_peak_increment_bytes=sum(r['peak_increment_bytes'] for r in mem) / len(mem))
        result['per_command_latency_us'] = {command: sum(r['latency_us'] for r in commands if r['command'] == command)
                                           / (trials * 3) for command in COMMANDS}
    regressions = comparison_regressions(systems, budgets)
    fewer = systems['C']['contract_tallies']['FAIL'] < systems['B']['contract_tallies']['FAIL']
    replay_pass = systems['C']['memory_replay_audit']['overall'] == 'PASS'
    return dict(schema_version=1, systems=systems, trials=trials, samples_per_trial=3, interval_seconds=interval,
                execution_orders=orders, budgets=budgets, regressions=regressions, regression_count=len(regressions),
                c_fewer_failures_than_b=fewer, hypothesis_supported=fewer and not regressions and replay_pass,
                latency_ratio_c_to_b={cmd: (systems['C']['per_command_latency_us'][cmd] /
                    systems['B']['per_command_latency_us'][cmd] if systems['B']['per_command_latency_us'][cmd] else None)
                    for cmd in COMMANDS},
                methodology='Synthetic offline A/B fixtures, not stock Cowrie or network performance. '
                    'Same commands and 1->2->1 session schedule. Fixed initial C transcript seeds A/B. '
                    'B explicitly injects decoupled update faults. Logical time advances only between samples. '
                    'Untraced handler wall/CPU timings; separate traced replay peak increments (not RSS or allocation counts). '
                    'Instrumentation overhead is included; startup, network and whole-process memory are excluded. '
                    'Budgets are configurable smoke-test limits, not production SLOs. '
                    'C6 can inherit constituent failures; check counts are not independent fault counts.')


def comparison_report_json(report):
    return json.dumps(report, indent=2, allow_nan=False)


def format_comparison_report(report):
    lines = ['Offline synthetic A/B/C comparison (no network connection)',
             'A: frozen mock; B: decoupled synthetic; C: shared-state LSI-Cowrie',
             f"Trials: {report['trials']}; samples/trial: 3; interval: {report['interval_seconds']:g}s; sessions: 1 -> 2 -> 1",
             'System  PASS FAIL INC  Pass%  Mean us  CPU us  Peak bytes']
    for key, result in report['systems'].items():
        t, m = result['contract_tallies'], result['metrics']
        lines.append(f"{key:<6} {t['PASS']:5} {t['FAIL']:4} {t['INCONCLUSIVE']:3}  {100*result['pass_rate']:5.1f}"
                     f"  {m['mean_latency_us']:7.2f} {m['mean_cpu_us']:7.2f} {m['max_peak_increment_bytes']:11}")
    lines.append('Contract   A             B             C')
    for code in CONTRACTS:
        verdicts = []
        for key in 'ABC':
            values = {a['contracts'][code]['verdict'] for a in report['systems'][key]['audits']}
            verdicts.append('/'.join(sorted(values)))
        lines.append(f'{code:<10} ' + ' '.join(f'{v:<13}' for v in verdicts))
    lines += [f"C regression count: {report['regression_count']}",
              f"C fails fewer contracts than B: {report['c_fewer_failures_than_b']}",
              f"Hypothesis supported in this synthetic scenario: {report['hypothesis_supported']}",
              'Budgets: ' + json.dumps(report['budgets'], sort_keys=True), report['methodology']]
    return '\n'.join(lines)
