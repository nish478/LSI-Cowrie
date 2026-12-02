"""Offline, labeled B/C controls; live stock A must be measured over SSH."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import time
import tracemalloc

from .adapter import CowrieAdapter
from .auditor import SSHAuditor
from .decoy_noise import LivingDecoyNoise
from .evaluation import AdapterSSHSimulation
from .persona import Persona, load_persona
from .state_engine import VirtualMachine


def run_offline_noise_comparison(persona: Persona, *, seed=0, mode='medium', samples=2):
    if not isinstance(persona, Persona):
        raise TypeError('persona must be validated')
    if mode == 'off':
        raise ValueError('enabled comparison mode must not be off')
    if not 2 <= samples <= 3:
        raise ValueError('samples must be 2 or 3')
    anchor = datetime(2026, 12, 2, tzinfo=timezone.utc).timestamp()
    results = [{'system': 'A', 'configuration': 'stock Cowrie', 'measurement': 'NOT_MEASURED',
                'reason': 'Requires an authorized live SSH endpoint'}]
    for label, level in (('B', 'off'), ('C', mode)):
        tick = [0.0]
        machine = VirtualMachine.from_persona(persona, wall_now=anchor, monotonic_fn=lambda: tick[0])
        engine = LivingDecoyNoise(level, seed=seed)
        machine.set_noise_engine(engine)
        machine.open_session('offline-research')
        adapter = CowrieAdapter(machine)
        transport = AdapterSSHSimulation(adapter, 'offline-research')
        durations = []

        class TimingTransport:
            def execute(self, command, *, timeout):
                start = time.perf_counter_ns()
                result = transport.execute(command, timeout=timeout)
                durations.append((time.perf_counter_ns() - start) / 1000)
                return result

        def advance(seconds):
            tick[0] += seconds

        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            report = SSHAuditor(TimingTransport(), monotonic=lambda: tick[0],
                                sleep=advance).run(samples=samples, interval=15)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        snapshot = machine.snapshot()
        timeline = engine.timeline(snapshot)
        verdicts = {code: value['verdict'] for code, value in report['contracts'].items()}
        results.append({'system': label, 'configuration': f'LSI-Cowrie noise={level}',
                        'measurement': 'OFFLINE_SYNTHETIC', 'contracts': verdicts,
                        'pass': sum(value == 'PASS' for value in verdicts.values()),
                        'fail': sum(value == 'FAIL' for value in verdicts.values()),
                        'inconclusive': sum(value == 'INCONCLUSIVE' for value in verdicts.values()),
                        'mean_command_latency_us': round(sum(durations) / len(durations), 2),
                        'peak_python_bytes': peak,
                        'active_virtual_workloads': len(engine.report(snapshot)['active_workloads']),
                        'recent_lifecycle_events': len(timeline),
                        'lifecycle_categories': sorted({item['workload_category'] for item in timeline}),
                        'siem_false_positive_effect': 'NOT_MEASURED; LDNE events are excluded from SIEM ingestion'})
    return {'synthetic': True, 'schema_version': 1, 'seed': seed,
            'persona_id': persona.persona_id, 'samples_per_system': samples,
            'methods': 'Same C1-C6 auditor criteria; B/C use in-memory command simulation, A pending live SSH',
            'results': results}


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Offline labeled LDNE research control')
    parser.add_argument('--persona', default=str(Path(__file__).resolve().parents[2] / 'config' / 'persona.json'))
    parser.add_argument('--seed', type=int, default=7)
    parser.add_argument('--mode', choices=('low', 'medium', 'high'), default='medium')
    parser.add_argument('--output', help='optional JSON report for LSI_SIEM_BENCHMARK')
    args = parser.parse_args(argv)
    report = run_offline_noise_comparison(load_persona(args.persona), seed=args.seed, mode=args.mode)
    if args.output:
        from .decoy_noise import write_report
        write_report(args.output, report)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
