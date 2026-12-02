"""Offline synthetic benchmark; never opens an SSH connection."""
from __future__ import annotations

import argparse
import json
from time import perf_counter

from .parallel_analyzer import ParallelEventAnalyzer


def synthetic_events(size, seed=7):
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError('size must be nonnegative')
    # Fixed arithmetic sequence gives reproducible data without credentials.
    return [{'eventid': 'cowrie.login.failed' if i % 7 else 'cowrie.login.success',
             'timestamp': f'2026-01-01T00:{(i // 60) % 60:02d}:{i % 60:02d}Z',
             'session': f's-{i}', 'src_ip': f'192.0.2.{1 + (i * 17 + seed) % 32}'}
            for i in range(size)]


def run_benchmark(size=10000, worker_counts=(1, 2, 4), chunk_size=256, seed=7):
    if not worker_counts:
        raise ValueError('at least one worker count is required')
    if 1 not in worker_counts:
        worker_counts = (1, *worker_counts)
    events = synthetic_events(size, seed)
    results, reference = [], None
    for workers in worker_counts:
        with ParallelEventAnalyzer(workers, chunk_size) as analyzer:
            started = perf_counter()
            normalized, details = analyzer.analyze(events)
            duration = perf_counter() - started
        if reference is None:
            reference = normalized
            equal = True
            baseline = duration
        else:
            equal = normalized == reference
            baseline = results[0]['seconds']
        results.append({'workers_requested': workers, 'workers_used': details['workers'],
                        'mode': details['mode'], 'seconds': duration,
                        'events_per_second': size / duration if duration else None,
                        'speedup': baseline / duration if duration else None,
                        'equivalent': equal})
    return {'synthetic': True, 'dataset_size': size, 'seed': seed, 'chunk_size': chunk_size,
            'results': results}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline synthetic authentication event benchmark')
    parser.add_argument('--size', type=int, default=10000)
    parser.add_argument('--chunk-size', type=int, default=256)
    parser.add_argument('--workers', type=int, nargs='+', default=[1, 2, 4])
    parser.add_argument('--output', help='optional separate synthetic benchmark JSON path')
    args = parser.parse_args(argv)
    report = run_benchmark(args.size, tuple(args.workers), args.chunk_size)
    rendered = json.dumps(report, indent=2)
    if args.output:
        from pathlib import Path
        Path(args.output).write_text(rendered + '\n', encoding='utf-8')
    print(rendered)
    if not all(row['equivalent'] for row in report['results']):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
