"""Opt-in, read-only Stock Cowrie snapshot worker for the separate SOC reader.

Only the Docker copy uses sudo. The existing hardened tar extraction and
atomic publication in soc_snapshot are reused without changing the LSI worker.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import time

from .soc_snapshot import SnapshotError, copy_snapshot

CONTAINER = 'cowrie-stock-remote'


def copy_stock_snapshot(destination, log_path, *, run=subprocess.run):
    if not log_path.startswith('/') or not log_path.endswith('/cowrie.json') or '..' in Path(log_path).parts:
        raise ValueError('supply the verified absolute Stock cowrie.json path')
    source = CONTAINER + ':' + log_path

    def stock_run(_command, **kwargs):
        return run(['sudo', '-n', 'docker', 'cp', source, '-'], **kwargs)

    try:
        return copy_snapshot(destination, run=stock_run)
    except SnapshotError as exc:
        if 'Cowrie JSON log unavailable' in str(exc):
            raise SnapshotError('Stock JSON log unavailable: verify cowrie-stock-remote and the exact log path with docker cp') from exc
        if 'Docker log copy timed out' in str(exc):
            raise SnapshotError('Stock Docker log copy timed out; check cowrie-stock-remote and Docker') from exc
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log-path', required=True, help='verified absolute path inside cowrie-stock-remote')
    parser.add_argument('--dest', required=True, help='private, writable Kali snapshot path')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args(argv)
    delay = 1
    while True:
        try:
            copy_stock_snapshot(args.dest, args.log_path)
            delay = 1
            if args.once:
                return 0
            time.sleep(1)
        except (SnapshotError, ValueError) as exc:
            # Existing SnapshotError messages are fixed codes or generic advice.
            print(f'Stock snapshot: {exc}; retrying in {delay}s', file=sys.stderr, flush=True)
            if args.once:
                return 1
            time.sleep(delay)
            delay = min(delay * 2, 15)


if __name__ == '__main__':
    raise SystemExit(main())
