"""Copy only the development Cowrie JSON log through sudo docker cp.

The privileged operation writes a tar archive to stdout. Python extracts the
single expected regular file into a user-owned private directory; no Python
SOC reader or dashboard code runs as root and no Docker socket is mounted.
"""
from __future__ import annotations

import argparse
from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time


SOURCE = 'lsi-cowrie-demo:/home/cowrie/demo/var/log/cowrie/cowrie.json'
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024


class SnapshotError(RuntimeError):
    pass


def copy_snapshot(destination, *, run=subprocess.run):
    """One read-only Docker copy; publish a complete user-owned file atomically."""
    destination = Path(destination)
    try:
        result = run(['sudo', '-n', 'docker', 'cp', SOURCE, '-'],
                     capture_output=True, timeout=15, check=False)
    except FileNotFoundError as exc:
        raise SnapshotError('sudo or docker is missing on Kali') from exc
    except subprocess.TimeoutExpired as exc:
        raise SnapshotError('Docker log copy timed out; check lsi-cowrie-demo and Docker') from exc
    if result.returncode:
        error = result.stderr.decode('utf-8', 'replace').lower()
        if 'password' in error or 'permission denied' in error or 'not permitted' in error:
            raise SnapshotError('Docker access denied: run sudo -v in this Kali terminal, then retry')
        if 'no such' in error or 'not found' in error:
            raise SnapshotError('Cowrie JSON log unavailable: check lsi-cowrie-demo and the configured log path')
        raise SnapshotError(f'Docker copy failed (exit {result.returncode}); inspect sudo docker ps and container logs')
    if len(result.stdout) > MAX_ARCHIVE_BYTES:
        raise SnapshotError('Cowrie log snapshot exceeds 64 MiB; rotate the development log before monitoring')
    try:
        with tarfile.open(fileobj=BytesIO(result.stdout), mode='r:*') as archive:
            members = [member for member in archive.getmembers()
                       if member.isfile() and Path(member.name).name == 'cowrie.json']
            if len(members) != 1:
                raise SnapshotError('Docker copy archive did not contain one cowrie.json file')
            source = archive.extractfile(members[0])
            if source is None:
                raise SnapshotError('Docker copy archive could not be read')
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=destination.parent, prefix='.cowrie-snapshot-',
                                             delete=False) as temporary:
                temp_path = Path(temporary.name)
                try:
                    os.chmod(temp_path, 0o600)
                    while chunk := source.read(65536):
                        temporary.write(chunk)
                except BaseException:
                    temp_path.unlink(missing_ok=True)
                    raise
            os.replace(temp_path, destination)
    except (tarfile.TarError, OSError) as exc:
        raise SnapshotError('Docker returned an unreadable Cowrie log archive') from exc
    return destination


def monitor(destination, *, copy=copy_snapshot, sleep=time.sleep, output=sys.stderr):
    """Retry with bounded backoff; report failure and recovery transitions."""
    delay = 1
    failed = False
    while True:
        try:
            copy(destination)
        except SnapshotError as exc:
            print(f'SOC snapshot: {exc}; retrying in {delay}s', file=output, flush=True)
            failed = True
            sleep(delay)
            delay = min(delay * 2, 15)
        else:
            if failed:
                print('SOC snapshot: Docker log copy recovered', file=output, flush=True)
            failed = False
            delay = 1
            sleep(1)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Unprivileged SOC snapshot worker')
    parser.add_argument('--dest', required=True)
    args = parser.parse_args(argv)
    monitor(args.dest)


if __name__ == '__main__':
    main()
