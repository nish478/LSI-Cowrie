"""Private, operator-initiated SSH diagnostic evidence capture.

Uses SSH exec channels only. An interactive shell cannot provide a trustworthy
per-command exit status here, so servers without exec/status support fail closed.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from .auditor import COMMANDS, ParamikoTransport
from .comparison_report import MAX_IMPORT_BYTES, import_evidence

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _utc_now():
    return datetime.now(timezone.utc)


def _stamp(value):
    if value.tzinfo is None:
        raise ValueError('client clock must provide timezone-aware timestamps')
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def validate_endpoint(host, port, username, known_hosts):
    """Restrict capture to explicit private/loopback lab IPs and pinned keys."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError('supply an explicit numeric lab IP address') from exc
    lab_address = (address.is_loopback or
                   (address.version == 4 and any(address in network for network in
                    (ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'),
                     ipaddress.ip_network('192.168.0.0/16')))) or
                   (address.version == 6 and address in ipaddress.ip_network('fc00::/7')))
    if not lab_address:
        raise ValueError('target must be a private or loopback lab IP address')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid SSH port')
    if not username or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', username):
        raise ValueError('invalid SSH username')
    key_file = Path(known_hosts).expanduser()
    if not key_file.is_file():
        raise ValueError('verified known_hosts file is required')
    try:
        import paramiko
    except ImportError as exc:
        raise RuntimeError('Paramiko is required: install the project audit extra') from exc
    keys = paramiko.HostKeys()
    keys.load(str(key_file))
    name = host if port == 22 else f'[{host}]:{port}'
    if keys.lookup(name) is None:
        raise ValueError('known_hosts has no pinned key for this IP and port; verify its fingerprint first')
    return str(key_file)


def _private_destination(directory, target):
    location = Path(directory).expanduser().resolve()
    if location == PROJECT_ROOT or PROJECT_ROOT in location.parents:
        raise ValueError('evidence directory must be outside the Git repository')
    if location.exists() and (location.is_symlink() or not location.is_dir()):
        raise ValueError('evidence destination must be a private directory')
    location.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != 'nt' and location.stat().st_mode & 0o077:
        raise ValueError('evidence directory must be accessible only to its owner (chmod 700)')
    destination = location / f'private-{target}.json'
    if destination.exists():
        raise FileExistsError('evidence file already exists; move it privately before a new capture')
    return destination


def capture(target, transport, *, samples=2, interval=15.0, timeout=5.0,
            software_version='unverified', clock=_utc_now, monotonic=time.monotonic,
            sleep=time.sleep, forbidden_secrets=()):
    """Return only real command results; abort if any exit status is absent."""
    if target not in ('stock', 'lsi') or type(samples) is not int or not 2 <= samples <= 3:
        raise ValueError('target must be stock/lsi and samples must be 2 or 3')
    if not 1 <= interval <= 120 or not 0 < timeout <= 10:
        raise ValueError('interval or timeout outside supported bounds')
    if not re.fullmatch(r'[A-Za-z0-9_.+/-]{1,80}', software_version):
        raise ValueError('software version must be a safe label')
    if re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', software_version):
        raise ValueError('software version must not contain an IP address')
    bundle = {'schema_version': 1, 'provenance': 'observed_ssh', 'target': target,
              'captured_at': _stamp(clock()), 'software_version': software_version,
              'samples': []}
    for index in range(samples):
        sample_start = monotonic()
        records = {}
        for command in COMMANDS:
            start = clock()
            result = transport.execute(command, timeout=timeout)
            end = clock()
            if any(secret and (secret in result.stdout or secret in result.stderr)
                   for secret in forbidden_secrets):
                raise ValueError('authentication secret appeared in diagnostic output; capture aborted')
            if (not isinstance(result.stdout, str) or not isinstance(result.stderr, str)
                    or len(result.stdout) > 16384 or len(result.stderr) > 1024
                    or type(result.exit_status) is not int or not 0 <= result.exit_status <= 255):
                raise ValueError(f'{command}: output limit exceeded or SSH exit status unavailable')
            if (end - start).total_seconds() > 10 or end < start:
                raise ValueError(f'{command}: command exceeded schema time limit or client clock moved backward')
            records[command] = {'stdout': result.stdout, 'stderr': result.stderr,
                                'exit_status': result.exit_status,
                                'started_at_utc': _stamp(start), 'ended_at_utc': _stamp(end)}
        bundle['samples'].append({'index': index, 'commands': records})
        if index + 1 < samples:
            sleep(max(0.0, interval - (monotonic() - sample_start)))
    payload = json.dumps(bundle, ensure_ascii=False, indent=2).encode('utf-8') + b'\n'
    if len(payload) > MAX_IMPORT_BYTES:
        raise ValueError('evidence exceeds the comparison importer 1 MiB limit')
    import_evidence(payload, expected_target=target)
    return payload


def save_private(payload, directory, target):
    destination = _private_destination(directory, target)
    import_evidence(payload, expected_target=target)
    temporary = None
    published = False
    try:
        fd, temporary = tempfile.mkstemp(prefix='.capture-', dir=destination.parent)
        if os.name != 'nt':
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Same-directory hard link publishes the complete file atomically and
        # fails if an existing capture would otherwise be overwritten.
        os.link(temporary, destination)
        published = True
        return destination
    except Exception:
        if published:
            destination.unlink(missing_ok=True)
        raise
    finally:
        if temporary:
            Path(temporary).unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=('stock', 'lsi'), required=True)
    parser.add_argument('--host', required=True, help='explicit private/loopback lab IP')
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--username', required=True)
    parser.add_argument('--known-hosts', required=True, help='preverified SSH host keys')
    parser.add_argument('--output-dir', required=True, help='private directory outside Git')
    parser.add_argument('--software-version', default='unverified')
    parser.add_argument('--samples', type=int, default=2)
    parser.add_argument('--interval', type=float, default=15.0)
    parser.add_argument('--timeout', type=float, default=5.0)
    parser.add_argument('--authorized-lab-target', action='store_true',
                        help='confirm operator approval for this specific lab endpoint')
    args = parser.parse_args(argv)
    transport = None
    try:
        if not args.authorized_lab_target:
            raise ValueError('explicit --authorized-lab-target confirmation is required')
        keys = validate_endpoint(args.host, args.port, args.username, args.known_hosts)
        _private_destination(args.output_dir, args.target)
        password = getpass.getpass('SSH password (not saved): ')
        if not password:
            raise ValueError('SSH password is required')
        transport = ParamikoTransport(host=args.host, port=args.port, username=args.username,
                                      password=password, known_hosts=keys, max_bytes=20000)
        transport.connect(args.timeout)
        payload = capture(args.target, transport, samples=args.samples, interval=args.interval,
                          timeout=args.timeout, software_version=args.software_version,
                          forbidden_secrets=(password,))
        destination = save_private(payload, args.output_dir, args.target)
        print(f'Capture saved privately: {destination.name} ({len(payload)} bytes, {args.samples} samples)')
        return 0
    except Exception as exc:
        # Third-party exception messages may include endpoint or auth details.
        print(f'Capture failed ({type(exc).__name__}). Check the approved endpoint, verified host key, SSH exec/status support, output limits and private directory. No complete evidence file was saved.', file=sys.stderr)
        return 1
    finally:
        if transport is not None:
            transport.close()


if __name__ == '__main__':
    raise SystemExit(main())
