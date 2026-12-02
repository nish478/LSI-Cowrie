"""Authorized loopback SSH audit runner and sanitized A/B comparison.

The C1-C6 evaluator is the existing black-box SSHAuditor. This module never
imports the LSI state engine or renders expected outputs from internal state.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
import uuid

from .auditor import COMMANDS, CONTRACTS, ParamikoTransport, SSHAuditor
from .siem.storage import SIEMStore

CONTRACT_COMMANDS = {
    'C1': ('hostname', 'uname -a', 'cat /proc/version'),
    'C2': ('date -u', 'uptime', 'cat /proc/uptime'),
    'C3': ('free -m', 'cat /proc/meminfo'),
    'C4': ('date -u', 'cat /proc/uptime', 'ps aux', 'ps -ef'),
    'C5': ('uptime', 'who', 'w', 'ps aux', 'ps -ef', 'date -u'),
    'C6': ('date -u', 'cat /proc/uptime', 'cat /proc/meminfo', 'ps aux', 'who'),
}


def _now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def _loopback(host):
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class AuditTarget:
    category: str
    host: str
    port: int
    username: str
    known_hosts: str
    software_version: str
    password: str | None = field(default=None, repr=False)
    key_filename: str | None = field(default=None, repr=False)
    image_revision: str = 'unverified'

    def __post_init__(self):
        if self.category not in ('stock', 'lsi'):
            raise ValueError('category must be stock or lsi')
        if not _loopback(self.host):
            raise ValueError('audit target must be an explicitly configured loopback endpoint')
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError('invalid SSH port')
        if not self.username or not (self.password or self.key_filename):
            raise ValueError('explicit username and one authentication method are required')
        if bool(self.password) == bool(self.key_filename):
            raise ValueError('choose exactly one authentication method')
        if not self.known_hosts or not Path(self.known_hosts).is_file():
            raise ValueError('a verified known_hosts file is required')
        if self.key_filename and not Path(self.key_filename).is_file():
            raise ValueError('configured SSH key file is missing')
        if (not re.fullmatch(r'[A-Za-z0-9_.+/-]{1,80}', self.software_version) or
                self.software_version == 'unverified'):
            raise ValueError('record a safe, explicit target software version')
        if not re.fullmatch(r'[A-Za-z0-9_.:+/-]{1,100}', self.image_revision):
            raise ValueError('invalid image revision label')
        if any(re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', value)
               for value in (self.software_version, self.image_revision)):
            raise ValueError('version and revision labels must not contain IP addresses')

    @classmethod
    def from_environment(cls, category, host, port, known_hosts, software_version, image_revision='unverified'):
        prefix = 'LSI_AUDIT_' + category.upper() + '_'
        return cls(category, host, port, os.environ.get(prefix + 'USERNAME', ''),
                   known_hosts, software_version, password=os.environ.get(prefix + 'PASSWORD'),
                   key_filename=os.environ.get(prefix + 'KEY_FILE'), image_revision=image_revision)


def _safe_reason(value):
    if not isinstance(value, str) or not value or len(value) > 240 or any(ord(c) < 32 for c in value):
        return 'Auditor reason unavailable or withheld'
    if re.search(r'(?i)password|passwd|token|secret|credential|private.key', value):
        return 'Sensitive auditor reason withheld'
    # All normal reasons originate in auditor.py. Redact incidental addresses.
    value = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', '[address]', value)
    value = re.sub(r'(?i)\b(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}\b', '[address]', value)
    return value


def _observation(sample_index, command, record):
    stdout = record.get('stdout', '')
    stderr = record.get('stderr', '')
    error = record.get('error')
    return {'sample': sample_index, 'command': command,
            'stdout_sha256': hashlib.sha256(str(stdout).encode()).hexdigest(),
            'stderr_sha256': hashlib.sha256(str(stderr).encode()).hexdigest(),
            'exit_status': record.get('exit_status') if type(record.get('exit_status')) is int else None,
            'error': error if isinstance(error, str) and re.fullmatch(r'[A-Za-z_]{1,64}', error) else None}


def sanitize_audit(raw, target, *, audited_at, elapsed_seconds, measurement_status='observed'):
    """Keep verdict reasons and command fingerprints, never SSH output or endpoint secrets."""
    observations = {}
    for sample in raw.get('samples', []):
        index = sample.get('index')
        if type(index) is not int:
            continue
        observations[index] = {command: _observation(index, command, record)
                               for command, record in sample.get('commands', {}).items()
                               if command in COMMANDS and isinstance(record, dict)}
    contracts = {}
    for code in CONTRACTS:
        item = raw.get('contracts', {}).get(code, {})
        verdict = item.get('verdict') if item.get('verdict') in ('PASS', 'FAIL', 'INCONCLUSIVE') else 'INCONCLUSIVE'
        checks = []
        for check in item.get('checks', []):
            sample_ids = [check['sample']] if type(check.get('sample')) is int else sorted(observations)
            evidence = [observations[index][command] for index in sample_ids if index in observations
                        for command in CONTRACT_COMMANDS[code] if command in observations[index]]
            checks.append({'verdict': check.get('verdict') if check.get('verdict') in ('PASS', 'FAIL', 'INCONCLUSIVE') else 'INCONCLUSIVE',
                           'reason': _safe_reason(check.get('reason')),
                           'conflicting_observations': evidence if check.get('verdict') == 'FAIL' else [],
                           'observed_commands': [entry['command'] for entry in evidence]})
        contracts[code] = {'verdict': verdict, 'checks': checks}
    if not observations:
        for item in contracts.values():
            item['verdict'] = 'INCONCLUSIVE'
            item['checks'] = [{'verdict': 'INCONCLUSIVE', 'reason': 'No SSH observations',
                               'conflicting_observations': [], 'observed_commands': []}]
    verdicts = [item['verdict'] for item in contracts.values()]
    overall = ('FAIL' if 'FAIL' in verdicts else
               'INCONCLUSIVE' if 'INCONCLUSIVE' in verdicts else 'PASS')
    try:
        paramiko_version = importlib.metadata.version('paramiko')
    except importlib.metadata.PackageNotFoundError:
        paramiko_version = 'unavailable'
    return {'schema_version': 1, 'audited_at': audited_at, 'target_category': target.category,
            'endpoint_scope': 'loopback', 'endpoint_port': target.port,
            'measurement_status': measurement_status, 'software_version': target.software_version,
            'image_revision': target.image_revision, 'client_library': 'paramiko ' + paramiko_version,
            'overall': overall,
            'contracts': contracts, 'sample_count': len(raw.get('samples', [])),
            'elapsed_seconds': round(elapsed_seconds, 6), 'commands': list(COMMANDS),
            'scope': 'Observed SSH output consistency only; no fingerprinting-resistance claim'}


def _connection_failure(target, audited_at, error_type):
    reason = 'SSH connection unavailable (' + (error_type if re.fullmatch(r'[A-Za-z_]{1,64}', error_type) else 'Error') + ')'
    return {'schema_version': 1, 'audited_at': audited_at, 'target_category': target.category,
            'endpoint_scope': 'loopback', 'endpoint_port': target.port,
            'measurement_status': 'connection_failed', 'software_version': target.software_version,
            'image_revision': target.image_revision, 'client_library': 'paramiko unavailable or failed',
            'overall': 'INCONCLUSIVE', 'contracts': {code: {'verdict': 'INCONCLUSIVE',
             'checks': [{'verdict': 'INCONCLUSIVE', 'reason': reason,
                         'conflicting_observations': [], 'observed_commands': []}]} for code in CONTRACTS},
            'sample_count': 0, 'elapsed_seconds': 0.0, 'commands': list(COMMANDS),
            'scope': 'No SSH observations; audit could not run'}


def run_target(target, *, samples=2, interval=1.0, timeout=5.0, tolerance=2.0, auditor_factory=SSHAuditor):
    if type(samples) is not int or not 2 <= samples <= 3:
        raise ValueError('samples must be 2 or 3')
    if not all(math.isfinite(v) for v in (interval, timeout, tolerance)) or not 0.5 <= interval <= 30 or not 0 < timeout <= 10 or not 0 <= tolerance <= 5:
        raise ValueError('interval, timeout or tolerance outside safe bounds')
    start, clock = _now(), time.perf_counter()
    configuration = {'samples': samples, 'interval_seconds': interval,
                     'timeout_seconds': timeout, 'tolerance_seconds': tolerance}
    try:
        with auditor_factory(host=target.host, port=target.port, username=target.username,
                             password=target.password, key_filename=target.key_filename,
                             known_hosts=target.known_hosts, timeout=timeout,
                             tolerance_seconds=tolerance) as auditor:
            transport = getattr(auditor, 'transport', None)
            if isinstance(transport, ParamikoTransport):
                transport.connect(timeout)
            raw = auditor.run(samples=samples, interval=interval)
    except Exception as exc:
        report = _connection_failure(target, start, type(exc).__name__)
    else:
        report = sanitize_audit(raw, target, audited_at=start, elapsed_seconds=time.perf_counter() - clock,
                                measurement_status='observed' if auditor_factory is SSHAuditor else 'injected_test')
    report['configuration'] = configuration
    return report


def _counts(records):
    tally = Counter(item['verdict'] for report in records for item in report['contracts'].values())
    return {key: tally[key] for key in ('PASS', 'FAIL', 'INCONCLUSIVE')}


def run_comparison(stock, lsi, *, trials=1, samples=2, interval=1.0, timeout=5.0,
                   tolerance=2.0, auditor_factory=SSHAuditor):
    if stock.category != 'stock' or lsi.category != 'lsi' or type(trials) is not int or not 1 <= trials <= 3:
        raise ValueError('comparison requires stock and lsi targets and 1..3 trials')
    if stock.host == lsi.host and stock.port == lsi.port:
        raise ValueError('stock and lsi endpoints must be distinct')
    comparison_id = uuid.uuid4().hex
    runs = []
    for trial in range(1, trials + 1):
        order = (stock, lsi) if trial % 2 else (lsi, stock)
        for target in order:
            record = run_target(target, samples=samples, interval=interval, timeout=timeout,
                                tolerance=tolerance, auditor_factory=auditor_factory)
            record['comparison_id'] = comparison_id
            record['trial'] = trial
            record['configuration'] = {'samples': samples, 'interval_seconds': interval,
                                       'timeout_seconds': timeout, 'tolerance_seconds': tolerance}
            runs.append(record)
    experiment = ('injected_test' if auditor_factory is not SSHAuditor else
                  'actual_ssh_observed' if any(run['measurement_status'] == 'observed' for run in runs) else
                  'connection_failed')
    return {'schema_version': 1, 'experiment': experiment,
            'comparison_id': comparison_id, 'created_at': _now(), 'criteria': list(CONTRACTS),
            'runs': runs, 'counts': {category: _counts([run for run in runs if run['target_category'] == category])
                                    for category in ('stock', 'lsi')},
            'limitations': 'Results describe these local endpoints and samples only; no general fingerprinting claim'}


def store_audit(store, report):
    """Persist only the sanitized report; C1-C6 failures become quality alerts."""
    verdicts = {code: report['contracts'][code]['verdict'] for code in CONTRACTS}
    evidence = {code: [{'verdict': check['verdict'], 'reason': check['reason'],
                        'observed_commands': check['observed_commands'],
                        'conflicting_observations': check['conflicting_observations']}
                       for check in report['contracts'][code]['checks']] for code in CONTRACTS}
    digest = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
    return store.add_audit({'overall': report['overall'], 'contracts': verdicts}, digest,
                           synthetic=report['measurement_status'] == 'injected_test',
                           target_category=report['target_category'], audited_at=report['audited_at'],
                           software_version=report['software_version'], evidence=evidence,
                           configuration=report.get('configuration', {}),
                           measurement_status=report['measurement_status'],
                           comparison_id=report.get('comparison_id'), trial=report.get('trial'))


def write_report(path, report):
    path = Path(path).resolve()
    project_root = Path(__file__).resolve().parents[2]
    if path == project_root or project_root in path.parents:
        raise ValueError('write audit reports to a private runtime directory outside the repository')
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=path.parent,
                                         prefix='.lsi-audit-', delete=False) as stream:
            temporary = Path(stream.name)
            os.chmod(temporary, 0o600)
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read-only C1-C6 SSH auditor for authorized loopback lab endpoints')
    sub = parser.add_subparsers(dest='mode', required=True)
    single = sub.add_parser('single')
    single.add_argument('--category', choices=('stock', 'lsi'), required=True)
    single.add_argument('--host', required=True)
    single.add_argument('--port', type=int, required=True)
    single.add_argument('--version', required=True)
    single.add_argument('--revision', default='unverified')
    compare = sub.add_parser('compare')
    for category in ('stock', 'lsi'):
        compare.add_argument('--' + category + '-host', required=True)
        compare.add_argument('--' + category + '-port', type=int, required=True)
        compare.add_argument('--' + category + '-version', required=True)
        compare.add_argument('--' + category + '-revision', default='unverified')
    compare.add_argument('--trials', type=int, default=1)
    for command in (single, compare):
        command.add_argument('--known-hosts', required=True)
        command.add_argument('--samples', type=int, default=2)
        command.add_argument('--interval', type=float, default=1.0)
        command.add_argument('--timeout', type=float, default=5.0)
        command.add_argument('--tolerance', type=float, default=2.0)
        command.add_argument('--output', required=True)
        command.add_argument('--siem-db', help='optional existing local SIEM database')
    args = parser.parse_args(argv)
    try:
        if args.mode == 'single':
            target = AuditTarget.from_environment(args.category, args.host, args.port,
                                                  args.known_hosts, args.version, args.revision)
            report = run_target(target, samples=args.samples, interval=args.interval,
                                timeout=args.timeout, tolerance=args.tolerance)
            report['configuration'] = {'samples': args.samples, 'interval_seconds': args.interval,
                                       'timeout_seconds': args.timeout, 'tolerance_seconds': args.tolerance}
            reports = [report]
        else:
            stock = AuditTarget.from_environment('stock', args.stock_host, args.stock_port,
                args.known_hosts, args.stock_version, args.stock_revision)
            lsi = AuditTarget.from_environment('lsi', args.lsi_host, args.lsi_port,
                args.known_hosts, args.lsi_version, args.lsi_revision)
            report = run_comparison(stock, lsi, trials=args.trials, samples=args.samples,
                                    interval=args.interval, timeout=args.timeout, tolerance=args.tolerance)
            reports = report['runs']
        write_report(args.output, report)
        if args.siem_db:
            store = SIEMStore(args.siem_db)
            for item in reports:
                store_audit(store, item)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.mode == 'compare':
        print(json.dumps({'experiment': report['experiment'], 'counts': report['counts'],
                          'output': str(Path(args.output).resolve())}, indent=2))
    else:
        print(json.dumps({'category': report['target_category'], 'overall': report['overall'],
                          'measurement_status': report['measurement_status'],
                          'output': str(Path(args.output).resolve())}, indent=2))


if __name__ == '__main__':
    main()
