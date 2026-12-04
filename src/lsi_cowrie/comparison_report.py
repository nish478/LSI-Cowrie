"""Read-only, evidence-led Stock Cowrie versus LSI-Cowrie comparison."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import re

from .auditor import (COMMANDS, CONTRACTS, SSHAuditor, parse_free, parse_meminfo,
                      parse_proc_uptime, parse_ps, parse_uptime, parse_who)
from .audit_runner import CONTRACT_COMMANDS, _safe_reason

MAX_IMPORT_BYTES = 1_048_576
VERDICTS = ('PASS', 'FAIL', 'NOT TESTED', 'UNSUPPORTED', 'INCONCLUSIVE')
SECTIONS = (
    ('Identity', 'C1', 'Does each system give the same computer name and kernel details when asked in different ways?'),
    ('Uptime', 'C2', 'Does the running time agree with the clock and /proc/uptime?'),
    ('Logged-in users', 'C5', 'Do who, w, and uptime agree about connected users?'),
    ('SSH session and shell', 'C5', 'Does each connected terminal have a matching shell process?'),
    ('Process list', 'C4', 'Do both process-list formats describe the same processes and parents?'),
    ('Memory', 'C3', 'Do free and /proc/meminfo agree after unit conversion?'),
    ('Repeated commands', 'C6', 'Do the clocks, memory totals, and sessions evolve sensibly across samples?'),
)


def _timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError('timestamp must be an ISO UTC string')
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('timestamp must include a timezone')
    return parsed.astimezone(timezone.utc)


def import_evidence(source, *, expected_target=None):
    """Validate a bounded saved transcript. No SSH or filesystem writes occur."""
    if hasattr(source, 'read'):
        payload = source.read(MAX_IMPORT_BYTES + 1)
    elif isinstance(source, (str, Path)):
        file = Path(source)
        if file.stat().st_size > MAX_IMPORT_BYTES:
            raise ValueError('evidence file exceeds 1 MiB')
        payload = file.read_bytes()
    elif isinstance(source, bytes):
        payload = source
    else:
        raise TypeError('evidence source must be bytes, a file, or a binary stream')
    if len(payload) > MAX_IMPORT_BYTES:
        raise ValueError('evidence file exceeds 1 MiB')
    try:
        data = json.loads(payload)
    except (UnicodeError, ValueError) as exc:
        raise ValueError('invalid evidence JSON') from exc
    if not isinstance(data, dict) or set(data) != {'schema_version', 'provenance', 'target',
                                                    'captured_at', 'software_version', 'samples'}:
        raise ValueError('evidence requires the documented exact fields')
    if data['schema_version'] != 1 or data['provenance'] not in ('observed_ssh', 'synthetic_fixture'):
        raise ValueError('invalid schema version or provenance')
    if data['target'] not in ('stock', 'lsi') or (expected_target and data['target'] != expected_target):
        raise ValueError('evidence target does not match its comparison column')
    data['captured_at'] = _timestamp(data['captured_at']).isoformat().replace('+00:00', 'Z')
    if not isinstance(data['software_version'], str) or not re.fullmatch(r'[A-Za-z0-9_.+/-]{1,80}', data['software_version']):
        raise ValueError('software version must be a safe label')
    if re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', data['software_version']):
        raise ValueError('software version must not contain an IP address')
    if not isinstance(data['samples'], list) or len(data['samples']) > 3:
        raise ValueError('at most three samples are supported')
    for index, sample in enumerate(data['samples']):
        if not isinstance(sample, dict) or set(sample) != {'index', 'commands'} or sample['index'] != index:
            raise ValueError('samples must have consecutive indexes and commands')
        commands = sample['commands']
        if not isinstance(commands, dict) or set(commands) - set(COMMANDS):
            raise ValueError('unknown command in evidence')
        for record in commands.values():
            if not isinstance(record, dict) or set(record) != {'stdout', 'stderr', 'exit_status',
                                                                'started_at_utc', 'ended_at_utc'}:
                raise ValueError('command record requires the documented exact fields')
            if (not isinstance(record['stdout'], str) or len(record['stdout']) > 16384
                    or not isinstance(record['stderr'], str) or len(record['stderr']) > 1024
                    or type(record['exit_status']) is not int or not 0 <= record['exit_status'] <= 255):
                raise ValueError('invalid command output or exit status')
            start, end = _timestamp(record['started_at_utc']), _timestamp(record['ended_at_utc'])
            if not start <= end or (end - start).total_seconds() > 10:
                raise ValueError('command timestamps are invalid or exceed ten seconds')
            record['started_at_utc'] = start.isoformat().replace('+00:00', 'Z')
            record['ended_at_utc'] = end.isoformat().replace('+00:00', 'Z')
    return data


def _evidence_reference(bundle, commands):
    references = []
    for sample in bundle['samples']:
        for command in commands:
            record = sample['commands'].get(command)
            if record is not None:
                references.append({'sample': sample['index'], 'command': command,
                                   'captured_at': record['started_at_utc'],
                                   'exit_status': record['exit_status'],
                                   'stdout_sha256': hashlib.sha256(record['stdout'].encode()).hexdigest()})
    return references


def _status_for_sample(sample, commands):
    for command in commands:
        record = sample['commands'].get(command)
        if record is None:
            return 'NOT TESTED', f'{command} was not captured in sample {sample["index"]}.'
        if record['exit_status'] in (126, 127) or re.search(r'(?i)\b(command not found|unsupported command)\b', record['stderr']):
            return 'UNSUPPORTED', f'{command} was explicitly unavailable in sample {sample["index"]}.'
    return None, None


def _sample_for_auditor(sample):
    commands = {}
    for command, record in sample['commands'].items():
        start = _timestamp(record['started_at_utc']).timestamp()
        end = _timestamp(record['ended_at_utc']).timestamp()
        commands[command] = dict(record, started_monotonic=start, ended_monotonic=end)
    return {'index': sample['index'], 'commands': commands}


def _public_reason(check):
    """Do not echo parser exceptions that might contain attacker-supplied text."""
    verdict = check['verdict']
    if verdict == 'INCONCLUSIVE':
        return 'Captured output was incomplete, malformed, or too far apart in time to decide.'
    reason = _safe_reason(check['reason'])
    if verdict == 'FAIL' and not re.fullmatch(r'[A-Za-z0-9 /.,;:()_-]{1,180}', reason):
        return 'Captured values conflict under this consistency check.'
    return reason


def _safe_facts(bundle):
    """Only counts, virtual PIDs, and pseudonyms; never raw command arguments."""
    if not bundle['samples']:
        return {}
    commands = bundle['samples'][0]['commands']
    facts = {}
    def output(name):
        record = commands.get(name)
        return record['stdout'] if record and record['exit_status'] == 0 else None
    host = output('hostname')
    if host and len(host.strip().split()) == 1:
        facts['hostname_alias'] = 'host-' + hashlib.sha256(host.strip().encode()).hexdigest()[:8]
    try:
        up = parse_uptime(output('uptime'))
        facts['uptime_display_seconds'] = up['duration']
        facts['uptime_reported_users'] = up['users']
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        pass
    try:
        facts['proc_uptime_seconds'] = round(parse_proc_uptime(output('cat /proc/uptime'))[0], 2)
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        pass
    try:
        facts['who_sessions'] = len(parse_who(output('who')))
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        pass
    try:
        processes = parse_ps(output('ps aux'))
        facts['listed_processes'] = len(processes)
        facts['interactive_shells'] = sum(p['tty'].startswith('pts/') and p['command'] in
                                          ('-bash', 'bash', '/bin/bash', '-sh', 'sh') for p in processes.values())
        facts['ssh_processes'] = sum('sshd' in p['command'].split()[0] for p in processes.values())
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        pass
    try:
        mem, _ = parse_free(output('free -m'))
        facts['ram_total_mib'] = mem[0]
        facts['ram_free_mib'] = mem[2]
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        pass
    try:
        info = parse_meminfo(output('cat /proc/meminfo'))
        facts['meminfo_total_kib'] = info['MemTotal']
    except (TypeError, ValueError, KeyError, IndexError, AttributeError):
        pass
    if len(bundle['samples']) >= 2:
        try:
            first = parse_proc_uptime(bundle['samples'][0]['commands']['cat /proc/uptime']['stdout'])[0]
            last = parse_proc_uptime(bundle['samples'][-1]['commands']['cat /proc/uptime']['stdout'])[0]
            facts['uptime_change_seconds'] = round(last - first, 2)
        except (TypeError, ValueError, KeyError, IndexError, AttributeError):
            pass
    return facts


def assess_evidence(bundle):
    """Use the independent auditor's contract checks on saved observations."""
    samples = [_sample_for_auditor(item) for item in bundle['samples']]
    evaluator = SSHAuditor(transport=object(), tolerance_seconds=2.0)
    contracts = {}
    for code in CONTRACTS:
        if not samples or (code == 'C6' and len(samples) < 2):
            verdict = 'NOT TESTED'
            reasons = ['No command samples were supplied.' if not samples else 'At least two timed samples are needed.']
        else:
            checks = []
            for raw_sample, sample in zip(bundle['samples'], samples):
                missing, message = _status_for_sample(raw_sample, CONTRACT_COMMANDS[code])
                if missing:
                    checks.append({'verdict': missing, 'reason': message})
                elif code != 'C6':
                    checks.append(evaluator._evaluate(getattr(evaluator, '_' + code.lower()), sample))
            if code == 'C6' and not checks:
                checks = [evaluator._evaluate(evaluator._c6, samples)]
            verdict = next((status for status in ('FAIL', 'UNSUPPORTED', 'NOT TESTED', 'INCONCLUSIVE')
                            if any(item['verdict'] == status for item in checks)), 'PASS')
            reasons = [_public_reason(item) for item in checks]
        contracts[code] = {'verdict': verdict, 'explanation': '; '.join(reasons),
                           'evidence': _evidence_reference(bundle, CONTRACT_COMMANDS[code])}
    prior = {contracts[key]['verdict'] for key in ('C1','C2','C3','C4','C5')}
    if contracts['C6']['verdict'] == 'PASS' and 'FAIL' in prior:
        contracts['C6']['verdict'] = 'FAIL'
        contracts['C6']['explanation'] = 'A constituent consistency check failed.'
    elif contracts['C6']['verdict'] == 'PASS' and prior != {'PASS'}:
        contracts['C6']['verdict'] = 'INCONCLUSIVE'
        contracts['C6']['explanation'] = 'A constituent consistency check was not fully established.'
    return {'target': bundle['target'], 'provenance': bundle['provenance'],
            'captured_at': bundle['captured_at'], 'software_version': bundle['software_version'],
            'sample_count': len(samples), 'contracts': contracts, 'facts': _safe_facts(bundle)}


def make_comparison(stock, lsi, *, generated_at=None):
    if stock['target'] != 'stock' or lsi['target'] != 'lsi':
        raise ValueError('expected stock and lsi evidence')
    timestamp = _timestamp(generated_at).isoformat().replace('+00:00', 'Z') if generated_at else datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    left, right = assess_evidence(stock), assess_evidence(lsi)
    differences = []
    for title, code, _ in SECTIONS:
        a, b = left['contracts'][code]['verdict'], right['contracts'][code]['verdict']
        differences.append({'area': title, 'stock': a, 'lsi': b,
                            'observation': ('Both have the same verdict.' if a == b else
                                            'The verdicts differ; inspect each system’s supporting evidence.')})
    return {'schema_version': 1, 'project': 'LSI-Cowrie', 'team': 'NULL-FORGERS',
            'generated_at': timestamp, 'stock': left, 'lsi': right,
            'differences': differences,
            'limitations': ['Results describe only the imported command captures.',
                            'A supplied file is not independently authenticated by this app.',
                            'Different hostnames, uptime values, or process counts alone are not contradictions.',
                            'Missing, unsupported, or truncated outputs cannot establish a pass.',
                            'No claim about overall honeypot resistance follows from these checks.']}


def render_html(report):
    """Standalone dark HTML; all dynamic strings are escaped, no remote assets."""
    def esc(value):
        return html.escape(str(value), quote=True)
    def side(data, label):
        facts = ''.join(f'<li><span>{esc(key.replace("_", " "))}</span><strong>{esc(value)}</strong></li>'
                        for key, value in data['facts'].items())
        cards = []
        for title, code, purpose in SECTIONS:
            item = data['contracts'][code]
            evidence = ''.join('<li><code>' + esc(ref['command']) + '</code> · sample ' + esc(ref['sample']) +
                               ' · ' + esc(ref['captured_at']) + ' · exit ' + esc(ref['exit_status']) +
                               ' · SHA-256 ' + esc(ref['stdout_sha256']) + '</li>'
                               for ref in item['evidence']) or '<li>No command capture supplied.</li>'
            cards.append('<section class="card"><div class="cardtop"><h3>' + esc(title) + '</h3><b class="verdict ' +
                         esc(item['verdict'].lower().replace(' ', '-')) + '">' + esc(item['verdict']) + '</b></div>' +
                         '<p>' + esc(purpose) + '</p><p class="reason">' + esc(item['explanation']) +
                         '</p><details><summary>Captured evidence references</summary><ul>' + evidence + '</ul></details></section>')
        provenance = 'SYNTHETIC FIXTURE · NOT LIVE' if data['provenance'] == 'synthetic_fixture' else 'OPERATOR-SUPPLIED SSH CAPTURE'
        return ('<article class="column"><div class="identity"><span>' + esc(provenance) + '</span><h2>' + esc(label) +
                '</h2><p>Captured ' + esc(data['captured_at']) + ' · ' + esc(data['software_version']) +
                ' · ' + esc(data['sample_count']) + ' sample(s)</p></div><ul class="facts">' + facts + '</ul>' +
                ''.join(cards) + '</article>')
    differences = ''.join('<tr><td>' + esc(item['area']) + '</td><td>' + esc(item['stock']) +
                          '</td><td>' + esc(item['lsi']) + '</td><td>' + esc(item['observation']) + '</td></tr>'
                          for item in report['differences'])
    limits = ''.join('<li>' + esc(item) + '</li>' for item in report['limitations'])
    return '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LSI-Cowrie comparison</title><style>
    :root{color-scheme:dark;font:16px/1.5 Inter,Segoe UI,Arial,sans-serif;background:#08111d;color:#e9f2f7}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 70% -10%,#193756,#08111d 45%);padding:32px}main{max-width:1500px;margin:auto}header{border-bottom:1px solid #2a4052;padding-bottom:25px}small,.eyebrow{letter-spacing:.16em;color:#71d8c7;font-weight:800}h1{font-size:clamp(2rem,4vw,3.4rem);margin:.3em 0}h2{margin:.35em 0}p{color:#acc0ce}.meta{color:#8fa7b8}.grid{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-top:26px}.column{min-width:0}.identity,.card,.summary{background:#101d2b;border:1px solid #2b4051;border-radius:15px;padding:20px;margin-bottom:15px}.identity span{font-size:.72rem;letter-spacing:.12em;color:#85dccd}.facts{list-style:none;padding:0;display:grid;grid-template-columns:1fr 1fr;gap:8px}.facts li{background:#101d2b;border:1px solid #2b4051;border-radius:9px;padding:10px;display:grid;gap:3px;overflow-wrap:anywhere}.facts span{color:#8da4b6;font-size:.73rem}.cardtop{display:flex;align-items:center;justify-content:space-between;gap:12px}.card h3{margin:0}.verdict{font-size:.72rem;padding:5px 9px;border-radius:7px;background:#26384b;color:#cbd6df}.pass{background:#16483d;color:#a9f2df}.fail{background:#56303a;color:#ffc3cb}.unsupported,.inconclusive,.not-tested{background:#514329;color:#f2d494}.reason{font-weight:650;color:#d8e5ea}details{border-top:1px solid #263a4a;padding-top:10px}summary{cursor:pointer;color:#8bded0}.card ul{padding-left:20px;font-size:.8rem;color:#91aabe;overflow-wrap:anywhere}code{color:#bceadf}table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #2c4253;text-align:left;vertical-align:top}footer{color:#7d98a9;margin:30px 0}@media(max-width:900px){.grid{grid-template-columns:1fr}}@media print{body{background:white;color:black}.card,.identity,.summary{background:white;color:black;border-color:#aaa}p,.meta{color:#333}}
    </style></head><body><main><header><small>NULL-FORGERS / RESEARCH EVIDENCE</small><h1>LSI-Cowrie comparison</h1><p>Two systems, the same consistency questions. Different values alone do not mean a failure.</p><div class="meta">Report generated ''' + esc(report['generated_at']) + '''</div></header><div class="grid">''' + side(report['stock'], 'WITHOUT LSI — Stock Cowrie') + side(report['lsi'], 'WITH LSI — LSI-Cowrie') + '''</div><section class="summary"><h2>Observed verdict differences</h2><table><thead><tr><th>Area</th><th>Stock</th><th>LSI</th><th>Interpretation</th></tr></thead><tbody>''' + differences + '''</tbody></table></section><section class="summary"><h2>Limits and unfinished checks</h2><ul>''' + limits + '''</ul></section><footer>NULL-FORGERS · LSI-Cowrie · Evidence-led comparison</footer></main></body></html>'''


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description='Create a sanitized offline Stock versus LSI HTML report')
    parser.add_argument('stock', help='saved Stock Cowrie evidence JSON')
    parser.add_argument('lsi', help='saved LSI-Cowrie evidence JSON')
    parser.add_argument('--output-dir', required=True, help='dedicated private report directory')
    args = parser.parse_args(argv)
    report = make_comparison(import_evidence(args.stock, expected_target='stock'),
                             import_evidence(args.lsi, expected_target='lsi'))
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    suffix = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()[:10]
    name = 'comparison-' + report['generated_at'].replace(':', '').replace('-', '').replace('.', '')[:15] + '-' + suffix + '.html'
    destination = output / name
    with destination.open('x', encoding='utf-8') as stream:
        stream.write(render_html(report))
    print(destination)


if __name__ == '__main__':
    main()
