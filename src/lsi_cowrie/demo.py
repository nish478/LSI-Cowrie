"""Offline M5 comparative demonstration; M4 transport import remains compatible."""
from .evaluation import AdapterSSHSimulation, run_comparison, format_comparison_report
from .soc import SOCService, format_soc_dashboard


def main():
    report = run_comparison()
    print(format_comparison_report(report))
    soc = SOCService(source='demo-fixture', synthetic=True)
    commands = ('uname -a', 'cat /proc/version', 'free -m', 'uptime')
    soc.ingest({'eventid': 'cowrie.session.connect', 'timestamp': '2026-11-28T14:22:00Z', 'session': 'demo'})
    for second, command in enumerate(commands, 1):
        soc.ingest({'eventid': 'cowrie.command.input', 'timestamp': f'2026-11-28T14:22:{second:02d}Z',
                    'session': 'demo', 'input': command})
    soc.add_audit(report['systems']['C']['audits'][0], source='synthetic-comparison-C')
    print(format_soc_dashboard(soc.dashboard()))
    if not report['hypothesis_supported']:
        raise RuntimeError('comparison did not meet the declared acceptance budgets')


if __name__ == '__main__':
    main()
