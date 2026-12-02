"""Convert the explicitly synthetic checked-in JSON fixture to local JSONL."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description='Write synthetic SIEM JSONL fixture')
    parser.add_argument('--source', default='tests/fixtures/siem_synthetic.json')
    parser.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    source = json.loads(Path(args.source).read_text(encoding='utf-8'))
    if source.get('synthetic') is not True or not isinstance(source.get('events'), list):
        parser.error('source must be an explicitly synthetic event fixture')
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8', newline='\n') as stream:
        for event in source['events']:
            stream.write(json.dumps(event, separators=(',', ':')) + '\n')
    print(f'Wrote {len(source["events"])} synthetic events to {path}')


if __name__ == '__main__':
    main()
