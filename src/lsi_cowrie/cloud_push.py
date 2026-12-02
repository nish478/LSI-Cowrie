"""Outbound-only uploader for the existing private sanitized Kali SOC export."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .cloud_soc import COMMANDS, KINDS, MAX_BATCH, MAX_BODY
from .soc_live import LiveLogReader


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def _alias(kind, value, key):
    digest = hmac.new(key, value.encode('utf-8'), hashlib.sha256).hexdigest()[:16]
    return f'{kind}-{digest}'


def prepare_events(records, key):
    """Accept only existing reader output. No username, raw IP or free-form input."""
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError('source alias key must have at least 32 bytes')
    prepared, session_sources = [], {}
    for index, record in enumerate(records):
        kind, session, source = record.get('eventid'), record.get('session'), record.get('src_ip')
        if kind not in KINDS:
            continue
        if kind == 'cowrie.session.connect' and isinstance(session, str) and isinstance(source, str):
            session_sources[session] = source
        if kind == 'cowrie.command.input' and record.get('input') not in COMMANDS:
            continue
        if kind.startswith('cowrie.login.') and not source and isinstance(session, str):
            source = session_sources.get(session)
        result = {'eventid': kind, 'timestamp': record['timestamp']}
        if isinstance(session, str):
            result['session'] = _alias('session', session, key)
        if isinstance(source, str):
            result['src_ip'] = _alias('source', source, key)
        if kind == 'cowrie.command.input':
            result['input'] = record['input']
        if kind.startswith('cowrie.login.') and 'src_ip' not in result and 'session' not in result:
            continue
        canonical = json.dumps(result, sort_keys=True, separators=(',', ':')).encode()
        result['id'] = hmac.new(key, canonical, hashlib.sha256).hexdigest()
        prepared.append((index, result))
        if kind == 'cowrie.session.closed' and isinstance(session, str):
            session_sources.pop(session, None)
    return prepared


def post_batch(endpoint, token, events, *, bypass_token=None):
    parts = urlsplit(endpoint)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment or parts.path != '/api/events':
        raise ValueError('endpoint must be an HTTPS /api/events URL')
    body = json.dumps({'events': events}, separators=(',', ':')).encode()
    if len(body) > MAX_BODY or not 1 <= len(events) <= MAX_BATCH:
        raise ValueError('event batch exceeds safe limit')
    headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
    if bypass_token:
        headers['x-vercel-protection-bypass'] = bypass_token
    request = Request(endpoint, data=body, headers=headers, method='POST')
    try:
        with build_opener(NoRedirect()).open(request, timeout=10) as response:
            payload = json.load(response)
            if response.status != 200 or not isinstance(payload, dict) or payload.get('accepted', 0) + payload.get('duplicates', 0) != len(events):
                raise RuntimeError('cloud did not acknowledge the full batch')
            return payload
    except HTTPError as exc:
        raise RuntimeError(f'cloud returned HTTP {exc.code}') from None
    except URLError:
        raise RuntimeError('cloud connection failed') from None


def main(argv=None):
    parser = argparse.ArgumentParser(description='Push only aliased, allowlisted SOC events over HTTPS')
    parser.add_argument('--export', required=True, help='existing sanitized Kali events.jsonl')
    parser.add_argument('--state', required=True, help='private uploader state path')
    parser.add_argument('--interval', type=float, default=10)
    args = parser.parse_args(argv)
    endpoint = os.environ.get('CLOUD_ENDPOINT', '')
    token = os.environ.get('CLOUD_INGEST_TOKEN', '')
    source_key = os.environ.get('CLOUD_SOURCE_KEY', '').encode()
    bypass = os.environ.get('VERCEL_BYPASS_TOKEN')
    if args.interval < 1 or len(token) < 32 or len(source_key) < 32:
        parser.error('interval must be >= 1 and ingestion/alias secrets must be >= 32 characters')
    try:
        parts = urlsplit(endpoint)
        if parts.scheme != 'https' or parts.path != '/api/events' or not parts.hostname:
            raise ValueError()
    except ValueError:
        parser.error('CLOUD_ENDPOINT must be an HTTPS URL ending in /api/events')
    state = Path(args.state)
    if state.exists():
        try:
            sent = int(json.loads(state.read_text(encoding='utf-8'))['next_index'])
        except (OSError, ValueError, KeyError, TypeError):
            parser.error('uploader state invalid; inspect it before retrying')
    else:
        sent = 0
    reader = LiveLogReader(args.export, state.with_name(state.name + '.reader'))
    delay = args.interval
    while True:
        reader.poll()
        if reader.status == 'unavailable':
            print('Cloud upload: sanitized export unavailable; check Kali SOC monitor', file=sys.stderr, flush=True)
        else:
            selected = [(i, e) for i, e in prepare_events(reader.service.events, source_key) if i >= sent]
            if not selected:
                sent = max(sent, len(reader.service.events))
            else:
                batch = []
                for item in selected:
                    candidate = batch + [item]
                    if len(candidate) > 50 or len(json.dumps({'events': [e for _, e in candidate]}).encode()) > MAX_BODY:
                        break
                    batch = candidate
                try:
                    post_batch(endpoint, token, [e for _, e in batch], bypass_token=bypass)
                    sent = batch[-1][0] + 1
                    delay = args.interval
                    print(f'Cloud upload: acknowledged {len(batch)} allowlisted events', flush=True)
                except (RuntimeError, ValueError) as exc:
                    print(f'Cloud upload: {exc}; retrying in {delay:g}s', file=sys.stderr, flush=True)
                    delay = min(delay * 2, 60)
            state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            temp = state.with_name(state.name + '.tmp')
            temp.write_text(json.dumps({'next_index': sent}), encoding='utf-8')
            os.chmod(temp, 0o600)
            os.replace(temp, state)
        time.sleep(delay)


if __name__ == '__main__':
    main()
