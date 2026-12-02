"""Bounded, deterministic parallel normalization of sanitized Cowrie events."""
from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from datetime import datetime, timezone
from time import perf_counter


AUTH_KINDS = frozenset(('cowrie.login.failed', 'cowrie.login.success'))
SESSION_KINDS = frozenset(('cowrie.session.connect', 'cowrie.session.closed'))


def partition_events(events, chunk_size):
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size < 1:
        raise ValueError('chunk_size must be a positive integer')
    for start in range(0, len(events), chunk_size):
        yield list(enumerate(events[start:start + chunk_size], start))


def _normalize_chunk(chunk):
    output = []
    for index, event in chunk:
        if not isinstance(event, dict) or event.get('eventid') not in AUTH_KINDS | SESSION_KINDS:
            continue
        try:
            raw_time = event['timestamp']
            if not isinstance(raw_time, str):
                continue
            parsed = datetime.fromisoformat(raw_time.replace('Z', '+00:00'))
            if parsed.tzinfo is None:
                continue
            stamp = parsed.astimezone(timezone.utc).timestamp()
        except (KeyError, ValueError, OverflowError, TypeError):
            continue
        source = event.get('src_ip')
        session = event.get('session')
        output.append({'event_index': index, 'timestamp': stamp, 'eventid': event['eventid'],
                       'session': session if isinstance(session, str) else None,
                       'src_ip': source if isinstance(source, str) else None})
    return output


def normalize_events(events, chunk_size=256, *, deduplicate=True):
    """Sequential reference; indexes refer to positions in the supplied input."""
    return _merge((_normalize_chunk(chunk) for chunk in partition_events(events, chunk_size)), deduplicate=deduplicate)


def _merge(chunks, *, deduplicate=True):
    # A record can reappear after snapshot rotation. Keep its first occurrence.
    seen, result = set(), []
    for chunk in chunks:
        for event in chunk:
            key = (event['timestamp'], event['eventid'], event['session'], event['src_ip'])
            if not deduplicate or key not in seen:
                seen.add(key)
                result.append(event)
    result.sort(key=lambda item: (item['timestamp'], item['event_index']))
    session_sources = {}
    for event in result:
        if event['eventid'] == 'cowrie.session.connect' and event['session'] and event['src_ip']:
            session_sources[event['session']] = event['src_ip']
        elif event['eventid'] in AUTH_KINDS and not event['src_ip'] and event['session']:
            event['src_ip'] = session_sources.get(event['session'])
        elif event['eventid'] == 'cowrie.session.closed' and event['session']:
            session_sources.pop(event['session'], None)
    return result


class ParallelEventAnalyzer:
    """One reusable process pool. Call close() when the owning service stops."""
    def __init__(self, workers=2, chunk_size=256):
        if not isinstance(workers, int) or isinstance(workers, bool) or not 1 <= workers <= 16:
            raise ValueError('workers must be between 1 and 16')
        if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size < 1:
            raise ValueError('chunk_size must be positive')
        self.workers, self.chunk_size = workers, chunk_size
        self._pool = None

    def analyze(self, events):
        if not isinstance(events, (list, tuple)):
            raise ValueError('events must be a list or tuple')
        start = perf_counter()
        if self.workers == 1 or len(events) <= self.chunk_size:
            result = normalize_events(events, self.chunk_size)
            mode = 'sequential'
        else:
            try:
                if self._pool is None:
                    self._pool = ProcessPoolExecutor(max_workers=self.workers)
                chunks = self._pool.map(_normalize_chunk, partition_events(events, self.chunk_size))
                result = _merge(chunks)
                mode = 'parallel'
            except (BrokenProcessPool, BrokenPipeError, OSError, RuntimeError):
                self.close()
                result = normalize_events(events, self.chunk_size)
                mode = 'sequential_fallback'
        return result, {'mode': mode, 'workers': self.workers if mode == 'parallel' else 1,
                        'duration_ms': (perf_counter() - start) * 1000}

    def close(self):
        if self._pool is not None:
            self._pool.shutdown(wait=True, cancel_futures=True)
            self._pool = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
