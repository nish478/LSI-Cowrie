"""Small SQLite store with explicit migrations and bounded read queries."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import time


def default_db_path():
    root = os.environ.get('LOCALAPPDATA') if os.name == 'nt' else os.environ.get('XDG_STATE_HOME')
    root = Path(root) if root else Path.home() / '.local' / 'state'
    return root / 'lsi-cowrie-siem' / 'siem.sqlite3'


def _utc_now():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


class SIEMStore:
    def __init__(self, path=None, *, retention_days=14):
        if not isinstance(retention_days, int) or isinstance(retention_days, bool) or retention_days < 1:
            raise ValueError('retention_days must be positive')
        self.path = Path(path) if path else default_db_path()
        self.retention_days = retention_days
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.migrate()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=10000')
        try:
            yield conn
        finally:
            conn.close()

    def migrate(self):
        with self.connect() as conn:
            conn.execute('PRAGMA journal_mode=WAL')
            version = conn.execute('PRAGMA user_version').fetchone()[0]
            if version > 3:
                raise RuntimeError('database schema is newer than this application')
            if version < 1:
                with conn:
                    conn.executescript('''
                    CREATE TABLE IF NOT EXISTS events (
                      event_id TEXT PRIMARY KEY, event_timestamp TEXT NOT NULL, ingested_at TEXT NOT NULL,
                      session_id TEXT, category TEXT NOT NULL, event_type TEXT NOT NULL,
                      source_id TEXT, severity TEXT NOT NULL, rule_id TEXT, description TEXT NOT NULL,
                      subsystem TEXT NOT NULL, command TEXT, synthetic INTEGER NOT NULL DEFAULT 0);
                    CREATE TABLE IF NOT EXISTS sessions (
                      session_id TEXT PRIMARY KEY, source_id TEXT, opened_at TEXT, closed_at TEXT,
                      last_event_at TEXT NOT NULL);
                    CREATE TABLE IF NOT EXISTS alerts (
                      alert_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, category TEXT NOT NULL,
                      severity TEXT NOT NULL, description TEXT NOT NULL, event_timestamp TEXT NOT NULL,
                      session_id TEXT, source_id TEXT, evidence_json TEXT NOT NULL,
                      status TEXT NOT NULL DEFAULT 'open', source_subsystem TEXT NOT NULL,
                      synthetic INTEGER NOT NULL DEFAULT 0);
                    CREATE TABLE IF NOT EXISTS investigations (
                      investigation_id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT NOT NULL,
                      changed_at TEXT NOT NULL, status TEXT NOT NULL, note_code TEXT NOT NULL,
                      FOREIGN KEY(alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE);
                    CREATE TABLE IF NOT EXISTS ingestion_checkpoints (
                      source_path TEXT PRIMARY KEY, file_identity TEXT, byte_offset INTEGER NOT NULL DEFAULT 0,
                      prefix_digest TEXT, last_success TEXT, error_count INTEGER NOT NULL DEFAULT 0);
                    CREATE TABLE IF NOT EXISTS audit_results (
                      audit_id TEXT PRIMARY KEY, ingested_at TEXT NOT NULL, overall TEXT NOT NULL,
                      contracts_json TEXT NOT NULL, synthetic INTEGER NOT NULL DEFAULT 0);
                    PRAGMA user_version=1;
                    ''')
            if version < 2:
                with conn:
                    conn.executescript('''
                    CREATE INDEX IF NOT EXISTS idx_events_time ON events(event_timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id,event_timestamp);
                    CREATE INDEX IF NOT EXISTS idx_events_category ON events(category,event_timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(event_timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category,status,event_timestamp DESC);
                    CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id,event_timestamp);
                    CREATE INDEX IF NOT EXISTS idx_sessions_last ON sessions(last_event_at DESC);
                    PRAGMA user_version=2;
                    ''')
            if version < 3:
                with conn:
                    existing = {row['name'] for row in conn.execute('PRAGMA table_info(audit_results)')}
                    columns = {'target_category': "TEXT NOT NULL DEFAULT 'unspecified'",
                               'audited_at': "TEXT NOT NULL DEFAULT ''",
                               'software_version': "TEXT NOT NULL DEFAULT 'unverified'",
                               'evidence_json': "TEXT NOT NULL DEFAULT '{}'",
                               'configuration_json': "TEXT NOT NULL DEFAULT '{}'",
                               'measurement_status': "TEXT NOT NULL DEFAULT 'imported'",
                               'comparison_id': 'TEXT', 'trial': 'INTEGER'}
                    for name, declaration in columns.items():
                        if name not in existing:
                            conn.execute(f'ALTER TABLE audit_results ADD COLUMN {name} {declaration}')
                    conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_category_time ON audit_results(target_category,audited_at DESC)')
                    conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_comparison ON audit_results(comparison_id,trial,target_category)')
                    conn.execute('PRAGMA user_version=3')

    def checkpoint(self, source_path):
        with self.connect() as conn:
            row = conn.execute('SELECT * FROM ingestion_checkpoints WHERE source_path=?', (str(source_path),)).fetchone()
            return dict(row) if row else None

    def ingest(self, events, checkpoint, detector=None):
        """Events, findings and file progress commit as one transaction."""
        inserted = []
        with self.connect() as conn, conn:
            for event in events:
                cursor = conn.execute('''INSERT OR IGNORE INTO events
                    (event_id,event_timestamp,ingested_at,session_id,category,event_type,source_id,
                     severity,rule_id,description,subsystem,command,synthetic)
                    VALUES (:event_id,:event_timestamp,:ingested_at,:session_id,:category,:event_type,
                            :source_id,:severity,:rule_id,:description,:subsystem,:command,:synthetic)''', event)
                if not cursor.rowcount:
                    continue
                inserted.append(event)
                session = event['session_id']
                if session:
                    conn.execute('''INSERT INTO sessions(session_id,source_id,opened_at,closed_at,last_event_at)
                        VALUES (?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET
                        source_id=COALESCE(sessions.source_id,excluded.source_id),
                        opened_at=CASE WHEN excluded.opened_at IS NOT NULL THEN
                          COALESCE(MIN(sessions.opened_at,excluded.opened_at),excluded.opened_at)
                          ELSE sessions.opened_at END,
                        closed_at=CASE WHEN excluded.closed_at IS NOT NULL THEN excluded.closed_at ELSE sessions.closed_at END,
                        last_event_at=MAX(sessions.last_event_at,excluded.last_event_at)''',
                        (session, event['source_id'],
                         event['event_timestamp'] if event['event_type'] == 'cowrie.session.connect' else None,
                         event['event_timestamp'] if event['event_type'] == 'cowrie.session.closed' else None,
                         event['event_timestamp']))
            alerts = detector(conn, inserted) if detector and inserted else []
            new_alerts = 0
            for alert in alerts:
                cursor = conn.execute('''INSERT OR IGNORE INTO alerts
                    (alert_id,rule_id,category,severity,description,event_timestamp,session_id,
                     source_id,evidence_json,status,source_subsystem,synthetic)
                     VALUES (:alert_id,:rule_id,:category,:severity,:description,:event_timestamp,
                             :session_id,:source_id,:evidence_json,:status,:source_subsystem,:synthetic)''', alert)
                new_alerts += cursor.rowcount
            if checkpoint:
                conn.execute('''INSERT INTO ingestion_checkpoints
                    (source_path,file_identity,byte_offset,prefix_digest,last_success,error_count)
                    VALUES (:source_path,:file_identity,:byte_offset,:prefix_digest,:last_success,:error_count)
                    ON CONFLICT(source_path) DO UPDATE SET file_identity=excluded.file_identity,
                    byte_offset=excluded.byte_offset,prefix_digest=excluded.prefix_digest,
                    last_success=excluded.last_success,error_count=excluded.error_count''', checkpoint)
        return len(inserted), new_alerts

    def record_error(self, source_path):
        with self.connect() as conn, conn:
            conn.execute('''INSERT INTO ingestion_checkpoints(source_path,error_count) VALUES (?,1)
                ON CONFLICT(source_path) DO UPDATE SET error_count=error_count+1''', (str(source_path),))

    def add_audit(self, summary, audit_id, *, synthetic=False, target_category='unspecified',
                  audited_at=None, software_version='unverified', evidence=None,
                  configuration=None, measurement_status='imported', comparison_id=None, trial=None):
        if target_category not in ('unspecified', 'stock', 'lsi'):
            raise ValueError('invalid audit target category')
        if measurement_status not in ('imported', 'observed', 'connection_failed', 'injected_test'):
            raise ValueError('invalid audit measurement status')
        audited_at = audited_at or _utc_now()
        with self.connect() as conn, conn:
            result = conn.execute('''INSERT OR IGNORE INTO audit_results
                (audit_id,ingested_at,overall,contracts_json,synthetic,target_category,audited_at,
                 software_version,evidence_json,configuration_json,measurement_status,comparison_id,trial)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (audit_id, _utc_now(), summary['overall'], json.dumps(summary['contracts'], sort_keys=True),
                 int(synthetic), target_category, audited_at, software_version,
                 json.dumps(evidence or {}, sort_keys=True), json.dumps(configuration or {}, sort_keys=True),
                 measurement_status, comparison_id, trial))
            if result.rowcount:
                for contract, verdict in summary['contracts'].items():
                    if verdict == 'FAIL':
                        conn.execute('''INSERT OR IGNORE INTO alerts
                            (alert_id,rule_id,category,severity,description,event_timestamp,session_id,
                             source_id,evidence_json,status,source_subsystem,synthetic)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                            (audit_id + ':' + contract, 'LSI-SIEM-005', 'honeypot_quality', 'review',
                             contract + ' consistency contract failed; honeypot quality finding', audited_at,
                             None, None, json.dumps({'audit_id': audit_id, 'contract': contract}),
                             'open', 'independent_auditor', int(synthetic)))
            return bool(result.rowcount)

    def set_alert_status(self, alert_id, status, note_code):
        if status not in ('open', 'reviewing', 'closed') or note_code not in ('review_started', 'false_positive', 'confirmed_pattern', 'resolved'):
            raise ValueError('use an approved status and note code')
        with self.connect() as conn, conn:
            updated = conn.execute('UPDATE alerts SET status=? WHERE alert_id=?', (status, alert_id))
            if not updated.rowcount:
                raise KeyError(alert_id)
            conn.execute('INSERT INTO investigations(alert_id,changed_at,status,note_code) VALUES (?,?,?,?)',
                         (alert_id, _utc_now(), status, note_code))

    def query_events(self, *, search='', session=None, category=None, since=None, until=None, limit=200):
        limit = max(1, min(int(limit), 500))
        clauses, params = [], []
        if search:
            clauses.append("(description LIKE ? ESCAPE '\\' OR event_type LIKE ? ESCAPE '\\')")
            term = '%' + search[:80].replace('%', r'\%').replace('_', r'\_') + '%'
            params.extend((term, term))
        for column, value in (('session_id', session), ('category', category)):
            if value:
                clauses.append(column + '=?')
                params.append(value)
        if since:
            clauses.append('event_timestamp>=?')
            params.append(since)
        if until:
            clauses.append('event_timestamp<=?')
            params.append(until)
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        with self.connect() as conn:
            return [dict(row) for row in conn.execute('SELECT * FROM events' + where +
                    ' ORDER BY event_timestamp DESC,event_id DESC LIMIT ?', (*params, limit))]

    def query_alerts(self, *, status=None, category=None, limit=200):
        clauses, params = [], []
        for column, value in (('status', status), ('category', category)):
            if value:
                clauses.append(column + '=?')
                params.append(value)
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        with self.connect() as conn:
            rows = conn.execute('SELECT * FROM alerts' + where +
                                ' ORDER BY event_timestamp DESC LIMIT ?', (*params, min(max(int(limit), 1), 500)))
            return [dict(row) | {'evidence': json.loads(row['evidence_json'])} for row in rows]

    def sessions(self, limit=100):
        with self.connect() as conn:
            return [dict(row) for row in conn.execute('SELECT * FROM sessions ORDER BY last_event_at DESC LIMIT ?',
                                                      (min(max(int(limit), 1), 500),))]

    def recent_open_sessions(self, since, until):
        """Count recently observed open sessions without truncating to UI rows."""
        with self.connect() as conn:
            return conn.execute('''SELECT COUNT(*) FROM sessions WHERE opened_at IS NOT NULL
                AND closed_at IS NULL AND last_event_at BETWEEN ? AND ?''', (since, until)).fetchone()[0]

    def session_detail(self, session_id):
        with self.connect() as conn:
            row = conn.execute('SELECT * FROM sessions WHERE session_id=?', (session_id,)).fetchone()
            if row is None:
                return None
            events = [dict(e) for e in conn.execute('SELECT * FROM events WHERE session_id=? ORDER BY event_timestamp LIMIT 500', (session_id,))]
            alerts = [dict(a) for a in conn.execute('SELECT * FROM alerts WHERE session_id=? ORDER BY event_timestamp LIMIT 200', (session_id,))]
            return {'session': dict(row), 'events': events, 'alerts': alerts}

    def audits(self, limit=20):
        with self.connect() as conn:
            rows = conn.execute('SELECT * FROM audit_results ORDER BY audited_at DESC,ingested_at DESC LIMIT ?',
                                (min(max(limit, 1), 100),))
            return [dict(row) | {'contracts': json.loads(row['contracts_json']),
                                 'evidence': json.loads(row['evidence_json']),
                                 'configuration': json.loads(row['configuration_json'])} for row in rows]

    def overview(self, source_path=None):
        with self.connect() as conn:
            one = lambda sql, args=(): conn.execute(sql, args).fetchone()[0]
            checkpoint = conn.execute('SELECT * FROM ingestion_checkpoints WHERE source_path=?', (str(source_path),)).fetchone() if source_path else None
            recent_cutoff = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat().replace('+00:00', 'Z')
            storage_bytes = sum(path.stat().st_size for path in (self.path, Path(str(self.path) + '-wal'),
                                                                 Path(str(self.path) + '-shm')) if path.exists())
            return {'total_events': one('SELECT COUNT(*) FROM events'),
                    'total_sessions': one('SELECT COUNT(*) FROM sessions'),
                    'commands_recorded': one("SELECT COUNT(*) FROM events WHERE category='command'"),
                    'probe_findings': one("SELECT COUNT(*) FROM alerts WHERE category='inspection_pattern'"),
                    'active_sessions': one('SELECT COUNT(*) FROM sessions WHERE opened_at IS NOT NULL AND closed_at IS NULL'),
                    'completed_sessions': one('SELECT COUNT(*) FROM sessions WHERE closed_at IS NOT NULL'),
                    'authentication_failures': one("SELECT COUNT(*) FROM events WHERE event_type='cowrie.login.failed'"),
                    'open_alerts': one("SELECT COUNT(*) FROM alerts WHERE status='open'"),
                    'last_event_timestamp': one('SELECT MAX(event_timestamp) FROM events'),
                    'last_successful_scan': checkpoint['last_success'] if checkpoint else None,
                    'last_successful_ingestion': one('SELECT MAX(ingested_at) FROM events'),
                    'processing_errors': checkpoint['error_count'] if checkpoint else 0,
                    'database_bytes': storage_bytes,
                    'ingested_last_minute': one('SELECT COUNT(*) FROM events WHERE ingested_at>=?', (recent_cutoff,)),
                    'synthetic_events': one('SELECT COUNT(*) FROM events WHERE synthetic=1')}

    def prune(self, *, now=None):
        current = datetime.now(timezone.utc) if now is None else now
        cutoff = (current - timedelta(days=self.retention_days)).isoformat().replace('+00:00', 'Z')
        with self.connect() as conn, conn:
            conn.execute('DELETE FROM events WHERE event_timestamp<?', (cutoff,))
            conn.execute('DELETE FROM alerts WHERE event_timestamp<?', (cutoff,))
            conn.execute('DELETE FROM audit_results WHERE ingested_at<?', (cutoff,))
            conn.execute('DELETE FROM sessions WHERE closed_at IS NOT NULL AND closed_at<?', (cutoff,))
