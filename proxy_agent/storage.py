import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path


PROVIDER_FIELDS = ("app_id", "aff_id", "version")


class SQLiteStore:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def _connection(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS request_history (
                    request_id TEXT PRIMARY KEY,
                    method TEXT NOT NULL,
                    target_host TEXT NOT NULL,
                    status_code INTEGER,
                    latency_ms REAL NOT NULL,
                    error TEXT,
                    created_at TEXT NOT NULL,
                    proxy_id TEXT,
                    proxy_mode TEXT NOT NULL DEFAULT 'direct',
                    session_id TEXT,
                    retry_after_seconds INTEGER,
                    rate_limit_scope TEXT,
                    retry_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            history_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(request_history)")
            }
            if "proxy_id" not in history_columns:
                connection.execute("ALTER TABLE request_history ADD COLUMN proxy_id TEXT")
            if "proxy_mode" not in history_columns:
                connection.execute(
                    "ALTER TABLE request_history ADD COLUMN proxy_mode TEXT NOT NULL DEFAULT 'direct'"
                )
            if "session_id" not in history_columns:
                connection.execute("ALTER TABLE request_history ADD COLUMN session_id TEXT")
            if "retry_after_seconds" not in history_columns:
                connection.execute("ALTER TABLE request_history ADD COLUMN retry_after_seconds INTEGER")
            if "rate_limit_scope" not in history_columns:
                connection.execute("ALTER TABLE request_history ADD COLUMN rate_limit_scope TEXT")
            if "retry_count" not in history_columns:
                connection.execute(
                    "ALTER TABLE request_history ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0"
                )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS request_history_created_at "
                "ON request_history(created_at DESC, request_id DESC)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS rate_limit_events (
                    event_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL REFERENCES request_history(request_id) ON DELETE CASCADE,
                    attempt_number INTEGER NOT NULL CHECK(attempt_number >= 1),
                    target_host TEXT NOT NULL,
                    status_code INTEGER NOT NULL CHECK(status_code IN (403, 429)),
                    latency_ms REAL NOT NULL,
                    retry_after_seconds INTEGER,
                    rate_limit_scope TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE(request_id, attempt_number)
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS rate_limit_events_created_at "
                "ON rate_limit_events(created_at DESC, event_id DESC)"
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO rate_limit_events
                    (event_id, request_id, attempt_number, target_host, status_code,
                     latency_ms, retry_after_seconds, rate_limit_scope, created_at)
                SELECT 'legacy:' || request_id, request_id, 1, target_host, status_code,
                       latency_ms, retry_after_seconds, rate_limit_scope, created_at
                FROM request_history WHERE status_code IN (403, 429)
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS proxies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    protocol TEXT NOT NULL CHECK(protocol IN ('http', 'https', 'socks5')),
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
                    credential_ref TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_configs (
                    provider TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(provider_configs)")}
            for column in PROVIDER_FIELDS:
                if column not in columns:
                    connection.execute(f"ALTER TABLE provider_configs ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
            legacy_fields = {"fg", "sign"} & columns
            if legacy_fields:
                assignments = ", ".join(f"{column} = ''" for column in sorted(legacy_fields))
                conditions = " OR ".join(f"{column} != ''" for column in sorted(legacy_fields))
                connection.execute(
                    f"UPDATE provider_configs SET {assignments} WHERE {conditions}"
                )
            existing_sessions = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'sessions'"
            ).fetchone()
            session_table_sql = existing_sessions["sql"] if existing_sessions else None
            session_proxy_rows = []
            if existing_sessions is None:
                connection.execute(
                    """
                    CREATE TABLE sessions (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        mode TEXT NOT NULL CHECK(mode IN ('direct', 'fixed', 'sticky', 'rotation', 'auto_rotation')),
                        proxy_id TEXT REFERENCES proxies(id) ON DELETE SET NULL,
                        proxy_name TEXT,
                        started_at TEXT NOT NULL,
                        ended_at TEXT,
                        rotation_count INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
            elif "'auto_rotation'" not in session_table_sql:
                session_columns = {
                    row["name"] for row in connection.execute("PRAGMA table_info(sessions)")
                }
                has_session_proxies = connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_proxies'"
                ).fetchone()
                if has_session_proxies:
                    session_proxy_rows = [
                        dict(row) for row in connection.execute(
                            "SELECT session_id, proxy_id, proxy_name, position FROM session_proxies"
                        )
                    ]
                    connection.execute("DROP TABLE session_proxies")
                connection.execute("DROP INDEX IF EXISTS sessions_started_at")
                connection.execute("DROP TABLE IF EXISTS sessions_v2")
                connection.execute(
                    """
                    CREATE TABLE sessions_v2 (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        mode TEXT NOT NULL CHECK(mode IN ('direct', 'fixed', 'sticky', 'rotation', 'auto_rotation')),
                        proxy_id TEXT REFERENCES proxies(id) ON DELETE SET NULL,
                        proxy_name TEXT,
                        started_at TEXT NOT NULL,
                        ended_at TEXT,
                        rotation_count INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                rotation_count = "rotation_count" if "rotation_count" in session_columns else "0"
                connection.execute(
                    f"""
                    INSERT INTO sessions_v2
                        (id, name, mode, proxy_id, proxy_name, started_at, ended_at, rotation_count)
                    SELECT id, name, mode, proxy_id, proxy_name, started_at, ended_at, {rotation_count}
                    FROM sessions
                    """
                )
                connection.execute("DROP TABLE sessions")
                connection.execute("ALTER TABLE sessions_v2 RENAME TO sessions")
            else:
                session_columns = {
                    row["name"] for row in connection.execute("PRAGMA table_info(sessions)")
                }
                if "rotation_count" not in session_columns:
                    connection.execute(
                        "ALTER TABLE sessions ADD COLUMN rotation_count INTEGER NOT NULL DEFAULT 0"
                    )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessions_started_at "
                "ON sessions(started_at DESC, id DESC)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS session_proxies (
                    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    proxy_id TEXT NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
                    proxy_name TEXT NOT NULL,
                    position INTEGER NOT NULL CHECK(position >= 0),
                    PRIMARY KEY(session_id, proxy_id),
                    UNIQUE(session_id, position)
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS session_proxies_proxy "
                "ON session_proxies(proxy_id, session_id)"
            )
            if session_proxy_rows:
                connection.executemany(
                    """
                    INSERT INTO session_proxies (session_id, proxy_id, proxy_name, position)
                    VALUES (?, ?, ?, ?)
                    """,
                    [
                        (row["session_id"], row["proxy_id"], row["proxy_name"], row["position"])
                        for row in session_proxy_rows
                    ],
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS proxy_health (
                    check_id TEXT PRIMARY KEY,
                    proxy_id TEXT NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
                    status TEXT NOT NULL CHECK(status IN ('healthy', 'degraded', 'unavailable')),
                    status_code INTEGER,
                    latency_ms REAL NOT NULL,
                    error TEXT,
                    checked_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS proxy_health_checked_at "
                "ON proxy_health(proxy_id, checked_at DESC, check_id DESC)"
            )

    @staticmethod
    def _as_dict(row):
        return dict(row) if row is not None else None

    @staticmethod
    def _insert_rate_limit_event(connection, event):
        connection.execute(
            """
            INSERT INTO rate_limit_events
                (event_id, request_id, attempt_number, target_host, status_code,
                 latency_ms, retry_after_seconds, rate_limit_scope, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.get("event_id", uuid.uuid4().hex),
                event["request_id"],
                event["attempt_number"],
                event["target_host"],
                event["status_code"],
                event["latency_ms"],
                event.get("retry_after_seconds"),
                event.get("rate_limit_scope"),
                event["created_at"],
            ),
        )

    def record(self, entry, rate_limit_events=()):
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO request_history
                    (request_id, method, target_host, status_code, latency_ms, error,
                     created_at, proxy_id, proxy_mode, session_id, retry_after_seconds,
                     rate_limit_scope, retry_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["request_id"],
                    entry["method"],
                    entry["target_host"],
                    entry["status_code"],
                    entry["latency_ms"],
                    entry["error"],
                    entry["created_at"],
                    entry.get("proxy_id"),
                    entry.get("proxy_mode", "direct"),
                    entry.get("session_id"),
                    entry.get("retry_after_seconds"),
                    entry.get("rate_limit_scope"),
                    entry.get("retry_count", 0),
                ),
            )
            for event in rate_limit_events:
                self._insert_rate_limit_event(connection, event)

    def record_rate_limit_event(self, event):
        with self._connection() as connection:
            self._insert_rate_limit_event(connection, event)

    def get(self, request_id):
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT request_id, method, target_host, status_code, latency_ms, error,
                       created_at, proxy_id, proxy_mode, session_id, retry_after_seconds,
                       rate_limit_scope, retry_count
                FROM request_history WHERE request_id = ?
                """,
                (request_id,),
            ).fetchone()
        return self._as_dict(row)

    def list(self, limit=50, offset=0):
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT request_id, method, target_host, status_code, latency_ms, error,
                       created_at, proxy_id, proxy_mode, session_id, retry_after_seconds,
                       rate_limit_scope, retry_count
                FROM request_history
                ORDER BY created_at DESC, request_id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [self._as_dict(row) for row in rows]

    def rate_limit_summary(self, since, window_seconds):
        with self._connection() as connection:
            totals = connection.execute(
                """
                SELECT COUNT(*) AS request_count,
                       SUM(CASE WHEN COALESCE(status_code, 0) >= 400 OR error IS NOT NULL
                                THEN 1 ELSE 0 END) AS errors,
                       AVG(latency_ms) AS average_latency_ms,
                       SUM(retry_count) AS retries
                FROM request_history
                WHERE created_at >= ?
                """,
                (since,),
            ).fetchone()
            event_totals = connection.execute(
                """
                SELECT SUM(CASE WHEN status_code = 429 THEN 1 ELSE 0 END) AS responses_429,
                       SUM(CASE WHEN status_code = 403 THEN 1 ELSE 0 END) AS responses_403,
                       COUNT(DISTINCT CASE WHEN status_code = 429 THEN request_id END)
                           AS requests_with_429,
                       SUM(CASE WHEN retry_after_seconds IS NOT NULL THEN 1 ELSE 0 END)
                           AS retry_after_observations
                FROM rate_limit_events
                WHERE created_at >= ?
                """,
                (since,),
            ).fetchone()
            events = connection.execute(
                """
                SELECT e.request_id, e.attempt_number, e.target_host, e.status_code,
                       e.latency_ms, e.retry_after_seconds, e.rate_limit_scope, e.created_at,
                       h.proxy_id, h.proxy_mode, h.session_id
                FROM rate_limit_events e
                JOIN request_history h ON h.request_id = e.request_id
                WHERE e.created_at >= ?
                ORDER BY e.created_at DESC, e.event_id DESC
                LIMIT 25
                """,
                (since,),
            ).fetchall()
            scopes = connection.execute(
                """
                SELECT rate_limit_scope, COUNT(*) AS count
                FROM rate_limit_events
                WHERE created_at >= ? AND status_code = 429
                  AND rate_limit_scope IS NOT NULL
                GROUP BY rate_limit_scope
                """,
                (since,),
            ).fetchall()
            latest = connection.execute(
                """
                SELECT retry_after_seconds, created_at
                FROM rate_limit_events
                WHERE created_at >= ? AND retry_after_seconds IS NOT NULL
                ORDER BY created_at DESC, event_id DESC
                LIMIT 1
                """,
                (since,),
            ).fetchone()
            last_rate_limit = connection.execute(
                """
                SELECT created_at FROM rate_limit_events
                WHERE created_at >= ? AND status_code = 429
                ORDER BY created_at DESC, event_id DESC
                LIMIT 1
                """,
                (since,),
            ).fetchone()

        request_count = totals["request_count"]
        retries = totals["retries"] or 0
        upstream_attempts = request_count + retries
        responses_429 = event_totals["responses_429"] or 0
        responses_403 = event_totals["responses_403"] or 0
        requests_with_429 = event_totals["requests_with_429"] or 0
        errors = totals["errors"] or 0
        return {
            "window_seconds": window_seconds,
            "requests": request_count,
            "upstream_attempts": upstream_attempts,
            "http_429": responses_429,
            "http_403": responses_403,
            "requests_with_429": requests_with_429,
            "errors": errors,
            "retries": retries,
            "requests_per_minute": round(upstream_attempts * 60 / window_seconds, 2),
            "rate_limit_rate_percent": round(requests_with_429 * 100 / request_count, 2)
                if request_count else 0,
            "error_rate_percent": round(errors * 100 / request_count, 2) if request_count else 0,
            "average_latency_ms": round(totals["average_latency_ms"], 1)
                if totals["average_latency_ms"] is not None else None,
            "retry_after_observations": event_totals["retry_after_observations"] or 0,
            "latest_retry_after_seconds": latest["retry_after_seconds"] if latest else None,
            "latest_retry_after_at": latest["created_at"] if latest else None,
            "last_rate_limit_at": last_rate_limit["created_at"] if last_rate_limit else None,
            "scope_counts": {row["rate_limit_scope"]: row["count"] for row in scopes},
            "events": [self._as_dict(row) for row in events],
        }

    def clear(self):
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM request_history")
            return cursor.rowcount

    def save_provider(self, provider, hostname, updated_at, **fields):
        values = [fields.get(name, "") for name in PROVIDER_FIELDS]
        with self._connection() as connection:
            connection.execute(
                f"""
                INSERT INTO provider_configs (provider, hostname, updated_at, {", ".join(PROVIDER_FIELDS)})
                VALUES (?, ?, ?, {", ".join("?" * len(PROVIDER_FIELDS))})
                ON CONFLICT(provider) DO UPDATE SET hostname = excluded.hostname, updated_at = excluded.updated_at,
                    {", ".join(f"{name} = excluded.{name}" for name in PROVIDER_FIELDS)}
                """,
                (provider, hostname, updated_at, *values),
            )

    def get_provider(self, provider):
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM provider_configs WHERE provider = ?", (provider,)).fetchone()
        return self._as_dict(row)

    def list_providers(self):
        with self._connection() as connection:
            rows = connection.execute("SELECT * FROM provider_configs ORDER BY provider").fetchall()
        return [dict(row) for row in rows]

    def create_proxy(self, proxy):
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO proxies
                    (id, name, protocol, host, port, credential_ref, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proxy["id"],
                    proxy["name"],
                    proxy["protocol"],
                    proxy["host"],
                    proxy["port"],
                    proxy.get("credential_ref"),
                    int(proxy.get("enabled", True)),
                    proxy["created_at"],
                    proxy["updated_at"],
                ),
            )

    def get_proxy_for_use(self, proxy_id):
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM proxies WHERE id = ?", (proxy_id,)).fetchone()
        return self._as_dict(row)

    def list_proxies(self):
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT p.id, p.name, p.protocol, p.host, p.port, p.enabled,
                       (p.credential_ref IS NOT NULL) AS has_credentials,
                       (SELECT h.status FROM proxy_health h WHERE h.proxy_id = p.id
                        ORDER BY h.checked_at DESC, h.rowid DESC LIMIT 1) AS health_status,
                       (SELECT h.status_code FROM proxy_health h WHERE h.proxy_id = p.id
                        ORDER BY h.checked_at DESC, h.rowid DESC LIMIT 1) AS health_status_code,
                       (SELECT h.latency_ms FROM proxy_health h WHERE h.proxy_id = p.id
                        ORDER BY h.checked_at DESC, h.rowid DESC LIMIT 1) AS health_latency_ms,
                       (SELECT h.error FROM proxy_health h WHERE h.proxy_id = p.id
                        ORDER BY h.checked_at DESC, h.rowid DESC LIMIT 1) AS health_error,
                       (SELECT h.checked_at FROM proxy_health h WHERE h.proxy_id = p.id
                        ORDER BY h.checked_at DESC, h.rowid DESC LIMIT 1) AS health_checked_at
                FROM proxies p
                ORDER BY p.created_at DESC, p.id DESC
                """
            ).fetchall()
        return [self._as_dict(row) for row in rows]

    def update_proxy(
        self, proxy_id, *, name, protocol, host, port, enabled, credential_ref, updated_at
    ):
        with self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE proxies
                SET name = ?, protocol = ?, host = ?, port = ?, enabled = ?,
                    credential_ref = ?, updated_at = ?
                WHERE id = ?
                """,
                (name, protocol, host, port, int(enabled), credential_ref, updated_at, proxy_id),
            )
            return cursor.rowcount

    def clear_proxy_credentials(self, proxy_id):
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE proxies SET credential_ref = NULL WHERE id = ?", (proxy_id,)
            )
            return cursor.rowcount

    def delete_proxy(self, proxy_id):
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM proxies WHERE id = ?", (proxy_id,))
            return cursor.rowcount

    def record_proxy_health(self, entry):
        entry = {**entry, "check_id": entry.get("check_id", uuid.uuid4().hex)}
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO proxy_health
                    (check_id, proxy_id, status, status_code, latency_ms, error, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["check_id"],
                    entry["proxy_id"],
                    entry["status"],
                    entry["status_code"],
                    entry["latency_ms"],
                    entry["error"],
                    entry["checked_at"],
                ),
            )
        return entry

    def list_proxy_health(self, proxy_id, limit=50):
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT check_id, proxy_id, status, status_code, latency_ms, error, checked_at
                FROM proxy_health WHERE proxy_id = ?
                ORDER BY checked_at DESC, rowid DESC LIMIT ?
                """,
                (proxy_id, limit),
            ).fetchall()
        return [self._as_dict(row) for row in rows]

    def create_session(self, session):
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO sessions
                    (id, name, mode, proxy_id, proxy_name, started_at, ended_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    session["id"],
                    session["name"],
                    session["mode"],
                    session.get("proxy_id"),
                    session.get("proxy_name"),
                    session["started_at"],
                ),
            )
            for position, proxy in enumerate(session.get("proxy_pool", [])):
                connection.execute(
                    """
                    INSERT INTO session_proxies (session_id, proxy_id, proxy_name, position)
                    VALUES (?, ?, ?, ?)
                    """,
                    (session["id"], proxy["id"], proxy["name"], position),
                )

    def _session_record(self, connection, row):
        session = self._as_dict(row)
        if session is None:
            return None
        pool = connection.execute(
            """
            SELECT proxy_id, proxy_name, position
            FROM session_proxies WHERE session_id = ? ORDER BY position
            """,
            (session["id"],),
        ).fetchall()
        session["proxy_pool"] = [
            {"id": item["proxy_id"], "name": item["proxy_name"], "position": item["position"]}
            for item in pool
        ]
        return session

    def get_session(self, session_id):
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT id, name, mode, proxy_id, proxy_name, started_at, ended_at,
                       rotation_count
                FROM sessions WHERE id = ?
                """,
                (session_id,),
            ).fetchone()
            return self._session_record(connection, row)

    def list_sessions(self, limit=50, active_only=False):
        query = """
            SELECT id, name, mode, proxy_id, proxy_name, started_at, ended_at,
                   rotation_count
            FROM sessions
        """
        if active_only:
            query += " WHERE ended_at IS NULL"
        query += " ORDER BY started_at DESC, id DESC LIMIT ?"
        with self._connection() as connection:
            rows = connection.execute(query, (limit,)).fetchall()
            return [self._session_record(connection, row) for row in rows]

    def rotate_session(self, session_id, expected_proxy_id, proxy_id, proxy_name):
        with self._connection() as connection:
            cursor = connection.execute(
                """
                UPDATE sessions
                SET proxy_id = ?, proxy_name = ?, rotation_count = rotation_count + 1
                WHERE id = ? AND mode IN ('rotation', 'auto_rotation') AND ended_at IS NULL AND proxy_id = ?
                """,
                (proxy_id, proxy_name, session_id, expected_proxy_id),
            )
            return cursor.rowcount

    def close_session(self, session_id, ended_at):
        with self._connection() as connection:
            cursor = connection.execute(
                "UPDATE sessions SET ended_at = ? WHERE id = ? AND ended_at IS NULL",
                (ended_at, session_id),
            )
            return cursor.rowcount

    def active_sessions_for_proxy(self, proxy_id):
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT COUNT(DISTINCT s.id) AS count
                FROM sessions s
                LEFT JOIN session_proxies sp ON sp.session_id = s.id
                WHERE s.ended_at IS NULL AND (s.proxy_id = ? OR sp.proxy_id = ?)
                """,
                (proxy_id, proxy_id),
            ).fetchone()
        return row["count"]
