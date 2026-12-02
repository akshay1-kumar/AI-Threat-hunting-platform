"""SQLite-backed result cache and lookup history (standard library only)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.threat_intelligence.base import ReputationResult, Verdict


DEFAULT_DB_PATH = Path(
    os.environ.get("THREAT_INTEL_DB_PATH")
    or Path(__file__).resolve().parents[2] / "results" / "threat_intel" / "cti.sqlite3"
)
DEFAULT_TTL = timedelta(hours=24)
# Failures are not cached for long so a fixed outage or new key takes effect.
CACHEABLE_VERDICTS = {
    Verdict.MALICIOUS,
    Verdict.SUSPICIOUS,
    Verdict.NOT_FLAGGED,
    Verdict.UNKNOWN,
    Verdict.UNSUPPORTED,
}


class ThreatIntelStore:
    def __init__(self, path: str | Path = DEFAULT_DB_PATH, *, ttl: timedelta = DEFAULT_TTL):
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(str(path), check_same_thread=False)
        with self._connection:
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS cache (
                    provider TEXT NOT NULL,
                    indicator_key TEXT NOT NULL,
                    stored_at TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    PRIMARY KEY (provider, indicator_key)
                )"""
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    looked_up_at TEXT NOT NULL,
                    indicator TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    confidence REAL,
                    from_cache INTEGER NOT NULL,
                    source TEXT NOT NULL
                )"""
            )

    def get(self, provider: str, indicator_key: str, *, now: datetime | None = None):
        now = now or datetime.now(timezone.utc)
        with self._lock:
            row = self._connection.execute(
                "SELECT stored_at, result_json FROM cache WHERE provider=? AND indicator_key=?",
                (provider, indicator_key),
            ).fetchone()
        if row is None:
            return None
        stored_at = datetime.fromisoformat(row[0])
        if now - stored_at > self.ttl:
            return None
        result = ReputationResult.from_dict(json.loads(row[1]))
        result.from_cache = True
        return result

    def put(self, indicator_key: str, result: ReputationResult, *, now: datetime | None = None):
        if result.verdict not in CACHEABLE_VERDICTS:
            return
        now = now or datetime.now(timezone.utc)
        payload = result.to_dict()
        payload["from_cache"] = False
        with self._lock, self._connection:
            self._connection.execute(
                "INSERT OR REPLACE INTO cache VALUES (?, ?, ?, ?)",
                (result.provider, indicator_key, now.isoformat(), json.dumps(payload)),
            )

    def record_history(self, result: ReputationResult, *, source: str) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """INSERT INTO history (looked_up_at, indicator, indicator_type, provider,
                   verdict, confidence, from_cache, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    result.indicator,
                    result.indicator_type,
                    result.provider,
                    result.verdict.value,
                    result.confidence,
                    int(result.from_cache),
                    source,
                ),
            )

    def history(self, limit: int = 200) -> list[dict]:
        with self._lock:
            cursor = self._connection.execute(
                """SELECT looked_up_at, indicator, indicator_type, provider, verdict,
                   confidence, from_cache, source FROM history ORDER BY id DESC LIMIT ?""",
                (int(limit),),
            )
            columns = [description[0] for description in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def clear_cache(self) -> None:
        with self._lock, self._connection:
            self._connection.execute("DELETE FROM cache")

    def close(self) -> None:
        self._connection.close()
