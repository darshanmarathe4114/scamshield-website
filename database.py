"""SQLite persistence layer for ScamShield scan history and dashboard metrics."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from common import classify_fake, classify_risk

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "scans.db"
_LOCK = threading.Lock()


class ScanDatabase:
    """Thread-safe SQLite store for scan records."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with _LOCK, contextlib.closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    scanned_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_id_desc ON scans(id DESC)")
            conn.commit()

    def save_scan(self, result: dict[str, Any]) -> int:
        """Persist a scan result and return its inserted row ID."""
        with _LOCK, contextlib.closing(self._connect()) as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (
                    scan_type, target, score, risk_level, verdict,
                    findings_json, metadata_json, scanned_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result["scan_type"],
                    result["target"],
                    int(result["score"]),
                    result["risk_level"],
                    result["verdict"],
                    json.dumps(result.get("findings", [])),
                    json.dumps(result.get("metadata", {})),
                    result["scanned_at"],
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def list_scans(self, *, scan_type: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Fetch recent scans, optionally filtered by type (message or url)."""
        safe_limit = max(1, min(200, int(limit)))
        query = "SELECT * FROM scans"
        params: list[Any] = []
        if scan_type and scan_type in ("message", "url"):
            query += " WHERE scan_type = ?"
            params.append(scan_type)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(safe_limit)

        with _LOCK, contextlib.closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            risk_level, verdict = classify_risk(row["score"])
            is_fake, fake_status, fake_label = classify_fake(row["scan_type"], row["score"])
            items.append(
                {
                    "id": row["id"],
                    "scan_type": row["scan_type"],
                    "target": row["target"],
                    "score": row["score"],
                    "risk_level": risk_level,
                    "is_fake": is_fake,
                    "fake_status": fake_status,
                    "fake_label": fake_label,
                    "verdict": verdict,
                    "findings": json.loads(row["findings_json"]),
                    "metadata": json.loads(row["metadata_json"]),
                    "scanned_at": row["scanned_at"],
                }
            )
        return items

    def delete_scan(self, scan_id: int) -> bool:
        """Delete a single scan record by ID."""
        with _LOCK, contextlib.closing(self._connect()) as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (int(scan_id),))
            conn.commit()
            return cursor.rowcount > 0

    def clear_history(self) -> int:
        """Delete all scan history rows and return the number removed."""
        with _LOCK, contextlib.closing(self._connect()) as conn:
            cursor = conn.execute("DELETE FROM scans")
            conn.commit()
            return cursor.rowcount

    def get_stats(self) -> dict[str, int]:
        """Return aggregate dashboard counts."""
        with _LOCK, contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN score >= 40 THEN 1 ELSE 0 END) AS high_risk,
                    SUM(CASE WHEN score < 40 THEN 1 ELSE 0 END) AS safe,
                    SUM(CASE WHEN scan_type = 'message' THEN 1 ELSE 0 END) AS messages,
                    SUM(CASE WHEN scan_type = 'url' THEN 1 ELSE 0 END) AS urls
                FROM scans
                WHERE scan_type IN ('message', 'url')
                """
            ).fetchone()

        return {
            "total": int(row["total"] or 0),
            "high_risk": int(row["high_risk"] or 0),
            "safe": int(row["safe"] or 0),
            "messages": int(row["messages"] or 0),
            "urls": int(row["urls"] or 0),
        }
