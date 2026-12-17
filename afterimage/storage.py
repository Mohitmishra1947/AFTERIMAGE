"""SQLite persistence layer with WAL mode and zlib payload compression."""

from __future__ import annotations

import json
import sqlite3
import zlib
from pathlib import Path
from typing import Any


class ScanStore:
    """Stores scan summaries and zlib-compressed Reality Graph payloads in SQLite."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    project_name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    source_mode TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    payload_json BLOB NOT NULL
                )
                """
            )
            conn.commit()

    def save_scan(self, scan_dict: dict[str, Any]) -> None:
        compact_summary = json.dumps(scan_dict["summary"], separators=(",", ":"))
        compact_payload = json.dumps(scan_dict, separators=(",", ":")).encode("utf-8")
        compressed_payload = zlib.compress(compact_payload, level=6)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                (scan_id, project_name, created_at, source_mode, summary_json, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_dict["scan_id"],
                    scan_dict["project_name"],
                    scan_dict["created_at"],
                    scan_dict["source_mode"],
                    compact_summary,
                    compressed_payload,
                ),
            )
            conn.commit()

    def list_scans(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, project_name, created_at, source_mode, summary_json
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "scan_id": row["scan_id"],
                "project_name": row["project_name"],
                "created_at": row["created_at"],
                "source_mode": row["source_mode"],
                "summary": json.loads(row["summary_json"]),
            }
            for row in rows
        ]

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM scans WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        if not row:
            return None
        raw = row["payload_json"]
        if isinstance(raw, (bytes, bytearray)):
            try:
                raw = zlib.decompress(raw).decode("utf-8")
            except zlib.error:
                raw = raw.decode("utf-8")
        return json.loads(raw)

    def delete_scan(self, scan_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            conn.commit()
            return cur.rowcount > 0
