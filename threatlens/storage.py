"""Local SQLite persistence for ThreatLens scan history."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

DB_PATH = Path(__file__).resolve().parents[1] / "threatlens.db"


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                input_type TEXT NOT NULL,
                input_preview TEXT NOT NULL,
                category TEXT NOT NULL,
                text_score INTEGER NOT NULL,
                url_score INTEGER,
                risk_score INTEGER NOT NULL,
                risk_band TEXT NOT NULL,
                indicators TEXT NOT NULL,
                model_name TEXT DEFAULT '',
                confidence REAL DEFAULT 0.0
            )
            """
        )
        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        if "model_name" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN model_name TEXT DEFAULT ''")
        if "confidence" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN confidence REAL DEFAULT 0.0")
        conn.commit()


def save_scan(result: dict) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT INTO scans
            (created_at, input_type, input_preview, category, text_score, url_score,
             risk_score, risk_band, indicators, model_name, confidence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                datetime.now(timezone.utc).isoformat(),
                result["input_type"],
                result["input_preview"][:240],
                result["category"],
                int(result["text_score"]),
                result.get("url_score"),
                int(result["risk_score"]),
                result["risk_band"],
                " | ".join(result["indicators"][:12]),
                str(result.get("model_name", "")),
                float(result.get("confidence", 0.0)),
            ),
        )
        conn.commit()


def recent_scans(limit: int = 100) -> list[sqlite3.Row]:
    with connect() as conn:
        return conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()


def scan_summary() -> dict:
    with connect() as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN risk_band = 'High' THEN 1 ELSE 0 END) AS high_count,
                SUM(CASE WHEN risk_band = 'Medium' THEN 1 ELSE 0 END) AS medium_count,
                SUM(CASE WHEN risk_band = 'Low' THEN 1 ELSE 0 END) AS low_count,
                COALESCE(ROUND(AVG(risk_score), 1), 0.0) AS avg_risk
            FROM scans
            """
        ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "high": int(row["high_count"] or 0),
            "medium": int(row["medium_count"] or 0),
            "low": int(row["low_count"] or 0),
            "avg_risk": float(row["avg_risk"] or 0.0),
        }


def clear_history() -> None:
    with connect() as conn:
        conn.execute("DELETE FROM scans")
        conn.commit()
