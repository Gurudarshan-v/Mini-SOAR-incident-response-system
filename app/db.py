import json
import sqlite3
from pathlib import Path
from typing import Optional
import app.config as config


def _get_conn() -> sqlite3.Connection:
    db_file = Path(config.DB_PATH)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_file), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Creates tables for active containments and cooldowns if they do not exist."""
    with _get_conn() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS active_containments (
                target TEXT PRIMARY KEY,
                playbook TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                category TEXT NOT NULL,
                reason TEXT NOT NULL,
                mode TEXT NOT NULL,
                threat_intel_json TEXT,
                created_at TEXT NOT NULL,
                expires_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cooldowns (
                playbook TEXT NOT NULL,
                target TEXT NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (playbook, target)
            )
            """
        )


def get_cooldown(playbook: str, target: str) -> Optional[float]:
    init_db()
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT expires_at FROM cooldowns WHERE playbook = ? AND target = ?",
            (playbook, target),
        ).fetchone()
        return float(row["expires_at"]) if row else None


def set_cooldown(playbook: str, target: str, expires_at: float) -> None:
    init_db()
    with _get_conn() as conn:
        conn.execute(
            """
            INSERT INTO cooldowns (playbook, target, expires_at)
            VALUES (?, ?, ?)
            ON CONFLICT(playbook, target) DO UPDATE SET expires_at = excluded.expires_at
            """,
            (playbook, target, expires_at),
        )


def delete_cooldown(playbook: str, target: str) -> None:
    init_db()
    with _get_conn() as conn:
        conn.execute(
            "DELETE FROM cooldowns WHERE playbook = ? AND target = ?",
            (playbook, target),
        )


def upsert_containment(record: dict) -> None:
    init_db()
    intel_json = json.dumps(record["threat_intel"]) if record.get("threat_intel") else None
    with _get_conn() as conn:
        conn.execute(
            """
            INSERT INTO active_containments (
                target, playbook, alert_id, category, reason, mode,
                threat_intel_json, created_at, expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target) DO UPDATE SET
                playbook = excluded.playbook,
                alert_id = excluded.alert_id,
                category = excluded.category,
                reason = excluded.reason,
                mode = excluded.mode,
                threat_intel_json = excluded.threat_intel_json,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at
            """,
            (
                record["target"],
                record["playbook"],
                record["alert_id"],
                record["category"],
                record["reason"],
                record["mode"],
                intel_json,
                record["created_at"],
                record["expires_at"],
            ),
        )


def pop_containment(target: str) -> Optional[dict]:
    init_db()
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM active_containments WHERE target = ?",
            (target,),
        ).fetchone()
        if not row:
            return None
        conn.execute("DELETE FROM active_containments WHERE target = ?", (target,))
        item = dict(row)
        intel_raw = item.pop("threat_intel_json", None)
        item["threat_intel"] = json.loads(intel_raw) if intel_raw else None
        return item


def list_active_containments() -> list[dict]:
    init_db()
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM active_containments ORDER BY expires_at ASC"
        ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            intel_raw = item.pop("threat_intel_json", None)
            item["threat_intel"] = json.loads(intel_raw) if intel_raw else None
            results.append(item)
        return results


def get_expired_targets(now: float) -> list[str]:
    init_db()
    with _get_conn() as conn:
        rows = conn.execute(
            "SELECT target FROM active_containments WHERE expires_at <= ?",
            (now,),
        ).fetchall()
        return [row["target"] for row in rows]