import os
import sqlite3
import time
from typing import Any, Dict, List, Optional


class StateDB:
    def __init__(self, db_path: str):
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS active_containments (
                    target TEXT PRIMARY KEY,
                    playbook TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    mitre_id TEXT NOT NULL DEFAULT 'T0000',
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(active_containments)").fetchall()
            }
            if "mitre_id" not in cols:
                conn.execute(
                    "ALTER TABLE active_containments ADD COLUMN mitre_id TEXT NOT NULL DEFAULT 'T0000'"
                )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_approvals (
                    approval_id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity INTEGER NOT NULL,
                    playbook TEXT NOT NULL,
                    target TEXT NOT NULL,
                    src_ip TEXT,
                    host_ip TEXT,
                    description TEXT,
                    mitre_id TEXT NOT NULL,
                    mitre_name TEXT NOT NULL,
                    intel_summary TEXT,
                    created_at REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                )
                """
            )
            conn.commit()

    def is_target_contained(self, target: str) -> bool:
        now = time.time()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT expires_at FROM active_containments WHERE target = ?",
                (target,),
            ).fetchone()
            return bool(row and row["expires_at"] > now)

    def add_containment(
        self,
        target: str,
        playbook: str,
        alert_id: str,
        category: str,
        mitre_id: str,
        ttl_seconds: int,
    ) -> Dict[str, Any]:
        now = time.time()
        expires_at = now + ttl_seconds
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO active_containments
                (target, playbook, alert_id, category, mitre_id, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (target, playbook, alert_id, category, mitre_id, now, expires_at),
            )
            conn.commit()
        return {
            "target": target,
            "playbook": playbook,
            "alert_id": alert_id,
            "category": category,
            "mitre_id": mitre_id,
            "created_at": now,
            "expires_at": expires_at,
        }

    def remove_containment(self, target: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM active_containments WHERE target = ?",
                (target,),
            ).fetchone()
            if not row:
                return None
            conn.execute("DELETE FROM active_containments WHERE target = ?", (target,))
            conn.commit()
            return dict(row)

    def list_active_containments(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM active_containments ORDER BY created_at DESC"
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["remaining_seconds"] = max(0, int(round(item["expires_at"] - now)))
                results.append(item)
            return results

    def get_expired_containments(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM active_containments WHERE expires_at <= ?",
                (now,),
            ).fetchall()
            return [dict(r) for r in rows]

    def has_pending_approval(self, target: str, playbook: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT approval_id FROM pending_approvals
                WHERE target = ? AND playbook = ? AND status = 'pending'
                """,
                (target, playbook),
            ).fetchone()
            return row is not None

    def create_pending_approval(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO pending_approvals
                (approval_id, alert_id, category, severity, playbook, target,
                 src_ip, host_ip, description, mitre_id, mitre_name, intel_summary,
                 created_at, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
                """,
                (
                    record["approval_id"],
                    record["alert_id"],
                    record["category"],
                    record["severity"],
                    record["playbook"],
                    record["target"],
                    record.get("src_ip"),
                    record.get("host_ip"),
                    record.get("description", ""),
                    record["mitre_id"],
                    record["mitre_name"],
                    record.get("intel_summary", ""),
                    record["created_at"],
                ),
            )
            conn.commit()
        return record

    def get_pending_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_pending_approvals(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM pending_approvals
                WHERE status = 'pending'
                ORDER BY created_at DESC
                """
            ).fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["wait_seconds"] = max(0, int(round(now - item["created_at"])))
                results.append(item)
            return results

    def resolve_pending_approval(self, approval_id: str, status: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ? AND status = 'pending'",
                (approval_id,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE pending_approvals SET status = ? WHERE approval_id = ?",
                (status, approval_id),
            )
            conn.commit()
            updated = dict(row)
            updated["status"] = status
            return updated

    def get_approval_counts(self) -> Dict[str, int]:
        counts = {"pending": 0, "approved": 0, "rejected": 0}
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM pending_approvals GROUP BY status"
            ).fetchall()
            for r in rows:
                st = str(r["status"])
                counts[st] = int(r["cnt"])
        return counts
