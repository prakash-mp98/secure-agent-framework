import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class AuditEntry:
    event_type: str
    actor_id: str
    details: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)
    previous_hash: str = ""
    entry_hash: str = ""

    def compute_hash(self) -> str:
        payload = json.dumps(
            {
                "event_type": self.event_type,
                "actor_id": self.actor_id,
                "details": self.details,
                "timestamp": self.timestamp,
                "previous_hash": self.previous_hash,
            },
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode()).hexdigest()


_GENESIS_HASH = "0" * 64

_DDL = """
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type    TEXT    NOT NULL,
    actor_id      TEXT    NOT NULL,
    details       TEXT    NOT NULL,
    timestamp     REAL    NOT NULL,
    previous_hash TEXT    NOT NULL,
    entry_hash    TEXT    NOT NULL
)
"""


class AuditLog:
    """Hash-chained, tamper-evident audit log backed by SQLite."""

    def __init__(self, db_path: str = ":memory:"):
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(_DDL)
        self._conn.commit()
        self._last_hash: str = _GENESIS_HASH

    # ------------------------------------------------------------------

    def log(self, event_type: str, actor_id: str, details: Dict[str, Any]) -> AuditEntry:
        entry = AuditEntry(
            event_type=event_type,
            actor_id=actor_id,
            details=details,
            previous_hash=self._last_hash,
        )
        entry.entry_hash = entry.compute_hash()
        self._last_hash = entry.entry_hash

        self._conn.execute(
            "INSERT INTO audit_log (event_type, actor_id, details, timestamp, previous_hash, entry_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                entry.event_type,
                entry.actor_id,
                json.dumps(entry.details),
                entry.timestamp,
                entry.previous_hash,
                entry.entry_hash,
            ),
        )
        self._conn.commit()
        return entry

    def verify_integrity(self) -> bool:
        """Walk the chain and confirm no entry has been altered."""
        rows = self._conn.execute(
            "SELECT event_type, actor_id, details, timestamp, previous_hash, entry_hash "
            "FROM audit_log ORDER BY id"
        ).fetchall()

        prev = _GENESIS_HASH
        for row in rows:
            event_type, actor_id, details_str, timestamp, previous_hash, entry_hash = row
            if previous_hash != prev:
                return False
            entry = AuditEntry(
                event_type=event_type,
                actor_id=actor_id,
                details=json.loads(details_str),
                timestamp=timestamp,
                previous_hash=previous_hash,
            )
            if entry.compute_hash() != entry_hash:
                return False
            prev = entry_hash
        return True

    def get_entries(self, limit: int = 100) -> List[Dict]:
        rows = self._conn.execute(
            "SELECT event_type, actor_id, details, timestamp, entry_hash "
            "FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "event_type": r[0],
                "actor_id": r[1],
                "details": json.loads(r[2]),
                "timestamp": r[3],
                "entry_hash": r[4][:12] + "...",
            }
            for r in rows
        ]
