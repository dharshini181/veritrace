"""Safe, additive migrations. Existing databases keep their data; only missing columns are added."""
import sqlite3

COLUMNS = {
    "intake_requests": {"incident_id": "TEXT"},
    "incidents": {
        "assignee": "TEXT",
        "resolution_type": "TEXT",
        "resolution": "TEXT",
        "resolved_at": "TEXT",
        "false_positive": "INTEGER NOT NULL DEFAULT 0",
    },
    "evidence": {
        "integrity_status": "TEXT NOT NULL DEFAULT 'pending'",
        "integrity_checked_at": "TEXT",
    },
    "actions": {"requested_by": "TEXT"},
    "claims": {
        "claim_type": "TEXT NOT NULL DEFAULT 'inference'",
        "revision_status": "TEXT NOT NULL DEFAULT 'original'",
        "original_text": "TEXT",
        "reviewer_feedback": "TEXT NOT NULL DEFAULT ''",
    },
}


def migrate(conn: sqlite3.Connection) -> None:
    for table, cols in COLUMNS.items():
        have = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
        for name, ddl in cols.items():
            if name not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
    conn.execute("UPDATE incidents SET status = 'new' WHERE status = 'open'")
