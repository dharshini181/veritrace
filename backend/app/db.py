"""SQLite access and schema."""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'other',
    severity TEXT NOT NULL DEFAULT 'medium',
    incident_date TEXT,
    affected TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    assignee TEXT,
    resolution_type TEXT,
    resolution TEXT,
    resolved_at TEXT,
    false_positive INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    author TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    source_type TEXT NOT NULL,
    filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    mime_guess TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL,
    analysis_status TEXT NOT NULL DEFAULT 'pending',
    trust_status TEXT NOT NULL DEFAULT 'unverified',
    provenance TEXT NOT NULL DEFAULT 'user_upload',
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    original_name TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    reason TEXT NOT NULL,
    received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposures (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    data_type TEXT NOT NULL,
    label TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    method TEXT NOT NULL,
    people_affected INTEGER NOT NULL DEFAULT 1,
    evidence_id TEXT,
    recorded_by TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    UNIQUE (incident_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_exposures_fp ON exposures(fingerprint);

CREATE TABLE IF NOT EXISTS ioc_list (
    indicator TEXT NOT NULL,
    type TEXT NOT NULL,
    label TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'synthetic',
    PRIMARY KEY (indicator, type)
);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    evidence_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    ts TEXT,
    detail TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    classification TEXT NOT NULL,
    evidence_ids TEXT NOT NULL DEFAULT '[]',
    observation_ids TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS services (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    service_type TEXT NOT NULL,
    customer TEXT NOT NULL,
    request TEXT NOT NULL,
    status TEXT NOT NULL,
    contract TEXT NOT NULL,
    pause TEXT,
    fault TEXT,
    limitations TEXT NOT NULL DEFAULT '[]',
    waiver TEXT,
    qa_rounds INTEGER NOT NULL DEFAULT 0,
    outcome TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_tasks (
    service_id TEXT NOT NULL REFERENCES services(id),
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    component TEXT NOT NULL,
    fallback TEXT,
    deps TEXT NOT NULL,
    required TEXT NOT NULL,
    criteria TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 2,
    input TEXT NOT NULL DEFAULT '{}',
    output TEXT NOT NULL DEFAULT '{}',
    error TEXT,
    started_at TEXT,
    finished_at TEXT,
    PRIMARY KEY (service_id, id)
);

CREATE TABLE IF NOT EXISTS service_events (
    service_id TEXT NOT NULL REFERENCES services(id),
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    task_id TEXT,
    detail TEXT NOT NULL,
    PRIMARY KEY (service_id, seq)
);

CREATE TABLE IF NOT EXISTS service_reports (
    service_id TEXT NOT NULL REFERENCES services(id),
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    service_status TEXT NOT NULL,
    digest TEXT NOT NULL,
    json TEXT NOT NULL,
    html TEXT NOT NULL,
    pdf BLOB NOT NULL,
    PRIMARY KEY (service_id, version)
);

CREATE TABLE IF NOT EXISTS service_history (
    service_id TEXT NOT NULL REFERENCES services(id),
    version INTEGER NOT NULL,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    snapshot TEXT NOT NULL,
    PRIMARY KEY (service_id, version)
);

CREATE TABLE IF NOT EXISTS firm_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_runs (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    service_id TEXT,
    mode TEXT NOT NULL,
    model TEXT,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    note TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '{}',
    stats TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS agent_steps (
    run_id TEXT NOT NULL REFERENCES agent_runs(id),
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    tool TEXT,
    input TEXT NOT NULL DEFAULT '{}',
    output TEXT NOT NULL DEFAULT '{}',
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS intake_requests (
    id TEXT PRIMARY KEY,
    receipt TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    link_label TEXT NOT NULL,
    name TEXT NOT NULL,
    contact TEXT NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'received',
    service_id TEXT,
    decided_by TEXT,
    decided_at TEXT,
    decline_reason TEXT,
    incident_id TEXT
);

CREATE TABLE IF NOT EXISTS feed_state (
    link_id INTEGER PRIMARY KEY,
    incident_id TEXT NOT NULL,
    batches INTEGER NOT NULL DEFAULT 0,
    alerted TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    status TEXT NOT NULL,
    sample_size INTEGER NOT NULL,
    seconds REAL NOT NULL,
    result TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlations (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    link_type TEXT NOT NULL,
    classification TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    link_key TEXT NOT NULL,
    obs_a TEXT NOT NULL,
    obs_b TEXT NOT NULL,
    evidence_a TEXT NOT NULL,
    evidence_b TEXT NOT NULL,
    explanation TEXT NOT NULL,
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS reasoning_runs (
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    input_digest TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (incident_id, version)
);

CREATE TABLE IF NOT EXISTS claims (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    text TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'analyst',
    verdict TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS actions (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    template TEXT NOT NULL,
    target TEXT NOT NULL,
    rationale TEXT NOT NULL,
    proposed_by TEXT NOT NULL,
    requested_by TEXT,
    status TEXT NOT NULL,
    gate TEXT NOT NULL,
    reasoning_version INTEGER,
    proposed_at TEXT NOT NULL,
    approval TEXT,
    execution TEXT,
    verification TEXT,
    rollback TEXT,
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS sandbox_state (
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    action_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    applied_at TEXT NOT NULL,
    removed_at TEXT
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    evidence_id TEXT NOT NULL,
    analyzer TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    status TEXT NOT NULL,
    observations INTEGER NOT NULL DEFAULT 0,
    indicators TEXT NOT NULL DEFAULT '[]',
    findings TEXT NOT NULL DEFAULT '[]',
    warnings TEXT NOT NULL DEFAULT '[]',
    errors TEXT NOT NULL DEFAULT '[]',
    timestamp TEXT NOT NULL,
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS review_runs (
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    run_no INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    reasoning_version INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    checks TEXT NOT NULL,
    issues TEXT NOT NULL,
    limitations TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (incident_id, run_no)
);

CREATE TABLE IF NOT EXISTS limitations (
    id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    target TEXT NOT NULL,
    kind TEXT NOT NULL,
    note TEXT NOT NULL,
    acknowledged_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, id)
);

CREATE TABLE IF NOT EXISTS regulatory_cases (
    incident_id TEXT PRIMARY KEY REFERENCES incidents(id),
    inputs TEXT NOT NULL,
    classification TEXT NOT NULL,
    drafts TEXT NOT NULL,
    digest TEXT NOT NULL,
    status TEXT NOT NULL,
    classified_by TEXT NOT NULL,
    classified_at TEXT NOT NULL,
    approved_by TEXT,
    approved_at TEXT,
    approval_note TEXT,
    filings TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS audit_events (
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    PRIMARY KEY (incident_id, seq)
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_READY: set[str] = set()


def _open(path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _ensure_ready(path) -> None:
    """Create the schema the first time an organisation's database is opened in this process."""
    key = str(path)
    if key in _READY:
        return
    from .analysis.ioc import seed_iocs
    from .migrations import migrate

    conn = _open(path)
    try:
        conn.executescript(SCHEMA)
        migrate(conn)
        seed_iocs(conn)
        conn.commit()
    finally:
        conn.close()
    _READY.add(key)


def connect() -> sqlite3.Connection:
    path = config.db_path()
    _ensure_ready(path)
    return _open(path)


@contextmanager
def session():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    _ensure_ready(config.db_path())
