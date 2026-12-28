CREATE TABLE IF NOT EXISTS security_checks (
    check_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('secure', 'warning', 'critical', 'unknown', 'not_applicable')),
    observed_value TEXT NOT NULL,
    expected_value TEXT NOT NULL,
    explanation TEXT NOT NULL,
    risk TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    modified_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('baseline', 'modified', 'missing')),
    last_hash TEXT NOT NULL,
    last_checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    confidence TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'resolved')),
    summary TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS collector_status (
    name TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('ok', 'degraded', 'error')),
    last_run_at TEXT NOT NULL,
    message TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_status
    ON incidents(status);

CREATE TABLE IF NOT EXISTS firewall_rules_managed (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_name TEXT NOT NULL UNIQUE,
    app_path TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('in', 'out')),
    action TEXT NOT NULL CHECK (action IN ('block')),
    status TEXT NOT NULL CHECK (status IN ('active', 'rolled_back')),
    created_at TEXT NOT NULL,
    rolled_back_at TEXT
);
