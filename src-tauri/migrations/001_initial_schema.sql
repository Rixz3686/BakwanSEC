CREATE TABLE IF NOT EXISTS app_permissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_identifier TEXT NOT NULL,
    registry_key_name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    app_type TEXT NOT NULL CHECK (app_type IN ('win32', 'uwp', 'unknown')),
    registry_hive TEXT NOT NULL DEFAULT 'hkcu' CHECK (registry_hive IN ('hkcu', 'hklm')),
    capability TEXT NOT NULL,
    current_status TEXT NOT NULL CHECK (current_status IN ('allow', 'deny', 'orphaned')),
    is_trusted INTEGER NOT NULL DEFAULT 0 CHECK (is_trusted IN (0, 1)),
    last_checked_at TEXT NOT NULL,
    UNIQUE (app_identifier, capability, registry_hive)
);

CREATE TABLE IF NOT EXISTS permission_leases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_permission_id INTEGER NOT NULL,
    revoke_mode TEXT NOT NULL CHECK (revoke_mode IN ('ttl', 'on_exit')),
    expires_at TEXT,
    target_pid INTEGER,
    process_name TEXT,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'cancelled', 'failed')),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    FOREIGN KEY (app_permission_id) REFERENCES app_permissions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_identifier TEXT NOT NULL,
    display_name TEXT NOT NULL,
    capability TEXT NOT NULL,
    action TEXT NOT NULL CHECK (
        action IN (
            'grant_detected',
            'auto_revoked_ttl',
            'auto_revoked_exit',
            'manual_revoked',
            'orphan_detected',
            'orphan_cleaned',
            'trusted_updated'
        )
    ),
    details TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_permission_leases_status
    ON permission_leases(status);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs(created_at DESC);

INSERT OR IGNORE INTO app_settings (key, value, updated_at) VALUES
    ('default_ttl_minutes', '30', CURRENT_TIMESTAMP),
    ('notify_on_new_grant', 'true', CURRENT_TIMESTAMP),
    ('ignore_unmounted_drives', 'true', CURRENT_TIMESTAMP),
    ('orphan_scan_interval_hours', '24', CURRENT_TIMESTAMP);
