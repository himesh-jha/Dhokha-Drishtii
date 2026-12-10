-- Plain, portable SQL (works on SQLite now; PostgreSQL needs only AUTOINCREMENT -> SERIAL / IDENTITY).
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id   TEXT NOT NULL,
    url         TEXT NOT NULL,
    domain      TEXT NOT NULL,
    score       INTEGER NOT NULL,
    level       TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_client ON scans (client_id, created_at);

CREATE TABLE IF NOT EXISTS community_reports (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    url        TEXT NOT NULL,
    domain     TEXT NOT NULL,
    category   TEXT NOT NULL,
    note       TEXT,
    status     TEXT NOT NULL DEFAULT 'pending',   -- pending | confirmed | rejected
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_domain ON community_reports (domain, status);

CREATE TABLE IF NOT EXISTS contact_messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    email      TEXT NOT NULL,
    message    TEXT NOT NULL,
    created_at TEXT NOT NULL
);
