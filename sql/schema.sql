CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    secret_b32 TEXT NOT NULL,
    estimated_drift_steps INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0.0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    code_prefix TEXT NOT NULL,
    salt_hex TEXT NOT NULL,
    code_hash_hex TEXT NOT NULL,
    used_at REAL DEFAULT NULL,
    FOREIGN KEY(user_id) REFERENCES users(user_id)
);

CREATE TABLE IF NOT EXISTS used_totp_tokens (
    user_id INTEGER NOT NULL,
    time_counter INTEGER NOT NULL,
    used_at REAL NOT NULL,
    PRIMARY KEY(user_id, time_counter)
);

CREATE TABLE IF NOT EXISTS ip_rate_limits (
    ip_addr TEXT PRIMARY KEY,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    event_type TEXT NOT NULL,
    username TEXT NOT NULL,
    ip_addr TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_masked TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
