-- Install in a dedicated DT010 database. Run as a single batch.
IF OBJECT_ID(N'dbo.users', N'U') IS NULL
CREATE TABLE dbo.users (
    user_id INT IDENTITY PRIMARY KEY,
    username NVARCHAR(128) COLLATE Latin1_General_100_BIN2 NOT NULL UNIQUE,
    secret_b32 VARCHAR(128) NOT NULL,
    estimated_drift_steps INT NOT NULL DEFAULT 0,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until FLOAT(53) NOT NULL DEFAULT 0,
    created_at FLOAT(53) NOT NULL
);

IF OBJECT_ID(N'dbo.backup_codes', N'U') IS NULL
CREATE TABLE dbo.backup_codes (
    id INT IDENTITY PRIMARY KEY,
    user_id INT NOT NULL REFERENCES dbo.users(user_id),
    code_prefix CHAR(2) NOT NULL,
    salt_hex CHAR(32) NOT NULL,
    code_hash_hex CHAR(64) NOT NULL,
    used_at FLOAT(53) NULL,
    INDEX ix_backup NONCLUSTERED (user_id, code_prefix)
);

IF OBJECT_ID(N'dbo.used_totp_tokens', N'U') IS NULL
CREATE TABLE dbo.used_totp_tokens (
    user_id INT NOT NULL REFERENCES dbo.users(user_id),
    time_counter BIGINT NOT NULL,
    used_at FLOAT(53) NOT NULL,
    PRIMARY KEY (user_id, time_counter)
);

IF OBJECT_ID(N'dbo.ip_rate_limits', N'U') IS NULL
CREATE TABLE dbo.ip_rate_limits (
    ip_addr VARCHAR(45) PRIMARY KEY,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until FLOAT(53) NOT NULL DEFAULT 0
);

IF OBJECT_ID(N'dbo.audit_logs', N'U') IS NULL
CREATE TABLE dbo.audit_logs (
    id BIGINT IDENTITY PRIMARY KEY,
    [timestamp] FLOAT(53) NOT NULL,
    event_type VARCHAR(40) NOT NULL,
    username NVARCHAR(128) COLLATE Latin1_General_100_BIN2 NOT NULL,
    ip_addr VARCHAR(45) NOT NULL,
    outcome VARCHAR(64) NOT NULL,
    detail_masked NVARCHAR(512) NOT NULL,
    prev_hash VARCHAR(64) NOT NULL,
    entry_hash VARCHAR(64) NOT NULL
);
