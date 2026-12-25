"""
SQL Server-backed Authentication Prototype & Experimental Framework (DT010).
Implements:
  1. TOTP Enrollment (RFC 6238 secret + otpauth URI + PBKDF2-hashed Backup Codes)
  2. TOTP Verification (Configurable clock-skew window, adaptive drift tracking, one-time replay cache)
  3. Account Recovery (One-time Backup Codes with constant-time check & revocation)
  4. Rate Limiting & Lockout (None / Fixed static threshold / Progressive exponential backoff + IP limit)
  5. Audit Logging (Sensitive data masking + SHA-256 cryptographic hash-chaining & tamper detection)
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from functools import wraps
from typing import Dict, List, Optional, Tuple

import pyodbc

from src.database import connect, create_temp_tables
from src.totp_core import build_otpauth_uri, generate_base32_secret, verify_totp

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuthPolicy:
    name: str
    description: str
    skew_window: int = 1
    adaptive_drift: bool = True
    max_drift_steps: int = 2
    replay_protection: bool = True
    lockout_mode: str = "progressive"  # "none" | "fixed" | "progressive"
    fixed_lock_threshold: int = 3
    fixed_lock_seconds: int = 300
    recovery_one_time: bool = True
    recovery_rate_limit: bool = True
    hash_chain_audit: bool = True
    pbkdf2_iterations: int = 20_000


POLICIES: Dict[str, AuthPolicy] = {
    "M0_Naive_TOTP": AuthPolicy(
        name="M0_Naive_TOTP",
        description="Baseline 0: TOTP thuần (window=0, không rate-limit, không chống replay, log thường)",
        skew_window=0,
        adaptive_drift=False,
        replay_protection=False,
        lockout_mode="none",
        recovery_one_time=True,
        recovery_rate_limit=False,
        hash_chain_audit=False,
    ),
    "M1_Baseline_FixedLock": AuthPolicy(
        name="M1_Baseline_FixedLock",
        description="Baseline 1: TOTP chuẩn RFC 6238 (window=0, khóa cứng 3 lần sai -> 300s, chưa chống replay 30s)",
        skew_window=0,
        adaptive_drift=False,
        replay_protection=False,
        lockout_mode="fixed",
        fixed_lock_threshold=3,
        fixed_lock_seconds=300,
        recovery_one_time=True,
        recovery_rate_limit=True,
        hash_chain_audit=False,
    ),
    "M2_SkewWin1_NoReplay": AuthPolicy(
        name="M2_SkewWin1_NoReplay",
        description="Ablation 1: Mở cửa sổ lệch giờ ±1 bước (±30s) + khóa cứng, nhưng TẮT chống Replay",
        skew_window=1,
        adaptive_drift=False,
        replay_protection=False,
        lockout_mode="fixed",
        fixed_lock_threshold=3,
        fixed_lock_seconds=300,
        recovery_one_time=True,
        recovery_rate_limit=True,
        hash_chain_audit=True,
    ),
    "M3_Replay_FixedLock": AuthPolicy(
        name="M3_Replay_FixedLock",
        description="Ablation 2: Mở cửa sổ ±1 + Chống Replay, nhưng dùng khóa cứng (chưa có Progressive Backoff & Adaptive Drift)",
        skew_window=1,
        adaptive_drift=False,
        replay_protection=True,
        lockout_mode="fixed",
        fixed_lock_threshold=3,
        fixed_lock_seconds=300,
        recovery_one_time=True,
        recovery_rate_limit=True,
        hash_chain_audit=True,
    ),
    "M4_Proposed_Full": AuthPolicy(
        name="M4_Proposed_Full",
        description="Đề xuất (Proposed): Adaptive Skew (±1 + bù trôi đồng hồ) + Replay Cache + Progressive Lockout + Hash-Chained Audit Log",
        skew_window=1,
        adaptive_drift=True,
        max_drift_steps=2,
        replay_protection=True,
        lockout_mode="progressive",
        recovery_one_time=True,
        recovery_rate_limit=True,
        hash_chain_audit=True,
    ),
}


_SENSITIVE_PATTERNS = [
    (re.compile(r"(secret[=:\s]+)[A-Z2-7]{12,}", re.IGNORECASE), r"\1[REDACTED_SECRET]"),
    (re.compile(r"(otp[=:\s]+)\d{6,8}", re.IGNORECASE), r"\1[REDACTED_OTP]"),
    (re.compile(r"(backup_code[=:\s]+)[A-Z0-9\-]{8,}", re.IGNORECASE), r"\1[REDACTED_BACKUP]"),
]


def redact_sensitive(detail: str) -> str:
    """Mask secrets, OTP tokens, and recovery codes before persisting audit logs."""
    masked = detail
    for pattern, repl in _SENSITIVE_PATTERNS:
        masked = pattern.sub(repl, masked)
    return masked


def transaction(action):
    """Commit or roll back one operation, serializing the shared lab audit chain."""
    @wraps(action)
    def wrapped(self, *args, **kwargs):
        with self.conn:
            if not self.temporary:
                self.conn.execute("""
                    DECLARE @status int;
                    EXEC @status = sys.sp_getapplock @Resource='DT010.auth',
                         @LockMode='Exclusive', @LockOwner='Transaction', @LockTimeout=10000;
                    IF @status < 0 THROW 51000, 'DT010 lock timeout', 1;
                """)
            return action(self, *args, **kwargs)
    return wrapped


class AuthService:
    def __init__(self, *, policy: AuthPolicy = POLICIES["M4_Proposed_Full"], temporary: bool = False):
        self.policy = policy
        self.temporary = temporary
        self.conn = connect()
        if temporary:
            create_temp_tables(self.conn)

    def execute(self, sql: str, params=()):
        """Route only static table identifiers. All request values use ODBC parameters."""
        if self.temporary:
            sql = sql.replace("dbo.", "#")
        return self.conn.execute(sql, *params)

    def close(self) -> None:
        self.conn.close()

    def _hash_backup_code(self, raw_code: str, salt_hex: str) -> str:
        normalized = raw_code.strip().upper().replace("-", "")
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            normalized.encode("utf-8"),
            bytes.fromhex(salt_hex),
            self.policy.pbkdf2_iterations,
        )
        return dk.hex()

    def _generate_backup_code_plain(self, rng: Optional[secrets.SystemRandom] = None) -> str:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        gen = rng if rng is not None else secrets
        part1 = "".join(gen.choice(alphabet) for _ in range(4))
        part2 = "".join(gen.choice(alphabet) for _ in range(4))
        return f"{part1}-{part2}"

    def _append_audit_log(
        self,
        ts: float,
        event_type: str,
        username: str,
        ip_addr: str,
        outcome: str,
        detail: str,
    ) -> None:
        safe_detail = redact_sensitive(detail)
        if self.policy.hash_chain_audit:
            row = self.execute("SELECT TOP (1) entry_hash FROM dbo.audit_logs ORDER BY id DESC").fetchone()
            prev_hash = row.entry_hash if row else GENESIS_HASH
            payload = f"{prev_hash}|{ts:.6f}|{event_type}|{username}|{ip_addr}|{outcome}|{safe_detail}"
            entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        else:
            prev_hash = ""
            entry_hash = ""

        self.execute(
            """
            INSERT INTO dbo.audit_logs ([timestamp], event_type, username, ip_addr, outcome, detail_masked, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, event_type, username, ip_addr, outcome, safe_detail, prev_hash, entry_hash),
        )

    def verify_audit_chain(self) -> Tuple[bool, Optional[int]]:
        """Verify cryptographic integrity of the entire audit log table."""
        rows = self.execute("SELECT * FROM dbo.audit_logs ORDER BY id ASC").fetchall()
        expected_prev = GENESIS_HASH
        for r in rows:
            if r.prev_hash != expected_prev:
                return False, r.id
            payload = (
                f"{r.prev_hash}|{r.timestamp:.6f}|{r.event_type}|"
                f"{r.username}|{r.ip_addr}|{r.outcome}|{r.detail_masked}"
            )
            recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(recomputed, r.entry_hash):
                return False, r.id
            expected_prev = r.entry_hash
        return True, None

    @transaction
    def enroll_user(
        self,
        username: str,
        timestamp: Optional[float] = None,
        ip_addr: str = "127.0.0.1",
        num_backup_codes: int = 8,
        secret_override: Optional[str] = None,
    ) -> Dict[str, object]:
        """Register a user for TOTP MFA and issue one-time backup codes."""
        ts = timestamp if timestamp is not None else time.time()
        secret_b32 = secret_override or generate_base32_secret(20)
        uri = build_otpauth_uri(secret_b32, account_name=username)

        user_id = self.execute(
            "INSERT INTO dbo.users (username, secret_b32, created_at) OUTPUT INSERTED.user_id VALUES (?, ?, ?)",
            (username, secret_b32, ts),
        ).fetchval()

        plain_codes: List[str] = []
        for _ in range(num_backup_codes):
            code_plain = self._generate_backup_code_plain()
            norm = code_plain.replace("-", "")
            salt_hex = secrets.token_hex(16)
            code_hash = self._hash_backup_code(norm, salt_hex)
            self.execute(
                """
                INSERT INTO dbo.backup_codes (user_id, code_prefix, salt_hex, code_hash_hex)
                VALUES (?, ?, ?, ?)
                """,
                (user_id, norm[:2], salt_hex, code_hash),
            )
            plain_codes.append(code_plain)

        self._append_audit_log(
            ts,
            "ENROLLMENT",
            username,
            ip_addr,
            "SUCCESS",
            f"Enrolled TOTP secret=[REDACTED_SECRET] with {num_backup_codes} backup codes",
        )
        return {
            "user_id": user_id,
            "username": username,
            "secret_b32": secret_b32,
            "otpauth_uri": uri,
            "backup_codes": plain_codes,
        }

    def _is_locked(self, user_row: pyodbc.Row, ip_addr: str, ts: float) -> Tuple[bool, str, float]:
        if self.policy.lockout_mode == "none":
            return False, "", 0.0

        if user_row.locked_until > ts:
            rem = user_row.locked_until - ts
            return True, "ACCOUNT_LOCKED", rem

        if self.policy.lockout_mode == "progressive":
            ip_row = self.execute(
                "SELECT failed_attempts, locked_until FROM dbo.ip_rate_limits WHERE ip_addr = ?",
                (ip_addr,),
            ).fetchone()
            if ip_row and ip_row.locked_until > ts:
                return True, "IP_RATE_LIMITED", ip_row.locked_until - ts

        return False, "", 0.0

    def _record_failure(self, user_row: pyodbc.Row, ip_addr: str, ts: float) -> Tuple[bool, float]:
        """Update failure counters and apply policy lockout schedule."""
        new_fails = user_row.failed_attempts + 1
        lock_duration = 0.0

        if self.policy.lockout_mode == "fixed":
            if new_fails >= self.policy.fixed_lock_threshold:
                lock_duration = float(self.policy.fixed_lock_seconds)
        elif self.policy.lockout_mode == "progressive":
            # Progressive exponential backoff:
            # 1-2 fails: 0s (absorbs normal user typos without lockout!)
            # 3-4 fails: 15s brief cooldown
            # 5-6 fails: 60s medium cooldown
            # >=7 fails: 300s full lockout
            if new_fails >= 7:
                lock_duration = 300.0
            elif new_fails >= 5:
                lock_duration = 60.0
            elif new_fails >= 3:
                lock_duration = 15.0

            # Track IP-level bursts against credential stuffing / distributed sprays
            ip_row = self.execute(
                "SELECT failed_attempts, locked_until FROM dbo.ip_rate_limits WHERE ip_addr = ?",
                (ip_addr,),
            ).fetchone()
            ip_fails = (ip_row.failed_attempts + 1) if ip_row else 1
            ip_lock_until = ip_row.locked_until if ip_row else 0.0
            if ip_fails >= 15:
                ip_lock_until = max(ip_lock_until, ts + 300.0)
            elif ip_fails >= 10:
                ip_lock_until = max(ip_lock_until, ts + 60.0)
            if ip_row:
                self.execute(
                    "UPDATE dbo.ip_rate_limits SET failed_attempts = ?, locked_until = ? WHERE ip_addr = ?",
                    (ip_fails, ip_lock_until, ip_addr),
                )
            else:
                self.execute(
                    "INSERT INTO dbo.ip_rate_limits (ip_addr, failed_attempts, locked_until) VALUES (?, ?, ?)",
                    (ip_addr, ip_fails, ip_lock_until),
                )

        locked_until = (ts + lock_duration) if lock_duration > 0 else user_row.locked_until
        self.execute(
            "UPDATE dbo.users SET failed_attempts = ?, locked_until = ? WHERE user_id = ?",
            (new_fails, locked_until, user_row.user_id),
        )
        return lock_duration > 0, lock_duration

    def _reset_failures(self, user_id: int, ip_addr: str) -> None:
        self.execute("UPDATE dbo.users SET failed_attempts = 0, locked_until = 0.0 WHERE user_id = ?", (user_id,))
        self.execute("DELETE FROM dbo.ip_rate_limits WHERE ip_addr = ?", (ip_addr,))

    @transaction
    def verify_user_totp(
        self,
        username: str,
        otp_code: str,
        timestamp: Optional[float] = None,
        ip_addr: str = "127.0.0.1",
    ) -> Dict[str, object]:
        """Verify TOTP login attempt with rate limiting, clock-skew handling, and replay cache."""
        ts = timestamp if timestamp is not None else time.time()
        user_row = self.execute("SELECT * FROM dbo.users WHERE username = ?", (username,)).fetchone()
        if not user_row:
            self._append_audit_log(ts, "VERIFY_TOTP", username, ip_addr, "REJECT_UNKNOWN_USER", "otp=[REDACTED_OTP]")
            return {"authenticated": False, "reason": "UNKNOWN_USER", "locked": False}

        locked, lock_reason, rem = self._is_locked(user_row, ip_addr, ts)
        if locked:
            self._append_audit_log(
                ts, "VERIFY_TOTP", username, ip_addr, f"BLOCKED_{lock_reason}", f"Remaining={rem:.1f}s otp=[REDACTED_OTP]"
            )
            return {"authenticated": False, "reason": lock_reason, "locked": True, "retry_after": rem}

        drift = user_row.estimated_drift_steps if self.policy.adaptive_drift else 0
        ok, matched_counter, obs_delta = verify_totp(
            user_row.secret_b32,
            otp_code,
            timestamp=ts,
            window=self.policy.skew_window,
            drift_steps=drift,
        )

        if not ok or matched_counter is None:
            just_locked, dur = self._record_failure(user_row, ip_addr, ts)
            self._append_audit_log(
                ts,
                "VERIFY_TOTP",
                username,
                ip_addr,
                "FAIL_INVALID_OTP",
                f"Invalid otp=[REDACTED_OTP] locked={just_locked} ({dur:.0f}s)",
            )
            return {"authenticated": False, "reason": "INVALID_OTP", "locked": just_locked, "lock_duration": dur}

        # Replay check within TOTP window
        if self.policy.replay_protection:
            used = self.execute(
                "SELECT 1 FROM dbo.used_totp_tokens WHERE user_id = ? AND time_counter = ?",
                (user_row.user_id, matched_counter),
            ).fetchone()
            if used:
                just_locked, dur = self._record_failure(user_row, ip_addr, ts)
                self._append_audit_log(
                    ts,
                    "VERIFY_TOTP",
                    username,
                    ip_addr,
                    "BLOCKED_REPLAY",
                    f"Replay detected for counter={matched_counter} otp=[REDACTED_OTP]",
                )
                return {"authenticated": False, "reason": "REPLAY_DETECTED", "locked": just_locked}

            self.execute(
                "INSERT INTO dbo.used_totp_tokens (user_id, time_counter, used_at) VALUES (?, ?, ?)",
                (user_row.user_id, matched_counter, ts),
            )

        # Update adaptive clock-skew drift estimate (clamped to ±max_drift_steps)
        if self.policy.adaptive_drift and obs_delta is not None:
            clamped = max(-self.policy.max_drift_steps, min(self.policy.max_drift_steps, obs_delta))
            self.execute(
                "UPDATE dbo.users SET estimated_drift_steps = ? WHERE user_id = ?",
                (clamped, user_row.user_id),
            )

        self._reset_failures(user_row.user_id, ip_addr)
        self._append_audit_log(
            ts,
            "VERIFY_TOTP",
            username,
            ip_addr,
            "SUCCESS",
            f"Verified counter={matched_counter} skew_steps={obs_delta}",
        )
        return {
            "authenticated": True,
            "reason": "OK",
            "locked": False,
            "matched_counter": matched_counter,
            "observed_skew_steps": obs_delta,
        }

    @transaction
    def recover_with_backup_code(
        self,
        username: str,
        backup_code: str,
        timestamp: Optional[float] = None,
        ip_addr: str = "127.0.0.1",
    ) -> Dict[str, object]:
        """Authenticate using a one-time backup recovery code."""
        ts = timestamp if timestamp is not None else time.time()
        user_row = self.execute("SELECT * FROM dbo.users WHERE username = ?", (username,)).fetchone()
        if not user_row:
            self._append_audit_log(ts, "RECOVERY", username, ip_addr, "REJECT_UNKNOWN_USER", "backup_code=[REDACTED_BACKUP]")
            return {"authenticated": False, "reason": "UNKNOWN_USER", "locked": False}

        if self.policy.recovery_rate_limit:
            locked, lock_reason, rem = self._is_locked(user_row, ip_addr, ts)
            if locked:
                self._append_audit_log(
                    ts, "RECOVERY", username, ip_addr, f"BLOCKED_{lock_reason}", f"Remaining={rem:.1f}s backup_code=[REDACTED_BACKUP]"
                )
                return {"authenticated": False, "reason": lock_reason, "locked": True, "retry_after": rem}

        norm = (backup_code or "").strip().upper().replace("-", "")
        if len(norm) < 6:
            just_locked, dur = self._record_failure(user_row, ip_addr, ts) if self.policy.recovery_rate_limit else (False, 0.0)
            self._append_audit_log(ts, "RECOVERY", username, ip_addr, "FAIL_FORMAT", "backup_code=[REDACTED_BACKUP]")
            return {"authenticated": False, "reason": "INVALID_BACKUP_CODE", "locked": just_locked}

        # Filter by 2-char prefix to avoid unnecessary PBKDF2 hashing on all 8 codes, while verifying full hash in constant time
        rows = self.execute(
            "SELECT * FROM dbo.backup_codes WHERE user_id = ? AND code_prefix = ?",
            (user_row.user_id, norm[:2]),
        ).fetchall()

        matched_row: Optional[pyodbc.Row] = None
        for r in rows:
            candidate_hash = self._hash_backup_code(norm, r.salt_hex)
            if hmac.compare_digest(candidate_hash, r.code_hash_hex):
                matched_row = r
                break

        if matched_row is None:
            just_locked, dur = self._record_failure(user_row, ip_addr, ts) if self.policy.recovery_rate_limit else (False, 0.0)
            self._append_audit_log(
                ts, "RECOVERY", username, ip_addr, "FAIL_INVALID_BACKUP", "Invalid backup_code=[REDACTED_BACKUP]"
            )
            return {"authenticated": False, "reason": "INVALID_BACKUP_CODE", "locked": just_locked, "lock_duration": dur}

        if matched_row.used_at is not None and self.policy.recovery_one_time:
            just_locked, dur = self._record_failure(user_row, ip_addr, ts) if self.policy.recovery_rate_limit else (False, 0.0)
            self._append_audit_log(
                ts, "RECOVERY", username, ip_addr, "BLOCKED_REUSED_BACKUP", f"Reused backup_code_id={matched_row.id}"
            )
            return {"authenticated": False, "reason": "BACKUP_CODE_ALREADY_USED", "locked": just_locked}

        if self.policy.recovery_one_time:
            self.execute("UPDATE dbo.backup_codes SET used_at = ? WHERE id = ?", (ts, matched_row.id))

        self._reset_failures(user_row.user_id, ip_addr)
        remaining_codes = self.execute(
            "SELECT COUNT(*) AS cnt FROM dbo.backup_codes WHERE user_id = ? AND used_at IS NULL",
            (user_row.user_id,),
        ).fetchval()

        self._append_audit_log(
            ts,
            "RECOVERY",
            username,
            ip_addr,
            "SUCCESS",
            f"Recovered via code_id={matched_row.id} remaining={remaining_codes}",
        )
        return {
            "authenticated": True,
            "reason": "OK",
            "locked": False,
            "remaining_backup_codes": remaining_codes,
        }

    def get_recent_audit_logs(self, limit: int = 50) -> List[Dict[str, object]]:
        cursor = self.execute("SELECT TOP (?) * FROM dbo.audit_logs ORDER BY id DESC", (limit,))
        columns = [column[0] for column in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]
