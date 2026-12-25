"""
Unit, Integration, RFC 6238 Standard Vector, Negative & Security Attack Tests for DT010.
"""
from __future__ import annotations

from src.auth_service import AuthService, POLICIES
from src.totp_core import generate_totp, verify_rfc6238_test_vectors


def test_rfc6238_official_vectors():
    results = verify_rfc6238_test_vectors()
    assert len(results) == 9
    for r in results:
        assert r["passed"] is True, f"Failed RFC 6238 vector: {r}"


def test_enrollment_and_totp_verify_success():
    svc = AuthService(temporary=True, policy=POLICIES["M4_Proposed_Full"])
    enrolled = svc.enroll_user("alice", timestamp=1_700_000_000.0)
    assert len(enrolled["backup_codes"]) == 8
    otp = generate_totp(enrolled["secret_b32"], timestamp=1_700_000_005.0)
    res = svc.verify_user_totp("alice", otp, timestamp=1_700_000_010.0)
    assert res["authenticated"] is True
    svc.close()


def test_replay_attack_blocked_in_proposed_variant():
    svc = AuthService(temporary=True, policy=POLICIES["M4_Proposed_Full"])
    enrolled = svc.enroll_user("bob", timestamp=1_700_000_000.0)
    otp = generate_totp(enrolled["secret_b32"], timestamp=1_700_000_002.0)

    first = svc.verify_user_totp("bob", otp, timestamp=1_700_000_003.0)
    assert first["authenticated"] is True

    # Attacker replays exact same OTP 2 seconds later within same 30s window
    replay = svc.verify_user_totp("bob", otp, timestamp=1_700_000_005.0, ip_addr="10.0.0.99")
    assert replay["authenticated"] is False
    assert replay["reason"] == "REPLAY_DETECTED"
    svc.close()


def test_clock_skew_tolerance_vs_baseline():
    # Client clock is +28s ahead crossing into next 30s boundary
    ts_en = 1_700_000_010.0
    client_ts = 1_700_000_042.0  # Counter = 56666668
    server_ts = 1_700_000_012.0  # Counter = 56666667 - 1 = 56666666

    base = AuthService(temporary=True, policy=POLICIES["M1_Baseline_FixedLock"])
    e1 = base.enroll_user("u1", timestamp=ts_en)
    otp1 = generate_totp(e1["secret_b32"], timestamp=client_ts)
    assert base.verify_user_totp("u1", otp1, timestamp=server_ts)["authenticated"] is False
    base.close()

    prop = AuthService(temporary=True, policy=POLICIES["M4_Proposed_Full"])
    e2 = prop.enroll_user("u1", timestamp=ts_en)
    otp2 = generate_totp(e2["secret_b32"], timestamp=client_ts)
    assert prop.verify_user_totp("u1", otp2, timestamp=server_ts)["authenticated"] is True
    prop.close()


def test_backup_code_one_time_use_and_revocation():
    svc = AuthService(temporary=True, policy=POLICIES["M4_Proposed_Full"])
    enrolled = svc.enroll_user("charlie", timestamp=1_700_000_000.0)
    bcode = enrolled["backup_codes"][0]

    r1 = svc.recover_with_backup_code("charlie", bcode, timestamp=1_700_000_100.0)
    assert r1["authenticated"] is True
    assert r1["remaining_backup_codes"] == 7

    # Second attempt with same backup code must be rejected
    r2 = svc.recover_with_backup_code("charlie", bcode, timestamp=1_700_000_105.0)
    assert r2["authenticated"] is False
    assert r2["reason"] == "BACKUP_CODE_ALREADY_USED"
    svc.close()


def test_progressive_lockout_blocks_brute_force():
    svc = AuthService(temporary=True, policy=POLICIES["M4_Proposed_Full"])
    svc.enroll_user("david", timestamp=1_700_000_000.0)

    t = 1_700_000_010.0
    # 3 wrong attempts trigger first progressive cooldown (15s)
    for i in range(3):
        r = svc.verify_user_totp("david", f"{i:06d}", timestamp=t + i, ip_addr="192.168.1.50")
    assert r["locked"] is True

    # Immediate 4th attempt is blocked by rate limiter even if attacker guesses valid code
    blocked = svc.verify_user_totp("david", "123456", timestamp=t + 4, ip_addr="192.168.1.50")
    assert blocked["authenticated"] is False
    assert blocked["locked"] is True
    svc.close()


def test_audit_log_redaction_and_tamper_detection():
    svc = AuthService(temporary=True, policy=POLICIES["M4_Proposed_Full"])
    enrolled = svc.enroll_user("eve", timestamp=1_700_000_000.0)
    svc.verify_user_totp("eve", "999999", timestamp=1_700_000_005.0)

    # Ensure plaintext secret and OTP never appear in audit_logs
    logs = svc.get_recent_audit_logs(10)
    for row in logs:
        assert enrolled["secret_b32"] not in row["detail_masked"]
        assert "999999" not in row["detail_masked"]

    valid_before, _ = svc.verify_audit_chain()
    assert valid_before is True

    # Simulate attacker tampering with SQLite audit_logs table directly
    svc.execute("UPDATE dbo.audit_logs SET outcome = 'SUCCESS' WHERE event_type = 'VERIFY_TOTP'")
    svc.conn.commit()

    valid_after, bad_id = svc.verify_audit_chain()
    assert valid_after is False
    assert bad_id is not None
    svc.close()
