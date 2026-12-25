"""Exercise the guided demo on SQL Server session-local tables."""
from types import SimpleNamespace

import pytest


@pytest.fixture
def demo(monkeypatch):
    import app

    clock = SimpleNamespace(now=1_800_000_000.5)
    monkeypatch.setattr(app, "time", SimpleNamespace(time=lambda: clock.now))
    service = app.AuthService(temporary=True)
    monkeypatch.setattr(app, "get_service", lambda: service)
    with app.app.test_client() as client:
        yield client, clock
    service.close()


def test_web_otp_and_verification(demo):
    client, clock = demo
    page = client.get("/")
    assert page.status_code == 200
    assert "Thực hành xác thực TOTP" in page.get_data(as_text=True)
    assert "Mã TOTP hiện tại" in page.get_data(as_text=True)
    for filename in ("lab.css", "lab.js", "authenticator.svg", "icons.svg"):
        with client.get("/static/" + filename) as response:
            assert response.status_code == 200

    account = {"username": "sinhvien"}
    assert client.post("/api/enroll", json={"username": "x" * 129}).status_code == 400
    assert client.get("/api/debug_otp", query_string=account).status_code == 404
    enrollment = client.post("/api/enroll", json=account)
    assert enrollment.status_code == 201
    assert enrollment.cache_control.no_store
    assert len(enrollment.json["backup_codes"]) == 8
    assert client.post("/api/enroll", json=account).status_code == 409

    def current_otp():
        response = client.get("/api/debug_otp", query_string=account)
        assert response.cache_control.no_store
        return response.json

    token = current_otp()
    assert token["remaining_ms"] == 29_500
    assert token["already_used"] is False
    payload = {**account, "otp_code": token["otp"]}
    assert client.post("/api/verify", json=payload).json["authenticated"]
    assert current_otp()["already_used"] is True
    assert client.post("/api/verify", json=payload).json["reason"] == "REPLAY_DETECTED"
    clock.now += 30
    assert current_otp()["already_used"] is False

    recovery = {**account, "backup_code": enrollment.json["backup_codes"][0]}
    assert client.post("/api/recover", json=recovery).json["remaining_backup_codes"] == 7
    assert client.post("/api/recover", json=recovery).json["reason"] == "BACKUP_CODE_ALREADY_USED"
    history = client.get("/api/audit").json
    assert history["chain_valid"]
    assert [log["event_type"] for log in history["logs"]] == [
        "RECOVERY", "RECOVERY", "VERIFY_TOTP", "VERIFY_TOTP", "ENROLLMENT"
    ]
