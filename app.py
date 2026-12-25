"""
Interactive Flask Prototype & REST API for DT010:
TOTP Registration (Enrollment), Verification, Backup Codes Recovery, Rate Limiting & Tamper-Evident Audit Log.
Run locally:
    .venv\\Scripts\\python.exe app.py
"""
from __future__ import annotations

import os
import sqlite3
import time

from flask import Flask, g, jsonify, render_template, request

from src.auth_service import AuthService
from src.database import DEFAULT_DB
from src.totp_core import generate_totp, totp_counter

app = Flask(__name__)
app.config["DATABASE"] = os.environ.get("DT010_DB_PATH") or DEFAULT_DB


def get_service():
    if "service" not in g:
        g.service = AuthService(db_path=app.config["DATABASE"])
    return g.service


@app.teardown_appcontext
def close_service(_error):
    service = g.pop("service", None)
    if service:
        service.close()


@app.before_request
def validate_username():
    if request.path.startswith("/api/"):
        data = request.args if request.method == "GET" else request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Expected JSON object"), 400
        username = data.get("username", "")
        if not isinstance(username, str) or len(username) > 128 or any(0xD800 <= ord(ch) <= 0xDFFF for ch in username):
            return jsonify(error="Invalid username"), 400


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/enroll")
def api_enroll():
    body = request.get_json(force=True) or {}
    username = (body.get("username") or "").strip()
    if not username:
        return jsonify({"error": "Missing username"}), 400
    try:
        res = get_service().enroll_user(username=username, ip_addr=request.remote_addr or "127.0.0.1")
        response = jsonify(res)
        response.cache_control.no_store = True
        return response, 201
    except sqlite3.IntegrityError as exc:
        if "UNIQUE constraint failed: users.username" not in str(exc):
            raise
        return jsonify({"error": "USERNAME_TAKEN"}), 409


@app.get("/api/debug_otp")
def api_debug_otp():
    """Lab helper endpoint (local demo only) to display current RFC 6238 OTP for enrolled user."""
    username = (request.args.get("username") or "").strip()
    row = get_service().conn.execute("SELECT user_id, secret_b32 FROM users WHERE username = ?", (username,)).fetchone()
    if not row:
        return jsonify({"error": "User not enrolled"}), 404
    now = time.time()
    otp = generate_totp(row["secret_b32"], timestamp=now)
    used = get_service().conn.execute(
        "SELECT 1 FROM used_totp_tokens WHERE user_id = ? AND time_counter = ?",
        (row["user_id"], totp_counter(now)),
    ).fetchone()
    response = jsonify({
        "username": username,
        "otp": otp,
        "already_used": used is not None,
        "remaining_sec_in_window": 30 - (int(now) % 30),
        "remaining_ms": 30_000 - (int(now * 1000) % 30_000),
    })
    response.cache_control.no_store = True
    return response


@app.post("/api/verify")
def api_verify():
    body = request.get_json(force=True) or {}
    username = (body.get("username") or "").strip()
    otp_code = (body.get("otp_code") or "").strip()
    skew_sec = float(body.get("skew_sec") or 0.0)
    ts = time.time() + skew_sec
    res = get_service().verify_user_totp(
        username=username,
        otp_code=otp_code,
        timestamp=ts,
        ip_addr=request.remote_addr or "127.0.0.1",
    )
    status = 200 if res.get("authenticated") else (429 if res.get("locked") else 401)
    return jsonify(res), status


@app.post("/api/recover")
def api_recover():
    body = request.get_json(force=True) or {}
    username = (body.get("username") or "").strip()
    backup_code = (body.get("backup_code") or "").strip()
    res = get_service().recover_with_backup_code(
        username=username,
        backup_code=backup_code,
        ip_addr=request.remote_addr or "127.0.0.1",
    )
    status = 200 if res.get("authenticated") else (429 if res.get("locked") else 401)
    return jsonify(res), status


@app.get("/api/audit")
def api_audit():
    valid, tampered_id = get_service().verify_audit_chain()
    logs = get_service().get_recent_audit_logs(limit=30)
    return jsonify({"chain_valid": valid, "tampered_id": tampered_id, "logs": logs})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
