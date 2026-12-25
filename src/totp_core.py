"""
RFC 4226 (HOTP) & RFC 6238 (TOTP) Core Implementation.
Compliant with IETF RFC 6238 standard test vectors (Appendix B).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
from typing import Optional, Tuple, List, Dict


DIGEST_MAP = {
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}


def generate_base32_secret(num_bytes: int = 20) -> str:
    """Generate a cryptographic Base32 secret (default 160-bit per RFC 6238)."""
    raw = secrets.token_bytes(num_bytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _decode_base32(secret_b32: str) -> bytes:
    clean = secret_b32.strip().replace(" ", "").upper()
    pad_len = (8 - len(clean) % 8) % 8
    return base64.b32decode(clean + ("=" * pad_len), casefold=True)


def hotp(secret_bytes: bytes, counter: int, digits: int = 6, digest: str = "sha1") -> str:
    """Compute HOTP value per RFC 4226 Section 5.3 (Dynamic Truncation)."""
    if counter < 0:
        raise ValueError("Counter must be non-negative")
    hash_fn = DIGEST_MAP[digest.lower()]
    counter_bytes = struct.pack(">Q", counter)
    mac = hmac.new(secret_bytes, counter_bytes, hash_fn).digest()
    offset = mac[-1] & 0x0F
    binary = (
        ((mac[offset] & 0x7F) << 24)
        | ((mac[offset + 1] & 0xFF) << 16)
        | ((mac[offset + 2] & 0xFF) << 8)
        | (mac[offset + 3] & 0xFF)
    )
    otp_int = binary % (10 ** digits)
    return str(otp_int).zfill(digits)


def totp_counter(timestamp: float, t0: int = 0, step: int = 30) -> int:
    """Calculate time counter T = floor((T_current - T0) / X)."""
    return int((int(timestamp) - t0) // step)


def generate_totp(
    secret_b32: str,
    timestamp: Optional[float] = None,
    step: int = 30,
    digits: int = 6,
    digest: str = "sha1",
    t0: int = 0,
) -> str:
    """Generate a TOTP token from a Base32-encoded secret."""
    if timestamp is None:
        timestamp = time.time()
    secret_bytes = _decode_base32(secret_b32)
    counter = totp_counter(timestamp, t0=t0, step=step)
    return hotp(secret_bytes, counter, digits=digits, digest=digest)


def verify_totp(
    secret_b32: str,
    code: str,
    timestamp: Optional[float] = None,
    step: int = 30,
    window: int = 0,
    drift_steps: int = 0,
    digits: int = 6,
    digest: str = "sha1",
    t0: int = 0,
) -> Tuple[bool, Optional[int], Optional[int]]:
    """
    Verify a TOTP code in constant time across [center - window, center + window].
    Returns (is_valid, matched_counter, observed_offset_from_server).
    """
    if timestamp is None:
        timestamp = time.time()
    candidate = (code or "").strip()
    if len(candidate) != digits or not candidate.isdigit():
        return False, None, None

    secret_bytes = _decode_base32(secret_b32)
    server_counter = totp_counter(timestamp, t0=t0, step=step)
    center_counter = server_counter + drift_steps

    # Check center first, then outwards (-1, +1, -2, +2...)
    offsets = [0]
    for w in range(1, window + 1):
        offsets.extend([-w, w])

    matched = False
    matched_counter: Optional[int] = None
    observed_delta: Optional[int] = None

    for delta in offsets:
        c = center_counter + delta
        if c < 0:
            continue
        expected = hotp(secret_bytes, c, digits=digits, digest=digest)
        if hmac.compare_digest(expected, candidate) and not matched:
            matched = True
            matched_counter = c
            observed_delta = c - server_counter

    return matched, matched_counter, observed_delta


def build_otpauth_uri(
    secret_b32: str,
    account_name: str,
    issuer: str = "DT010-AuthLab",
    step: int = 30,
    digits: int = 6,
    digest: str = "SHA1",
) -> str:
    """Build standard Key URI Format for Authenticator apps (Google/Microsoft Authenticator)."""
    label = urllib.parse.quote(f"{issuer}:{account_name}")
    params = urllib.parse.urlencode({
        "secret": secret_b32,
        "issuer": issuer,
        "algorithm": digest.upper(),
        "digits": digits,
        "period": step,
    })
    return f"otpauth://totp/{label}?{params}"


# Official RFC 6238 Appendix B Test Vectors (8-digit TOTP)
RFC6238_SECRETS = {
    "sha1": b"12345678901234567890",
    "sha256": b"12345678901234567890123456789012",
    "sha512": b"1234567890123456789012345678901234567890123456789012345678901234",
}

RFC6238_VECTORS = [
    (59, "sha1", "94287082"),
    (59, "sha256", "46119246"),
    (59, "sha512", "90693936"),
    (1111111109, "sha1", "07081804"),
    (1111111111, "sha1", "14050471"),
    (1234567890, "sha1", "89005924"),
    (1234567890, "sha256", "91819424"),
    (2000000000, "sha1", "69279037"),
    (20000000000, "sha1", "65353130"),
]


def verify_rfc6238_test_vectors() -> List[Dict[str, object]]:
    """Verify implementation against official IETF RFC 6238 Appendix B vectors."""
    results = []
    for ts, mode, expected in RFC6238_VECTORS:
        cnt = totp_counter(ts, t0=0, step=30)
        actual = hotp(RFC6238_SECRETS[mode], cnt, digits=8, digest=mode)
        results.append({
            "timestamp": ts,
            "mode": mode.upper(),
            "expected": expected,
            "actual": actual,
            "passed": hmac.compare_digest(actual, expected),
        })
    return results
