"""Cryptographic utilities: password hashing, JWT tokens, AEAD encryption, and TOTP MFA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import bcrypt
import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import Settings, get_settings


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with per-user salt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against its stored bcrypt hash in constant time."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def hash_token(token: str) -> str:
    """Compute a deterministic SHA-256 hex digest for storing verification/reset/session tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_secure_token(nbytes: int = 32) -> str:
    """Generate a URL-safe cryptographically random token."""
    return secrets.token_urlsafe(nbytes)


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings using constant-time comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class EnvelopeCrypto:
    """Authenticated AEAD (AES-256-GCM) encryption with HKDF-derived per-version keys."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()
        self._keys: dict[str, bytes] = {
            self._settings.credential_key_version: self._derive_key(
                self._settings.credential_encryption_key,
                self._settings.credential_key_version,
            )
        }
        if self._settings.previous_credential_encryption_key:
            self._keys["v0"] = self._derive_key(
                self._settings.previous_credential_encryption_key,
                "v0",
            )

    @staticmethod
    def _derive_key(master_secret: str, version: str) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"cloudsentinel-envelope-salt",
            info=f"cloudsentinel-creds-{version}".encode("utf-8"),
        )
        return hkdf.derive(master_secret.encode("utf-8"))

    def encrypt_json(self, payload: dict[str, Any], aad: str = "") -> str:
        """Encrypt a JSON-serializable dict and bind optional associated authenticated data."""
        version = self._settings.credential_key_version
        key = self._keys[version]
        aes = AESGCM(key)
        nonce = os.urandom(12)
        plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        aad_bytes = aad.encode("utf-8") if aad else None
        ciphertext = aes.encrypt(nonce, plaintext, aad_bytes)
        encoded_nonce = base64.urlsafe_b64encode(nonce).decode("ascii")
        encoded_ct = base64.urlsafe_b64encode(ciphertext).decode("ascii")
        return f"{version}:{encoded_nonce}:{encoded_ct}"

    def decrypt_json(self, token: str, aad: str = "") -> dict[str, Any]:
        """Decrypt an encrypted envelope back into a dictionary."""
        parts = token.split(":", 2)
        if len(parts) != 3:
            raise ValueError("Invalid encrypted credential envelope format")
        version, encoded_nonce, encoded_ct = parts
        key = self._keys.get(version)
        if key is None:
            # Support rotating from a prior key if configured under any non-current label
            if self._settings.previous_credential_encryption_key:
                key = self._derive_key(
                    self._settings.previous_credential_encryption_key, version
                )
            else:
                raise ValueError(f"Unknown encryption key version: {version}")
        aes = AESGCM(key)
        nonce = base64.urlsafe_b64decode(encoded_nonce.encode("ascii"))
        ciphertext = base64.urlsafe_b64decode(encoded_ct.encode("ascii"))
        aad_bytes = aad.encode("utf-8") if aad else None
        plaintext = aes.decrypt(nonce, ciphertext, aad_bytes)
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Decrypted payload is not a JSON object")
        return data

    def rotate_envelope(self, token: str, aad: str = "") -> str:
        """Re-encrypt an existing envelope using the active key version."""
        data = self.decrypt_json(token, aad=aad)
        return self.encrypt_json(data, aad=aad)


def create_access_token(
    subject: str,
    organization_id: str,
    role: str,
    session_id: str,
    extra_claims: dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> tuple[str, str, datetime]:
    """Create a signed short-lived JWT access token. Returns (jwt, jti, expires_at)."""
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=cfg.access_token_expire_minutes)
    jti = generate_secure_token(16)
    payload: dict[str, Any] = {
        "sub": subject,
        "org_id": organization_id,
        "role": role,
        "sid": session_id,
        "jti": jti,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    if extra_claims:
        payload.update(extra_claims)
    encoded = jwt.encode(payload, cfg.jwt_secret_key, algorithm=cfg.jwt_algorithm)
    return encoded, jti, expires_at


def create_refresh_token(
    subject: str,
    organization_id: str,
    session_id: str,
    settings: Settings | None = None,
) -> tuple[str, str, datetime]:
    """Create a signed refresh token. Returns (jwt, jti, expires_at)."""
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=cfg.refresh_token_expire_days)
    jti = generate_secure_token(16)
    payload = {
        "sub": subject,
        "org_id": organization_id,
        "sid": session_id,
        "jti": jti,
        "type": "refresh",
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(payload, cfg.jwt_secret_key, algorithm=cfg.jwt_algorithm)
    return encoded, jti, expires_at


def decode_token(
    token: str,
    expected_type: str | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Decode and validate a JWT token."""
    cfg = settings or get_settings()
    payload = jwt.decode(
        token,
        cfg.jwt_secret_key,
        algorithms=[cfg.jwt_algorithm],
        options={"require": ["exp", "sub", "jti", "type"]},
    )
    if expected_type and payload.get("type") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    return payload


def generate_totp_secret() -> str:
    """Generate a Base32 RFC 6238 TOTP secret (160-bit)."""
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _totp_at(secret: str, counter: int, digits: int = 6) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def generate_current_totp(secret: str, timestamp: int | None = None, period: int = 30) -> str:
    """Compute the 6-digit TOTP code for a given Unix timestamp."""
    ts = int(time.time() if timestamp is None else timestamp)
    return _totp_at(secret, ts // period)


def verify_totp_code(
    secret: str,
    code: str,
    period: int = 30,
    window: int = 1,
    timestamp: int | None = None,
) -> bool:
    """Verify a 6-digit TOTP code allowing ±window time steps."""
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    ts = int(time.time() if timestamp is None else timestamp)
    counter = ts // period
    for delta in range(-window, window + 1):
        expected = _totp_at(secret, counter + delta)
        if hmac.compare_digest(expected, cleaned):
            return True
    return False


def get_totp_provisioning_uri(secret: str, email: str, issuer: str = "CloudSentinel") -> str:
    """Build an otpauth:// provisioning URI compatible with authenticator apps."""
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Generate single-use MFA backup recovery codes."""
    return [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]


def sign_webhook_payload(secret: str, payload_bytes: bytes, timestamp: str) -> str:
    """Compute an HMAC-SHA256 webhook signature over timestamp + '.' + body."""
    signed_content = f"{timestamp}.".encode("utf-8") + payload_bytes
    sig = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={sig}"
