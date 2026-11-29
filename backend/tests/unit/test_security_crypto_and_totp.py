"""Unit tests for bcrypt hashing, EnvelopeCrypto AEAD + rotation, TOTP MFA, and log redaction."""

from __future__ import annotations

import logging

import pytest

from app.core.logging import SecretRedactionFilter
from app.core.security import (
    EnvelopeCrypto,
    generate_current_totp,
    generate_totp_secret,
    hash_password,
    sign_webhook_payload,
    verify_password,
    verify_totp_code,
)


def test_password_hashing_and_verification():
    pw = "Correct-Horse-Battery-Staple-2026!"
    hashed = hash_password(pw)
    assert hashed != pw
    assert verify_password(pw, hashed) is True
    assert verify_password("wrong-password", hashed) is False


def test_envelope_crypto_aad_binding_and_rotation():
    crypto = EnvelopeCrypto()
    secret = {"role_arn": "arn:aws:iam::123456789012:role/Scanner", "external_id": "ext-999"}
    token = crypto.encrypt_json(secret, aad="org-1")
    assert "ext-999" not in token
    assert crypto.decrypt_json(token, aad="org-1") == secret

    # Cross-tenant AAD mismatch must fail authentication tag verification
    with pytest.raises(Exception):
        crypto.decrypt_json(token, aad="org-2")

    rotated = crypto.rotate_envelope(token, aad="org-1")
    assert crypto.decrypt_json(rotated, aad="org-1") == secret


def test_totp_generation_and_verification():
    secret = generate_totp_secret()
    code = generate_current_totp(secret, timestamp=1_700_000_000)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp_code(secret, code, timestamp=1_700_000_000) is True
    assert verify_totp_code(secret, "000000", timestamp=1_700_000_000) is False


def test_webhook_hmac_and_log_secret_redaction():
    sig = sign_webhook_payload("whsec_test_123", b'{"event":"alert"}', "1700000000")
    assert sig.startswith("t=1700000000,v1=")

    filt = SecretRedactionFilter()
    rec = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Connected using Bearer secretJwtTokenValue123 and aws_secret_access_key=TopSecret999",
        args=(),
        exc_info=None,
    )
    filt.filter(rec)
    assert "secretJwtTokenValue123" not in rec.msg
    assert "TopSecret999" not in rec.msg
