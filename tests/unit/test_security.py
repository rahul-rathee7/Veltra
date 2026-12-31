"""Unit tests for Argon2id, AES-256-GCM, Ed25519 JWTs, HMAC, CSRF, TOTP & backup codes."""

from __future__ import annotations

import base64
import secrets
import time
import uuid

import pyotp
import pytest

from app.core.security import (
    FieldCipher,
    PasswordService,
    TokenError,
    TokenSigner,
    build_totp_qr_svg_data_uri,
    build_totp_uri,
    generate_backup_codes,
    generate_csrf_token,
    generate_opaque_token,
    generate_totp_secret,
    normalize_backup_code,
    sha256_hex,
    sign_hmac_sha256,
    verify_csrf_token,
    verify_hmac_sha256,
    verify_totp_code,
)
from tests.conftest import make_test_crypto_env


def test_argon2id_hash_verify_and_dummy() -> None:
    svc = PasswordService()
    pw_hash = svc.hash("Str0ngVeltroPass!")
    assert pw_hash.startswith("$argon2id$")
    assert svc.verify(pw_hash, "Str0ngVeltroPass!") is True
    assert svc.verify(pw_hash, "WrongPassword123") is False
    assert svc.needs_rehash(pw_hash) is False
    svc.verify_dummy("anything")  # must not raise


def test_aes_256_gcm_roundtrip_aad_and_tamper_detection() -> None:
    key_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    cipher = FieldCipher(key_b64=key_b64, key_id="k1")

    token = cipher.encrypt("SECRET-TOTP-VALUE", associated_data=b"totp:user1")
    assert token.startswith("k1:")
    assert "SECRET-TOTP-VALUE" not in token
    assert cipher.decrypt(token, associated_data=b"totp:user1") == "SECRET-TOTP-VALUE"

    # Wrong AAD fails integrity check
    with pytest.raises(ValueError, match="integrity"):
        cipher.decrypt(token, associated_data=b"totp:user2")

    # Tampered ciphertext fails integrity check
    flipped = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
    with pytest.raises(ValueError, match="integrity"):
        cipher.decrypt(flipped, associated_data=b"totp:user1")

    # Unknown key ID fails cleanly
    with pytest.raises(ValueError, match="Unknown encryption key ID"):
        cipher.decrypt("k99:AAAA", associated_data=b"totp:user1")


def test_ed25519_access_and_mfa_token_type_separation() -> None:
    crypto = make_test_crypto_env()
    signer = TokenSigner(
        private_key_b64=crypto["ED25519_PRIVATE_KEY"],
        public_key_b64=crypto["ED25519_PUBLIC_KEY"],
    )
    uid, cid, sid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    access = signer.create_access_token(
        user_id=uid,
        company_id=cid,
        role="owner",
        session_id=sid,
        ttl_seconds=60,
    )
    claims = signer.verify_access_token(access)
    assert claims.user_id == uid
    assert claims.company_id == cid
    assert claims.role == "owner"
    assert claims.session_id == sid

    # Cannot pass access token where MFA challenge token is expected
    with pytest.raises(TokenError):
        signer.verify_mfa_challenge_token(access)

    mfa = signer.create_mfa_challenge_token(user_id=uid, company_id=cid, ttl_seconds=60)
    mfa_claims = signer.verify_mfa_challenge_token(mfa)
    assert mfa_claims.user_id == uid
    assert mfa_claims.company_id == cid

    # Cannot pass MFA challenge token where access token is expected
    with pytest.raises(TokenError):
        signer.verify_access_token(mfa)

    # Expired token rejected
    expired = signer.create_access_token(
        user_id=uid,
        company_id=cid,
        role="owner",
        session_id=sid,
        ttl_seconds=-5,
    )
    with pytest.raises(TokenError):
        signer.verify_access_token(expired)


def test_opaque_tokens_sha256_hmac_and_csrf() -> None:
    tok = generate_opaque_token()
    assert len(tok) >= 40
    assert len(sha256_hex(tok)) == 64

    sig = sign_hmac_sha256(b"secret", "12345.body")
    assert verify_hmac_sha256(b"secret", "12345.body", sig) is True
    assert verify_hmac_sha256(b"secret", "12345.tampered", sig) is False

    csrf_secret = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    csrf = generate_csrf_token(csrf_secret)
    assert verify_csrf_token(csrf_secret, csrf, csrf) is True
    assert verify_csrf_token(csrf_secret, csrf, "wrong") is False
    assert verify_csrf_token(csrf_secret, None, csrf) is False
    assert verify_csrf_token(csrf_secret, "fake.sig", "fake.sig") is False


def test_totp_verification_anti_replay_qr_and_backup_codes() -> None:
    secret = generate_totp_secret()
    uri = build_totp_uri(secret=secret, email="founder@acme.io")
    assert uri.startswith("otpauth://totp/")
    qr = build_totp_qr_svg_data_uri(uri)
    assert qr.startswith("data:image/svg+xml;base64,")

    now = int(time.time())
    code = pyotp.TOTP(secret).at(now)

    ok, step = verify_totp_code(secret, code, now_ts=now)
    assert ok is True
    assert step is not None

    # Replay of same step is rejected
    ok_replay, _ = verify_totp_code(secret, code, last_used_step=step, now_ts=now)
    assert ok_replay is False

    codes = generate_backup_codes()
    assert len(codes) == 8
    assert all(len(c) == 9 and c[4] == "-" for c in codes)
    assert len(normalize_backup_code(codes[0])) == 8
