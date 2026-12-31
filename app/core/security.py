"""Applied cryptography toolkit matching Veltro Blueprint Section 05.

Primitive separation:
- Argon2id: user passwords (memory-hard, slow, auto-rehash)
- SHA-256: opaque DB-stored tokens (256-bit CSPRNG entropy)
- HMAC-SHA256: CSRF double-submit verification & signed payloads (constant-time)
- AES-256-GCM: reversible encryption at rest (TOTP secrets, PII, webhook secrets)
- Ed25519 (EdDSA): asymmetric short-lived access & MFA challenge JWTs
- TOTP (RFC 6238): 2FA codes + SVG QR provisioning + 8 hashed backup codes
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt
import pyotp
import qrcode
import qrcode.image.svg
from argon2 import PasswordHasher as Argon2PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import Settings

BACKUP_CODE_COUNT = 8
_NONCE_BYTES = 12


# ── Password Hashing (Argon2id) ───────────────────────────────────────────────


class PasswordService:
    """Argon2id password hasher with transparent rehash check & dummy timing guard."""

    def __init__(self) -> None:
        # OWASP-aligned Argon2id defaults (memory-hard, fast enough for interactive login)
        self._hasher = Argon2PasswordHasher(
            time_cost=3,
            memory_cost=65536,  # 64 MiB
            parallelism=2,
        )
        # Precomputed dummy hash used when email doesn't exist (prevents timing enumeration)
        self._dummy_hash: str = self._hasher.hash(secrets.token_urlsafe(32))

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password_hash: str, password: str) -> bool:
        try:
            return self._hasher.verify(password_hash, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def verify_dummy(self, password: str) -> None:
        """Execute a constant-shape Argon2id check when a user record is absent."""
        self.verify(self._dummy_hash, password)

    def needs_rehash(self, password_hash: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(password_hash)
        except InvalidHashError:
            return True


# ── Field Encryption (AES-256-GCM w/ Key-ID Prefix) ───────────────────────────


class FieldCipher:
    """Authenticated encryption at rest (`{key_id}:{b64(nonce || ciphertext || tag)}`)."""

    def __init__(self, *, key_b64: str, key_id: str = "k1") -> None:
        key_bytes = base64.b64decode(key_b64.encode("ascii"))
        if len(key_bytes) != 32:
            raise ValueError("AES-256-GCM key must be exactly 32 bytes")
        self._key_id = key_id
        self._keyring: dict[str, AESGCM] = {key_id: AESGCM(key_bytes)}

    @classmethod
    def from_settings(cls, settings: Settings) -> FieldCipher:
        return cls(
            key_b64=settings.ENCRYPTION_KEY.get_secret_value(),
            key_id=settings.ENCRYPTION_KEY_ID,
        )

    def encrypt(self, plaintext: str, *, associated_data: bytes | None = None) -> str:
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._keyring[self._key_id].encrypt(
            nonce,
            plaintext.encode("utf-8"),
            associated_data,
        )
        encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{self._key_id}:{encoded}"

    def decrypt(self, token: str, *, associated_data: bytes | None = None) -> str:
        key_id, sep, encoded = token.partition(":")
        if not sep or key_id not in self._keyring:
            raise ValueError("Unknown encryption key ID or malformed ciphertext")
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        if len(raw) <= _NONCE_BYTES:
            raise ValueError("Ciphertext is truncated")
        nonce, ciphertext = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
        try:
            plaintext = self._keyring[key_id].decrypt(nonce, ciphertext, associated_data)
        except InvalidTag as exc:
            raise ValueError("Encrypted value failed integrity verification") from exc
        return plaintext.decode("utf-8")


# ── Asymmetric JWT Signing (Ed25519 / EdDSA) ──────────────────────────────────


@dataclass(frozen=True)
class AccessTokenClaims:
    user_id: uuid.UUID
    company_id: uuid.UUID
    role: str
    session_id: uuid.UUID
    jti: str
    exp: int


@dataclass(frozen=True)
class MfaChallengeClaims:
    user_id: uuid.UUID
    company_id: uuid.UUID
    jti: str
    exp: int


class TokenError(Exception):
    """Raised when a JWT fails signature, expiry, or claim validation."""


class TokenSigner:
    """Signs and verifies short-lived Ed25519 (EdDSA) access and MFA challenge JWTs."""

    ALGORITHM = "EdDSA"
    ISSUER = "veltro"

    def __init__(self, *, private_key_b64: str, public_key_b64: str) -> None:
        priv_raw = base64.b64decode(private_key_b64.encode("ascii"))
        pub_raw = base64.b64decode(public_key_b64.encode("ascii"))
        priv_key = serialization.load_der_private_key(priv_raw, password=None)
        pub_key = serialization.load_der_public_key(pub_raw)
        if not isinstance(priv_key, Ed25519PrivateKey) or not isinstance(pub_key, Ed25519PublicKey):
            raise ValueError("TokenSigner requires valid Ed25519 keypair")
        self._private_key = priv_key
        self._public_key = pub_key

    @classmethod
    def from_settings(cls, settings: Settings) -> TokenSigner:
        return cls(
            private_key_b64=settings.ED25519_PRIVATE_KEY.get_secret_value(),
            public_key_b64=settings.ED25519_PUBLIC_KEY,
        )

    def create_access_token(
        self,
        *,
        user_id: uuid.UUID,
        company_id: uuid.UUID,
        role: str,
        session_id: uuid.UUID,
        ttl_seconds: int = 900,
    ) -> str:
        now = int(time.time())
        payload: dict[str, Any] = {
            "iss": self.ISSUER,
            "typ": "access",
            "sub": str(user_id),
            "cid": str(company_id),
            "role": role,
            "sid": str(session_id),
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + ttl_seconds,
        }
        return jwt.encode(payload, self._private_key, algorithm=self.ALGORITHM)

    def verify_access_token(self, token: str) -> AccessTokenClaims:
        payload = self._decode(token, expected_typ="access")
        try:
            return AccessTokenClaims(
                user_id=uuid.UUID(payload["sub"]),
                company_id=uuid.UUID(payload["cid"]),
                role=str(payload["role"]),
                session_id=uuid.UUID(payload["sid"]),
                jti=str(payload["jti"]),
                exp=int(payload["exp"]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise TokenError("Malformed access token claims") from exc

    def create_mfa_challenge_token(
        self,
        *,
        user_id: uuid.UUID,
        company_id: uuid.UUID,
        ttl_seconds: int = 300,
    ) -> str:
        now = int(time.time())
        payload: dict[str, Any] = {
            "iss": self.ISSUER,
            "typ": "mfa",
            "sub": str(user_id),
            "cid": str(company_id),
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + ttl_seconds,
        }
        return jwt.encode(payload, self._private_key, algorithm=self.ALGORITHM)

    def verify_mfa_challenge_token(self, token: str) -> MfaChallengeClaims:
        payload = self._decode(token, expected_typ="mfa")
        try:
            return MfaChallengeClaims(
                user_id=uuid.UUID(payload["sub"]),
                company_id=uuid.UUID(payload["cid"]),
                jti=str(payload["jti"]),
                exp=int(payload["exp"]),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise TokenError("Malformed MFA challenge claims") from exc

    def _decode(self, token: str, *, expected_typ: str) -> dict[str, Any]:
        try:
            payload: dict[str, Any] = jwt.decode(
                token,
                self._public_key,
                algorithms=[self.ALGORITHM],
                issuer=self.ISSUER,
                options={"require": ["iss", "typ", "sub", "cid", "jti", "iat", "exp"]},
            )
        except jwt.PyJWTError as exc:
            raise TokenError("Invalid or expired token") from exc
        if payload.get("typ") != expected_typ:
            raise TokenError("Unexpected token type")
        return payload


# ── Opaque Tokens, SHA-256 & HMAC-SHA256 ──────────────────────────────────────


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a URL-safe CSPRNG token (default 256 bits of entropy)."""
    return secrets.token_urlsafe(nbytes)


def sha256_hex(value: str) -> str:
    """Return hex SHA-256 digest for storing high-entropy tokens in PostgreSQL."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sign_hmac_sha256(secret: bytes, message: str) -> str:
    """Compute hex HMAC-SHA256 signature."""
    return hmac.new(secret, message.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac_sha256(secret: bytes, message: str, signature: str) -> bool:
    """Constant-time HMAC-SHA256 verification."""
    expected = sign_hmac_sha256(secret, message)
    return hmac.compare_digest(expected, signature)


# ── Double-Submit Signed CSRF Tokens ──────────────────────────────────────────


def generate_csrf_token(secret_b64: str) -> str:
    """Mint `{nonce}.{hmac_sha256(secret, nonce)}` CSRF token."""
    secret = base64.b64decode(secret_b64.encode("ascii"))
    nonce = secrets.token_urlsafe(24)
    sig = sign_hmac_sha256(secret, f"csrf:{nonce}")
    return f"{nonce}.{sig}"


def verify_csrf_token(secret_b64: str, cookie_token: str | None, header_token: str | None) -> bool:
    """Verify cookie == header (constant-time) AND HMAC signature authenticity."""
    if not cookie_token or not header_token:
        return False
    if not hmac.compare_digest(cookie_token, header_token):
        return False
    nonce, sep, sig = cookie_token.partition(".")
    if not sep or not nonce or not sig:
        return False
    secret = base64.b64decode(secret_b64.encode("ascii"))
    return verify_hmac_sha256(secret, f"csrf:{nonce}", sig)


# ── TOTP 2FA & Backup Recovery Codes ──────────────────────────────────────────


def generate_totp_secret() -> str:
    """Generate a base32 RFC 6238 TOTP secret."""
    return pyotp.random_base32()


def build_totp_uri(*, secret: str, email: str, issuer: str = "Veltro") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def build_totp_qr_svg_data_uri(otpauth_uri: str) -> str:
    """Render provisioning QR code as a crisp inline SVG data URI (no Pillow needed)."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def verify_totp_code(
    secret: str,
    code: str,
    *,
    last_used_step: int | None = None,
    now_ts: int | None = None,
    valid_window: int = 1,
) -> tuple[bool, int | None]:
    """Verify 6-digit TOTP code with ±1 window tolerance and anti-replay step check."""
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False, None

    ts = now_ts if now_ts is not None else int(time.time())
    totp = pyotp.TOTP(secret)
    interval = totp.interval
    current_step = ts // interval

    for offset in range(-valid_window, valid_window + 1):
        step = current_step + offset
        if last_used_step is not None and step <= last_used_step:
            continue
        candidate = totp.generate_otp(step)
        if hmac.compare_digest(candidate, cleaned):
            return True, step
    return False, None


def generate_backup_codes(count: int = BACKUP_CODE_COUNT) -> list[str]:
    """Generate human-readable single-use backup codes formatted `XXXX-XXXX`."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # omits ambiguous 0/O/1/I
    codes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(8))
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def normalize_backup_code(code: str) -> str:
    """Normalize backup code for SHA-256 hashing/comparison."""
    return code.strip().upper().replace("-", "").replace(" ", "")
