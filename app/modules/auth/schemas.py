"""Strict Pydantic v2 request/response DTOs and password hygiene validation for auth."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "password123",
        "password1234",
        "1234567890",
        "12345678901",
        "qwerty12345",
        "letmein1234",
        "welcome1234",
        "admin123456",
        "iloveyou123",
        "changeme123",
        "veltro12345",
    }
)


def validate_strong_password(password: str) -> str:
    """Enforce password hygiene: min 10 chars, letter + digit, not a common password."""
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    if len(password) > 128:
        raise ValueError("Password must be at most 128 characters long.")
    if password.lower().strip() in COMMON_PASSWORDS:
        raise ValueError("Password is too common. Choose a stronger password.")
    has_letter = any(ch.isalpha() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    if not (has_letter and has_digit):
        raise ValueError("Password must contain at least one letter and one digit.")
    return password


def normalize_email(value: str) -> str:
    return value.strip().lower()


# ── Requests ──────────────────────────────────────────────────────────────────


class SignupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    company_name: str = Field(min_length=2, max_length=120)
    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)

    @field_validator("email")
    @classmethod
    def _norm_email(cls, v: EmailStr) -> str:
        return normalize_email(str(v))

    @field_validator("company_name", "full_name")
    @classmethod
    def _strip_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Must contain at least 2 non-whitespace characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def _check_pw(cls, v: str) -> str:
        return validate_strong_password(v)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _norm_email(cls, v: EmailStr) -> str:
        return normalize_email(str(v))


class MfaVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mfa_token: str = Field(min_length=16, max_length=2048)
    code: str = Field(min_length=6, max_length=16)


class VerifyEmailRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=16, max_length=256)


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr

    @field_validator("email")
    @classmethod
    def _norm_email(cls, v: EmailStr) -> str:
        return normalize_email(str(v))


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def _check_pw(cls, v: str) -> str:
        return validate_strong_password(v)


class TwoFactorEnableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=6, max_length=8)


class TwoFactorDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=16)


# ── Responses ─────────────────────────────────────────────────────────────────


class UserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    company_id: uuid.UUID
    email: str
    full_name: str
    role: str
    email_verified: bool
    totp_enabled: bool


class AuthTokenResponse(BaseModel):
    mfa_required: bool = False
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    user: UserSummary


class MfaChallengeResponse(BaseModel):
    mfa_required: bool = True
    mfa_token: str
    expires_in: int


class TwoFactorSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str
    qr_code_svg: str


class TwoFactorEnableResponse(BaseModel):
    totp_enabled: bool = True
    backup_codes: list[str]


class SessionItem(BaseModel):
    id: uuid.UUID
    user_agent: str | None
    ip_address: str | None
    created_at: datetime
    last_used_at: datetime
    expires_at: datetime
    is_current: bool


class MessageResponse(BaseModel):
    message: str
