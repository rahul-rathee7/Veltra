"""Unit tests for Phase 2 auth DTO validation and password hygiene rules."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.modules.auth.schemas import SignupRequest, validate_strong_password


def test_signup_normalizes_email_and_strips_names() -> None:
    req = SignupRequest(
        company_name="  Acme AI  ",
        full_name="  Alice Founder  ",
        email="  Alice@Acme.IO  ",
        password="Str0ngPassword!",
    )
    assert req.company_name == "Acme AI"
    assert req.full_name == "Alice Founder"
    assert req.email == "alice@acme.io"


@pytest.mark.parametrize(
    "weak_pw",
    [
        "Short1!",
        "password123",
        "onlyletterslong",
        "1234567890123",
        "Admin123456",
    ],
)
def test_rejects_weak_passwords(weak_pw: str) -> None:
    with pytest.raises(ValueError):
        validate_strong_password(weak_pw)


def test_signup_forbids_extra_fields_like_role_or_company_id() -> None:
    with pytest.raises(ValidationError):
        SignupRequest(
            company_name="Acme",
            full_name="Alice",
            email="alice@acme.io",
            password="Str0ngPassword!",
            company_id="00000000-0000-0000-0000-000000000000",  # type: ignore[call-arg]
        )
