"""Unit tests for cursor pagination codec and RBAC anti-escalation rules."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest

from app.core.exceptions import BadRequestError, ForbiddenError
from app.core.pagination import decode_cursor, encode_cursor
from app.modules.rbac.service import assert_can_manage_target_role


def test_cursor_roundtrip_and_invalid_rejected() -> None:
    ts = datetime(2026, 12, 31, 14, 30, 0, tzinfo=UTC)
    item_id = uuid.uuid4()

    cursor = encode_cursor(ts, item_id)
    decoded_ts, decoded_id = decode_cursor(cursor)
    assert decoded_ts == ts
    assert decoded_id == item_id

    for bad in ("not-base64!!!", "e30", "eyJ0IjogIm5vdC1hLWRhdGUiLCAiaWQiOiAiMSJ9"):
        with pytest.raises(BadRequestError):
            decode_cursor(bad)


def test_rbac_anti_escalation_rules() -> None:
    # Owner can manage up to Owner (when allowed) or strictly below
    assert_can_manage_target_role(actor_role="owner", target_role="admin")
    assert_can_manage_target_role(
        actor_role="owner", target_role="owner", allow_equal_for_owner=True
    )
    with pytest.raises(ForbiddenError):
        assert_can_manage_target_role(
            actor_role="owner",
            target_role="owner",
            allow_equal_for_owner=False,
        )

    # Admin can manage up to Admin, NEVER Owner
    assert_can_manage_target_role(actor_role="admin", target_role="admin")
    assert_can_manage_target_role(actor_role="admin", target_role="hr")
    with pytest.raises(ForbiddenError):
        assert_can_manage_target_role(actor_role="admin", target_role="owner")

    # HR can manage Employee/Manager ONLY — never HR, Admin, or Owner
    assert_can_manage_target_role(actor_role="hr", target_role="employee")
    assert_can_manage_target_role(actor_role="hr", target_role="manager")
    for forbidden_target in ("hr", "admin", "owner"):
        with pytest.raises(ForbiddenError):
            assert_can_manage_target_role(actor_role="hr", target_role=forbidden_target)

    # Manager and Employee cannot manage any role
    for low_actor in ("manager", "employee"):
        with pytest.raises(ForbiddenError):
            assert_can_manage_target_role(actor_role=low_actor, target_role="employee")
