"""Keyset cursor pagination utilities (base64url JSON envelope, zero OFFSET drift)."""

from __future__ import annotations

import base64
import binascii
import json
import uuid
from datetime import datetime

from pydantic import BaseModel

from app.core.exceptions import BadRequestError


class CursorPage[T](BaseModel):
    """Standard keyset pagination response envelope matching blueprint Section 08."""

    items: list[T]
    next_cursor: str | None
    has_more: bool
    limit: int


def encode_cursor(timestamp: datetime, item_id: uuid.UUID) -> str:
    """Encode (created_at, id) keyset tuple into an opaque URL-safe cursor string."""
    payload = {"t": timestamp.isoformat(), "id": str(item_id)}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    """Decode and strictly validate an opaque keyset cursor."""
    padded = cursor + "=" * (-len(cursor) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or "t" not in data or "id" not in data:
            raise ValueError("Missing cursor keys")
        ts = datetime.fromisoformat(str(data["t"]))
        item_id = uuid.UUID(str(data["id"]))
    except (binascii.Error, UnicodeDecodeError, ValueError, TypeError) as exc:
        raise BadRequestError("Invalid pagination cursor.", slug="invalid-cursor") from exc
    return ts, item_id
