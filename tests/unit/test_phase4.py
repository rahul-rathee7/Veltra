"""Unit tests for Phase 4 leave day math, ETag helper, and Cloudinary URL optimization."""

from __future__ import annotations

from datetime import date

import pytest

from app.core.exceptions import BadRequestError
from app.modules.announcements.router import _compute_etag
from app.modules.leaves.router import calculate_leave_days
from app.modules.media.router import _optimized_delivery_url


def test_calculate_leave_days_and_validation() -> None:
    assert calculate_leave_days(date(2026, 6, 1), date(2026, 6, 1)) == 1
    assert calculate_leave_days(date(2026, 6, 1), date(2026, 6, 3)) == 3

    with pytest.raises(BadRequestError, match="end_date"):
        calculate_leave_days(date(2026, 6, 5), date(2026, 6, 1))

    with pytest.raises(BadRequestError, match="calendar years"):
        calculate_leave_days(date(2026, 12, 30), date(2027, 1, 2))


def test_etag_is_quoted_deterministic_and_sensitive() -> None:
    e1 = _compute_etag('{"items":[]}')
    e2 = _compute_etag('{"items":[]}')
    e3 = _compute_etag('{"items":[1]}')
    assert e1 == e2
    assert e1 != e3
    assert e1.startswith('"') and e1.endswith('"')


def test_cloudinary_optimized_delivery_url() -> None:
    raw = "https://res.cloudinary.com/demo/image/upload/v123/veltro/cid/avatar/pic.png"
    opt = _optimized_delivery_url(raw, "image")
    assert opt == (
        "https://res.cloudinary.com/demo/image/upload/f_auto,q_auto/v123/veltro/cid/avatar/pic.png"
    )
    # Already optimized -> unchanged
    assert _optimized_delivery_url(opt, "image") == opt
    # Raw PDF -> unchanged
    pdf = "https://res.cloudinary.com/demo/raw/upload/v123/doc.pdf"
    assert _optimized_delivery_url(pdf, "raw") == pdf
