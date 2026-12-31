"""GET /api/v1/audit-logs endpoint (Admin+ only, cursor-paginated immutable timeline)."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.core.pagination import CursorPage
from app.db.session import tenant_db_session
from app.modules.audit.service import AuditLogItem, list_audit_logs
from app.modules.auth.dependencies import AuthContext
from app.modules.rbac.service import require_permissions

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get(
    "",
    response_model=CursorPage[AuditLogItem],
    summary="List immutable tenant audit logs (Admin+, cursor-paginated)",
)
async def get_audit_logs(
    auth: Annotated[AuthContext, Depends(require_permissions("audit:read"))],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: Annotated[str | None, Query()] = None,
    action: Annotated[str | None, Query(max_length=80)] = None,
    resource_type: Annotated[str | None, Query(max_length=64)] = None,
    resource_id: Annotated[uuid.UUID | None, Query()] = None,
    actor_user_id: Annotated[uuid.UUID | None, Query()] = None,
) -> CursorPage[AuditLogItem]:
    async with tenant_db_session(auth.company_id) as session:
        return await list_audit_logs(
            session,
            limit=limit,
            cursor=cursor,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            actor_user_id=actor_user_id,
        )
