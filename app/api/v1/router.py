"""Root router for /api/v1 — mounts domain module routers."""

from __future__ import annotations

from fastapi import APIRouter

from app.modules.announcements.router import router as announcements_router
from app.modules.audit.router import router as audit_router
from app.modules.auth.router import router as auth_router
from app.modules.companies.router import router as company_router
from app.modules.employees.departments_router import router as departments_router
from app.modules.employees.router import router as employees_router
from app.modules.invitations.router import router as invitations_router
from app.modules.leaves.router import router as leaves_router
from app.modules.media.router import router as media_router
from app.modules.webhooks.router import router as webhooks_router

api_v1_router = APIRouter()
api_v1_router.include_router(auth_router)
api_v1_router.include_router(company_router)
api_v1_router.include_router(invitations_router)
api_v1_router.include_router(departments_router)
api_v1_router.include_router(employees_router)
api_v1_router.include_router(leaves_router)
api_v1_router.include_router(announcements_router)
api_v1_router.include_router(media_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(webhooks_router)
