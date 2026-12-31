# Veltro — Multi-Tenant Company Management System (Backend)

Production-grade B2B startup CMS built with **FastAPI**, **PostgreSQL 16 (Row-Level Security)**, **Redis 7**, **ARQ**, and **uv**.
See [Veltro_Architecture_Blueprint.pdf](./Veltro_Architecture_Blueprint.pdf) for the full 13-page specification and [docs/phase1_2_walkthrough.md](./docs/phase1_2_walkthrough.md) for the file-by-file Phase 1–2 design guide.

## Completed Phases (v1 Backend Complete)
- **Phase 1 — Foundation & RLS Skeleton:** Docker Compose (`postgres:16-alpine`, `redis:7-alpine`, `mailpit`, `api`, `worker`), non-superuser `veltro_app` (`NOBYPASSRLS`) vs `veltro_owner`, fail-fast `pydantic-settings`, `structlog` JSON + PII redaction, RFC 9457 Problem Details, OWASP middleware, async DB pool + transaction-local `set_config('app.current_tenant_id', ..., true)`, `/health` & `/ready`.
- **Phase 2 — Auth, Cryptography & 2FA:** `Argon2id` passwords (+ dummy hash timing guard), `AES-256-GCM` field encryption w/ AAD & key-ID prefix, `Ed25519` asymmetric JWTs (`access` vs `mfa` separation), rotating `HttpOnly` refresh cookies w/ **family reuse detection**, signed double-submit CSRF, TOTP 2FA w/ SVG QR + anti-replay + 8 hashed backup codes, 5-fail/15m lockout, Redis Lua sliding-window rate limits, email verify/reset, and device session management.
- **Phase 3 — RBAC, Employees & Audit:** 5 seeded roles & 17 permissions (Redis cached), declarative `require_permissions(...)` guard, signed tenant-locked invitations, departments, 1:1 `employee_profiles` w/ encrypted HR columns & **zero-over-exposure field-level DTOs** (Peer / Self / HR+), anti-escalation rules, instant session-revoking deactivation, and **append-only** `audit_logs` (`REVOKE UPDATE, DELETE FROM veltro_app`).
- **Phase 4 — Leave, Content & Cloudinary:** Leave workflow (`Idempotency-Key` + `SELECT ... FOR UPDATE` + DB `CHECK` constraint + no self-approval), announcements (**weighted PostgreSQL `tsvector` + GIN FTS**, keyset cursor paging, Redis cache-aside w/ jitter & invalidation, `ETag` / `304`), and Cloudinary direct signed uploads (`HMAC-SHA256` ticket + tenant namespace lock + `f_auto,q_auto`).
- **Phase 5 — Async Jobs, Webhooks & CI:** ARQ worker (emails, replay-safe `HMAC-SHA256` outbound webhooks w/ exponential backoff & dead-lettering, RBAC-aware CSV export, daily `03:00`/`04:00 UTC` token & orphan media cleanup crons), encrypted webhook signing secrets, GitHub Actions CI ([ci.yml](.github/workflows/ci.yml)), and comprehensive unit + live integration test suites.

## Local Quickstart
```bash
# 1. Create .env and populate fresh local cryptographic keys
cp .env.example .env
uv run python scripts/keygen.py   # copy generated keys into .env

# 2. Start infrastructure (API + ARQ Worker + PostgreSQL 16 + Redis 7 + Mailpit)
docker compose up -d --build

# 3. Apply all 5 Alembic migrations
uv run alembic upgrade head

# 4. Run checks & full test suite (unit + live Postgres/Redis integration)
uv run ruff check . && uv run ruff format --check .
uv run mypy app tests
uv run pytest -v
```

### Local Service URLs
- **API & Swagger Docs:** `http://localhost:8000` · `http://localhost:8000/docs`
- **Health / Readiness:** `http://localhost:8000/health` · `http://localhost:8000/ready`
- **Mailpit Email UI:** `http://localhost:8125` (SMTP `localhost:1125`)
- **PostgreSQL 16:** `localhost:5433` (db: `veltro`) · **Redis 7:** `localhost:6380`
*(Host ports are offset to avoid colliding with existing local services; override via `POSTGRES_HOST_PORT`, `REDIS_HOST_PORT`, `MAILPIT_SMTP_HOST_PORT`, `MAILPIT_UI_HOST_PORT`, `API_HOST_PORT`.)*

### Verifying Outbound Webhooks
Every outbound webhook POST includes `X-Veltro-Event`, `X-Veltro-Delivery-Id`, `X-Veltro-Timestamp`, and `X-Veltro-Signature: v1=<hex>` where the HMAC-SHA256 digest is computed over `f"{timestamp}.{raw_body}"`. Reject timestamps older than 5 minutes to prevent replay attacks.
