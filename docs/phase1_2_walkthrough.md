# Veltro — Phase 1 & Phase 2 Complete Engineering Walkthrough

This guide explains **every file we built**, **what logic it uses**, **why we chose that design**, and **why we rejected the common alternative** — so you can read, debug, and defend every decision in interviews.

---

## 1. How a Request Flows Through Our Files

```mermaid
flowchart LR
    C["Client (HTTP + Cookies)"] --> M1["middleware.py<br/>RequestContextMiddleware"]
    M1 --> M2["middleware.py<br/>SecurityHeadersMiddleware"]
    M2 --> M3["CORSMiddleware (main.py)"]
    M3 --> M4["middleware.py<br/>BodySizeLimitMiddleware"]
    M4 --> R["router.py<br/>(health.py / auth/router.py)"]
    R --> D["auth/dependencies.py<br/>JWT · CSRF · Rate Limit"]
    D --> S["auth/service.py<br/>Tx · Crypto · Logic"]
    S --> Repo["auth/repository.py<br/>Parameterized SQL"]
    Repo --> DB[("PostgreSQL 16<br/>RLS + FOR UPDATE")]
    D --> Redis[("Redis 7<br/>Rate Limit + Revocation")]
    S --> Mail["core/email.py<br/>Mailpit SMTP"]
    R -.->|Errors| E["core/exceptions.py<br/>RFC 9457 Problem JSON"]
```

---

## 2. Infrastructure, Tooling & Database Bootstrap

### [pyproject.toml](file:///home/rathee/all_folders/python/projects/Veltro_cms/pyproject.toml) & [.python-version](file:///home/rathee/all_folders/python/projects/Veltro_cms/.python-version)
- **What:** Pins Python `3.12`, dependencies (`fastapi`, `sqlalchemy[asyncio]`, `asyncpg`, `alembic`, `redis`, `structlog`, `argon2-cffi`, `pyjwt`, `pyotp`, `qrcode`, `cryptography`, `pydantic[email]`), and dev tools (`pytest`, `pytest-asyncio`, `httpx`, `ruff`, `mypy --strict`).
- **Why this logic:** `uv` + `uv.lock` guarantees identical dependency resolution locally, inside Docker, and in CI. `mypy` strict mode catches missing types, bad `None` handling, and mismatched SQLAlchemy/FastAPI signatures before runtime.
- **Why not `pip` + `requirements.txt`?** `pip` is slower, doesn't separate direct vs transitive locked hashes reliably out of the box, and leaves dev/prod envs drifting over time.

### [scripts/init_db.sql](file:///home/rathee/all_folders/python/projects/Veltro_cms/scripts/init_db.sql)
- **What:** Runs once when Postgres starts a fresh volume. Creates **two separate DB roles**:
  - `veltro_owner`: owns the `public` schema and runs Alembic migrations.
  - `veltro_app`: runtime FastAPI role (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`).
- **Why this logic:** In PostgreSQL, superusers and roles with `BYPASSRLS` **silently ignore Row-Level Security policies**. Separating `veltro_owner` and `veltro_app` ensures the live API physically *cannot* bypass RLS or run `DROP TABLE` / `ALTER TABLE`.
- **Why not use the default `postgres` superuser?** One SQL bug or forgotten `WHERE` clause with `postgres` would expose every company's data immediately — RLS would be completely useless.

### [docker-compose.yml](file:///home/rathee/all_folders/python/projects/Veltro_cms/docker-compose.yml) & [Dockerfile](file:///home/rathee/all_folders/python/projects/Veltro_cms/Dockerfile)
- **What:**
  - `Dockerfile` uses a **2-stage build** (`builder` with `uv` installs deps into `.venv`, `runtime` is slim Python 3.12 running as non-root user `veltro` UID `1001`). Includes a `HEALTHCHECK` hitting `/health` every 30s.
  - `docker-compose.yml` wires `postgres:16-alpine`, `redis:7-alpine` (with AOF persistence), `mailpit`, and `api` on private bridge network `veltro_net`.
  - Host ports default to `5433` (PG), `6380` (Redis), `1125`/`8125` (Mailpit), `8000` (API) so they don't collide with your other local services on `5432`/`1025`. Inside Docker, containers still talk to `postgres:5432`, `redis:6379`, `mailpit:1025`.
- **Why not a single-stage Dockerfile running as root?** Single-stage images ship build tools and caches (bigger attack surface + slower deploys). Running as root means an RCE bug gives root access inside the container.

### [scripts/keygen.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/scripts/keygen.py) & [.env.example](file:///home/rathee/all_folders/python/projects/Veltro_cms/.env.example)
- **What:** Generates fresh base64-encoded cryptographic keys (`ED25519_PRIVATE_KEY`, `ED25519_PUBLIC_KEY`, 32-byte `ENCRYPTION_KEY`, 32-byte `CSRF_SECRET_KEY`).
- **Why:** Forces every developer/deployment to generate real random keys via CSPRNG (`secrets.token_bytes`) instead of hardcoding dev secrets in git.

---

## 3. Core Cross-Cutting Layer (`app/core/`)

### [app/core/config.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/config.py)
- **What:** Typed `Settings(BaseSettings)` loaded from `.env`. Validates Postgres/Redis URL schemes, comma-separated `CORS_ORIGINS`, actual ASN.1 DER parsing of the Ed25519 keypair, and exact 32-byte lengths for `ENCRYPTION_KEY` / `CSRF_SECRET_KEY`.
- **Why this logic:** **Fail fast at startup.** That's why when `.env` still had `REPLACE_WITH_KEYGEN_OUTPUT`, the app refused to boot immediately instead of crashing weirdly later on the first login.
- **Why not `os.getenv("KEY", "default")`?** Silent defaults hide misconfigurations and risk booting production with a weak hardcoded secret like `"secret"`.

### [app/core/logging.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/logging.py)
- **What:** Configures `structlog` to emit JSON logs (`ts`, `level`, `logger`, `event`, plus `contextvars` like `request_id`, `tenant_id`, `actor_id`). Includes `redact_sensitive_fields`, which recursively scrubs nested dicts/lists for passwords, tokens, cookies, auth headers, TOTP secrets, salaries, tax IDs, and bank accounts.
- **Why this logic:** Production log aggregators (Datadog, Loki, CloudWatch) parse JSON fields cleanly. Automatic redaction prevents accidental PII/credential leaks even if a developer logs a whole request dict or exception payload.
- **Why not plain `print()` or default `logging.info("User %s...")`?** Free-text logs can't be reliably queried by `tenant_id` or `request_id`, and forgetting to redact one password logs it in plaintext permanently.

### [app/core/exceptions.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/exceptions.py)
- **What:** Standardizes **all** errors (domain `ProblemError`, Pydantic `RequestValidationError`, Starlette `HTTPException`, and unexpected `Exception`) into **RFC 9457 Problem Details** (`application/problem+json`) with `type`, `title`, `status`, `detail`, `instance`, and `request_id`.
- **Why this logic:** Clients/frontends get one predictable error schema across every endpoint. Unhandled 500s log the traceback server-side and return a safe generic message with `request_id` (never leaking stack traces, SQL errors, or internal paths). Always attaches `X-Request-ID` header directly on the response because Starlette's `ServerErrorMiddleware` bypasses user middleware on 500s.
- **Why not FastAPI's default `{"detail": "..."}`?** FastAPI returns strings for `HTTPException`, lists of dicts for `422`, and plain text `Internal Server Error` for `500` — three inconsistent shapes for the frontend to parse.

### [app/core/middleware.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/middleware.py)
- **What:** Three pure ASGI middlewares (avoiding Starlette's `BaseHTTPMiddleware` pitfalls):
  1. `RequestContextMiddleware`: accepts valid UUID `X-Request-ID` (or generates UUIDv4), binds `request_id` to `structlog` contextvars, echoes `X-Request-ID` (without duplicating if already added), logs `http_request` with latency.
  2. `SecurityHeadersMiddleware`: sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, strict `CSP` (relaxed only on `/docs`, `/redoc`, `/openapi.json`), and `HSTS` in production.
  3. `BodySizeLimitMiddleware`: rejects oversized `Content-Length` requests with RFC 9457 `413` *before* reading the payload into RAM.
- **Why pure ASGI instead of `BaseHTTPMiddleware`?** `BaseHTTPMiddleware` adds extra coroutine/task overhead, breaks streaming edge cases, and can isolate `contextvars` inconsistently. Pure ASGI wraps `scope/receive/send` cleanly and fast.

### [app/core/security.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/security.py)
Every security problem gets its **exact right primitive** — never one tool for everything:

| Class / Function | Primitive | Why Chosen | Why NOT the Common Alternative |
| --- | --- | --- | --- |
| `PasswordService` | **Argon2id** (64 MiB, `t=3`, `p=2`) + dummy hash check | Memory-hard winner of Password Hashing Competition; resists GPU/ASIC brute force. Dummy hash prevents timing-based email enumeration. | **SHA-256 / HMAC:** far too fast (billions of guesses/sec on GPUs). **bcrypt:** lacks memory-hardness and truncates at 72 bytes. |
| `FieldCipher` | **AES-256-GCM** + key-ID prefix (`k1:...`) + **AAD** (`totp:{user_id}`) | Authenticated encryption: confidentiality + tamper detection. AAD stops ciphertext from being copy-pasted from User A's row to User B's row. Key-ID supports rotation. | **Base64:** not encryption at all. **AES-CBC (no MAC):** vulnerable to padding-oracle & tampering. **Unversioned key:** painful secret rotation. |
| `TokenSigner` | **Ed25519 (`EdDSA`)** + strict `typ` (`access` vs `mfa`) | Asymmetric: API signs with private key, verifiers only need public key. Small, fast signatures. Separate `typ` prevents using a 5-min MFA challenge token as an access token. | **HS256 (shared secret):** any service that *verifies* tokens can also *forge* them. **Missing `typ`:** token-confusion attacks. |
| `generate_opaque_token` / `sha256_hex` | 256-bit CSPRNG + **SHA-256** | Refresh/email tokens already have 256 bits of random entropy, so fast SHA-256 is un-brute-forceable and keeps DB lookups sub-millisecond. | **Plaintext in DB:** DB leak instantly hijacks all sessions. **Argon2id for tokens:** pointless CPU DoS on every refresh call. |
| `verify_hmac_sha256` / CSRF | **HMAC-SHA256** + `hmac.compare_digest` | Double-submit CSRF checks both `cookie == header` (constant-time) AND server HMAC signature authenticity. | **`==` comparison:** leaks bytes via timing side channels. **Unsigned double-submit:** vulnerable if a subdomain plants a cookie. |
| TOTP helpers | **RFC 6238** (±1 step) + `totp_last_step` + SVG QR + 8 hashed backup codes | Anti-replay rejects reusing the same 6-digit code within its 30s window. SVG QR needs zero Pillow native image libs. | **Plaintext backup codes:** DB leak bypasses 2FA. **No `last_used_step`:** attacker watching shoulder/logs can replay the same code. |

### [app/core/rate_limit.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/rate_limit.py)
- **What:** Runs an **atomic Redis Lua script** implementing a sliding-window sorted set (`ZREMRANGEBYSCORE` → `ZCARD` → `ZADD` → `PEXPIRE`). Raises RFC 9457 `429` with `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`.
- **Why Lua sliding window?**
  - **Atomic:** executes on Redis as one single uninterrupted operation — two parallel requests can never race past the limit.
  - **Smooth:** no boundary burst bug (unlike fixed-window counters where a user can send 5 requests at `00:59` and 5 more at `01:01` = 10 in 2 seconds).
- **Why not Python `INCR` + `EXPIRE` or in-memory dict?** In-memory dicts break the instant you run 2+ API workers/containers. Separate `GET`/`SET` calls race under concurrency.
- **Availability trade-off:** If Redis blips temporarily, `enforce_rate_limit` logs `rate_limit_redis_unavailable` and fails open so the whole API doesn't go down (DB lockout still protects passwords).

### [app/core/email.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/email.py)
- **What:** Defines an `EmailSender` `Protocol` with two implementations: `SMTPEmailSender` (runs stdlib `smtplib` inside `asyncio.to_thread()` for Mailpit) and `InMemoryEmailSender` (captures emails in tests).
- **Why this logic:** Zero vendor lock-in and zero extra async SMTP library dependency during Phases 1–4. In Phase 5, swapping to Resend/Brevo + ARQ retries requires zero changes to `AuthService`.

---

## 4. Database, RLS & Alembic Layer (`app/db/` & `alembic/`)

### [app/db/base.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/db/base.py)
- **What:** Shared SQLAlchemy 2.0 `DeclarativeBase` with deterministic constraint naming conventions (`pk_`, `uq_`, `ix_`, `ck_`, `fk_`) + reusable mixins (`UUIDPrimaryKeyMixin`, `TimestampMixin`, `SoftDeleteMixin`, `TenantMixin`).
- **Why this logic:** UUIDv4 PKs prevent ID enumeration attacks (`/employees/1`, `/employees/2`). Deterministic naming ensures Alembic autogenerate and `downgrade()` always know the exact constraint names instead of random DB-generated ones.

### [app/db/session.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/db/session.py)
- **What:**
  - Tuned async engine pool (`pool_size=10`, `max_overflow=10`, `pool_timeout=30`, `pool_recycle=1800`, `pool_pre_ping=True`).
  - `set_tenant_context()` runs `SELECT set_config('app.current_tenant_id', :tenant_id, true)`.
  - `tenant_db_session(company_id)` wraps an ACID transaction with tenant binding.
  - `public_db_session()` opens a transaction with *no* tenant context (fail-closed on tenant tables).
  - `check_db_health()` runs `SELECT 1` inside `asyncio.timeout(...)`.
- **Why `set_config(..., true)` (transaction-local) instead of `SET app.current_tenant_id = ...` (session-level)?**
  With connection pooling, connections are **reused across different companies' requests**. A session-level `SET` risks leaking Company A's tenant context into Company B's next request if an error happens before resetting. Passing `true` (`is_local`) makes **PostgreSQL itself guarantee** automatic wipe at `COMMIT` or `ROLLBACK`.
- **Why `pool_pre_ping=True` and `pool_recycle=1800`?** Free-tier cloud Postgres (Neon/Supabase) silently closes idle TCP sockets; without pre-ping/recycle, the first request after idle crashes with `ConnectionResetError`.

### [app/db/redis.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/db/redis.py)
- **What:** Async Redis client pool lifecycle + `tenant_key(company_id, *parts)` (`veltro:t:{cid}:...`) and `global_key(*parts)` (`veltro:g:...`).
- **Why this logic:** Enforces namespace isolation in Redis too — Startup A can never accidentally read or invalidate Startup B's cache/revocation keys.

### [app/db/rls.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/db/rls.py)
- **What:** Reusable Alembic DDL helper that validates SQL identifiers via strict regex (`^[a-z_][a-z0-9_]*$`) and applies:
  ```sql
  ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;
  ALTER TABLE tbl FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation_policy ON tbl
    USING (company_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (company_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
  ```
- **Why `app/db/rls.py` instead of `alembic/rls.py`?** We initially put it in `alembic/rls.py`, and `alembic heads` caught that `from alembic.rls import ...` collides with the installed third-party `alembic` package in `.venv`. Moving it to `app.db.rls` eliminated the shadowing cleanly.
- **Why `NULLIF(..., '')::uuid` + `FORCE ROW LEVEL SECURITY`?**
  - `current_setting(..., true)` returns `''` or `NULL` when unset; `NULLIF(..., '')` avoids a cast error and evaluates `company_id = NULL` → **false (0 rows returned, fail-closed)**.
  - `FORCE` ensures even the table owner (`veltro_owner`) cannot accidentally bypass RLS (which our live test proved when our own un-scoped seed `INSERT` was blocked!).

### [alembic/versions/0001_phase1_init.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/alembic/versions/0001_phase1_init.py) & [0002_phase2_auth_schema.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/alembic/versions/0002_phase2_auth_schema.py)
- **What:** `0001` ensures `pgcrypto`. `0002` creates `companies`, seeded read-only `roles`, `users`, `refresh_sessions`, `recovery_codes`, and `email_tokens` with composite FKs, partial indexes (`WHERE revoked_at IS NULL`, `WHERE used_at IS NULL`), and RLS.
- **Key logic — Pre-auth narrow lookup policies (instead of a `BYPASSRLS` role):**
  On login/refresh/verify-email, we don't know `company_id` yet. Instead of granting `BYPASSRLS` or using a superuser `SECURITY DEFINER` role (which doesn't work consistently on restricted managed Postgres tiers like Neon/Supabase), we added narrow `FOR SELECT` policies:
  - `users`: only visible when `email = lower(current_setting('app.lookup_email', true))` (at most **1 row**).
  - `refresh_sessions`: only visible when `token_hash = current_setting('app.lookup_token_hash', true)` (at most **1 row** matching a 256-bit hash).
  - `email_tokens`: only visible when `token_hash = current_setting('app.lookup_email_token_hash', true)` (at most **1 row**).
  As soon as `company_id` is read, we immediately call `set_tenant_context(session, company_id)` so all remaining reads/writes run under strict `tenant_isolation_policy`.

---

## 5. Auth Module (`app/modules/auth/`) — Strict Layered Separation

| File | Layer | Responsibility |
| --- | --- | --- |
| [models.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/models.py) | Data Schema | ORM definitions for the 6 tables, composite FK `(company_id, user_id) -> users(company_id, id)`, global `UNIQUE(email)`, partial indexes. |
| [schemas.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/schemas.py) | Contract / DTO | Strict Pydantic v2 models (`extra="forbid"` so attackers can't mass-assign `company_id` or `role`), email lowercasing, password policy (min 10 chars, letter+digit, common-password denylist). |
| [repository.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/repository.py) | Pure DB | Parameterized SQLAlchemy queries, pre-auth GUC lookup calls, `with_for_update()` row locks, active session queries. **Zero** HTTP/crypto/business rules. |
| [dependencies.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/dependencies.py) | Security Guards | Extracts & verifies `Ed25519` Bearer JWT, checks Redis instant-revocation key (`t:{cid}:sess_rev:{sid}`), binds `tenant_id`/`actor_id` to `structlog`, enforces CSRF double-submit + `Origin` allowlist. |
| [service.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/service.py) | Business Logic | Owns ACID transactions, password lockout, refresh rotation & family reuse detection, 2FA anti-replay & backup codes, email verification, password reset. |
| [router.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/router.py) | Thin HTTP | Wires 15 `/api/v1/auth` endpoints, rate limits, `HttpOnly` refresh cookie (`Path=/api/v1/auth`), readable CSRF cookie (`Path=/`), OpenAPI metadata. **Zero** SQL or crypto logic. |

### Two Subtle Transactional Traps We Deliberately Avoided in `service.py`
1. **Committing lockout before raising `401`:** On wrong password, `failed_login_attempts` (and `locked_until` on attempt 5) is incremented inside `async with public_db_session()`. We store `error_to_raise`, exit the `async with` block so Postgres **commits** the counter, and *then* raise `UnauthorizedError`. Raising inside would roll back the counter and make lockout useless!
2. **Committing family revocation before raising `401`:** On refresh token reuse detection, we revoke the entire `family_id`, exit the transaction to **commit** the revocation, mark all revoked `session_id`s in Redis, send the security alert email, and *then* raise `401 token-reuse-detected`.
3. **Row-locking refresh rotation (`SELECT ... FOR UPDATE`):** If two tabs or an attacker fire `/auth/refresh` at the exact same millisecond with the same cookie, the second request blocks until the first commits its `replaced_by_id` + `revoked_at`, preventing double-rotation and cleanly triggering reuse detection if replayed.

### Why Rotating `HttpOnly` Refresh Cookies + RAM Access JWT?
- Storing long-lived JWTs in `localStorage` makes them trivially stealable by any XSS script.
- Storing refresh tokens in `HttpOnly; SameSite=Lax; Path=/api/v1/auth` prevents JavaScript from reading them and stops normal API routes from even receiving the cookie.
- Pairing that with a readable `veltro_csrf` double-submit cookie + `Origin` check neutralizes CSRF.
- Short-lived `15 min` access JWTs + Redis revocation keys mean even stolen access tokens have minimal blast radius and die immediately on logout / password reset / device revocation.

---

## 6. App Wiring & Tests

### [app/main.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/main.py), [app/api/health.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/api/health.py), [app/api/v1/router.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/api/v1/router.py)
- `create_app(settings=...)` factory enables clean test injection without mutating globals.
- `lifespan` initializes DB pool + Redis on startup and gracefully disposes both on `SIGTERM`.
- `__getattr__("app")` lazily builds the default ASGI app so `import app.main` in unit tests never crashes if `.env` isn't loaded.
- `/health` = zero-dependency liveness; `/ready` = bounded DB + Redis readiness (`200` / `503`).

### Tests (`tests/`)
- **Unit (`tests/unit/`):** Fast, zero-network checks for config fail-fast validation, log PII redaction, RFC 9457 errors (including 413 & 500 `X-Request-ID`), RLS DDL generation & identifier injection rejection, Redis key namespacing, sliding-window rate limiter headers, auth DTO password rules, and every crypto primitive (`Argon2id`, `AES-256-GCM` AAD/tamper, `Ed25519` `typ` separation, CSRF, TOTP anti-replay).
- **Integration (`tests/integration/`):**
  - [test_rls_live.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/tests/integration/test_rls_live.py): Proves real Postgres `veltro_app` returns 0 rows without tenant context, isolates Tenant A/B without `WHERE` clauses, doesn't leak across pooled connections, and blocks cross-tenant `INSERT` via `WITH CHECK`.
  - [test_auth_flow.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/tests/integration/test_auth_flow.py): End-to-end signup → duplicate email 409 → verify email → CSRF 403 → refresh rotation → **token reuse revokes whole family** → brute-force lockout → TOTP 2FA setup/enable/anti-replay/1-time backup code → forgot/reset password revoking live access JWT via Redis!
- **Why test against real Postgres 16 + Redis 7 instead of SQLite mocks?** SQLite has no RLS, no `FOR UPDATE`, no `JSONB`, no partial indexes, and no composite FK semantics matching Postgres — mocking it gives false confidence on the exact security controls that matter most.

---

## 7. Best Order to Read the Code Yourself
1. [app/core/config.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/config.py) & [app/main.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/main.py) (how the app boots)
2. [app/core/middleware.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/middleware.py), [app/core/exceptions.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/exceptions.py), [app/core/logging.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/logging.py) (every request enters/exits here)
3. [app/db/session.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/db/session.py) & [app/db/rls.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/db/rls.py) (tenant isolation core)
4. [app/core/security.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/security.py) & [app/core/rate_limit.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/core/rate_limit.py) (crypto + Lua limiter)
5. [alembic/versions/0002_phase2_auth_schema.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/alembic/versions/0002_phase2_auth_schema.py) (real DB constraints + RLS policies)
6. [app/modules/auth/router.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/router.py) → [dependencies.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/dependencies.py) → [service.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/service.py) → [repository.py](file:///home/rathee/all_folders/python/projects/Veltro_cms/app/modules/auth/repository.py) (trace one flow like `/auth/refresh` top to bottom!)
