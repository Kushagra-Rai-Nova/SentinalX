# SentinelX Security Documentation

## Authentication

SentinelX uses JWT-based authentication with access and refresh token pairs.

### Access Tokens
- Short-lived (default: 30 minutes, configurable via `JWT_ACCESS_TOKEN_EXPIRE_MINUTES`)
- Signed with `JWT_SECRET` using HS256
- Include user ID, role, and session metadata in claims
- Sent as `Authorization: Bearer <token>` header

### Refresh Tokens
- Long-lived (default: 7 days, configurable via `JWT_REFRESH_TOKEN_EXPIRE_DAYS`)
- Stored in the database for revocation capability
- Rotated on each use (old token invalidated, new token issued)
- Endpoint: `POST /auth/refresh`

### Token Storage
- **Client-side**: Access token in memory only. Refresh token in an httpOnly, Secure, SameSite=Strict cookie.
- **Server-side**: Refresh tokens are hashed and stored in PostgreSQL.

## Password Hashing

- Algorithm: bcrypt via `passlib`
- Work factor: 12 (configurable)
- Passwords are never logged, returned in responses, or stored in plaintext
- Minimum password length: 8 characters

## Role-Based Access Control (RBAC)

Five roles with escalating permissions:

| Role | Permissions |
|---|---|
| `ADMIN` | Full system access. User management, configuration, all SOC operations, audit logs. |
| `SOC_MANAGER` | User management for SOC team, all SOC operations, threat hunting, incident response, report generation. |
| `SOC_L2` | Incident investigation, advanced threat hunting, detection rule authoring, case management. |
| `SOC_L1` | Alert triage, basic investigation, indicator enrichment, case creation. |
| `VIEWER` | Read-only access to dashboards, alerts, cases, and reports. No write operations. |

Permission enforcement happens at the API layer via dependency injection. Every protected endpoint declares its minimum required role.

## API Security

### CORS
- Configured via `CORS_ORIGINS` environment variable
- Only specified origins are allowed
- Standard CORS headers: `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`
- Credentials mode: `include` (for cookie-based refresh tokens)

### Request Validation
- All request bodies validated with Pydantic models
- Type coercion is disabled (`coerce_numbers_to_str = False`)
- Unexpected fields are rejected (`extra = "forbid"`)
- String length limits enforced on all text fields

### Secure Headers
The backend sets the following headers on all responses:

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `X-XSS-Protection` | `0` (deprecated but defense-in-depth) |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `Content-Security-Policy` | `default-src 'self'` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` |

### Rate Limiting
- Foundation: Redis-backed token bucket algorithm
- Default: 100 requests per minute per IP
- Auth endpoints: 10 requests per minute per IP
- Configurable per-route in application settings

## Secrets Management

- No secrets in source code
- All secrets loaded from environment variables at startup
- `.env` file is in `.gitignore` and must never be committed
- `.env.example` contains placeholder values
- Production secrets should be injected via Docker secrets, HashiCorp Vault, or your container orchestration platform

## Logging

- No passwords, tokens, or secrets are logged
- Request logs omit `Authorization` and `Cookie` headers
- User IDs are logged instead of usernames where possible
- Log level is configurable via `LOG_LEVEL`
- Audit log captures privileged operations (user creation, role changes, detection rule deletion)

## Input Validation

- All user input validated at the API boundary
- SQL injection prevented via SQLAlchemy parameterized queries
- No eval or dynamic code execution
- File uploads restricted by extension and size (max 10 MB)
- Elasticsearch queries are sanitized to prevent injection

## Session Management

- Session validity tied to access token lifetime
- Server-side session invalidation via refresh token revocation
- All tokens invalidated on password change
- Concurrent sessions allowed (configurable per-role limit)
- Inactive session timeout: 24 hours (configurable)

## Docker Security

- Backend container runs as non-root user (`app`, UID 1001)
- Images use `slim` and `alpine` variants to minimize attack surface
- `--no-cache-dir` used for pip installs to reduce layer bloat
- Health checks prevent routing traffic to unhealthy instances
- Containers run on an isolated Docker network (`sentinelx-network`)
- Only necessary ports are exposed

### Additional Recommendations
- Regularly scan images with `docker scout` or `trivy`
- Pin base image versions in production Dockerfiles
- Enable Docker Content Trust for image signing
- Use read-only root filesystem where possible
