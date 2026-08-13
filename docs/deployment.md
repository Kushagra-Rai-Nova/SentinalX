# SentinelX Deployment Guide

## Prerequisites

- Docker >= 24.0
- Docker Compose >= 2.24
- Git
- Make (optional, for convenience commands)

## Quick Start

1. Clone the repository and enter the project directory.

2. Copy the environment file and adjust as needed:
   ```
   cp .env.example .env
   ```

3. Start all services:
   ```
   docker compose up -d
   ```

4. Verify the services are healthy:
   ```
   docker compose ps
   ```

5. Run database migrations:
   ```
   docker compose exec backend alembic upgrade head
   ```

6. Seed development data (optional):
   ```
   docker compose exec backend python -m app.seed
   ```

7. Access the application:
   - Frontend: http://localhost:5173
   - Backend API: http://localhost:8000
   - API docs: http://localhost:8000/docs

## Environment Configuration

| Variable | Description | Default |
|---|---|---|
| `DATABASE_URL` | PostgreSQL connection string | `postgresql://sentinelx:sentinelx@postgres:5432/sentinelx` |
| `REDIS_URL` | Redis connection string | `redis://redis:6379/0` |
| `ELASTICSEARCH_URL` | Elasticsearch endpoint | `http://elasticsearch:9200` |
| `JWT_SECRET` | Secret key for signing JWT tokens | `change-me-in-production` |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | Access token TTL | `30` |
| `JWT_REFRESH_TOKEN_EXPIRE_DAYS` | Refresh token TTL | `7` |
| `CORS_ORIGINS` | Comma-separated allowed origins | `http://localhost:5173,http://localhost:3000` |
| `LOG_LEVEL` | Logging verbosity (DEBUG, INFO, WARNING, ERROR) | `INFO` |
| `APP_NAME` | Application name identifier | `SentinelX` |
| `APP_VERSION` | Application version | `0.1.0` |

## Database Migrations

Alembic manages database schema migrations.

```
# Apply all pending migrations
docker compose exec backend alembic upgrade head

# Create a new migration
docker compose exec backend alembic revision --autogenerate -m "description"

# Rollback one migration
docker compose exec backend alembic downgrade -1

# View migration history
docker compose exec backend alembic history
```

## Seeding Development Data

```
docker compose exec backend python -m app.seed
```

This loads sample users, detection rules, and test data for development.

## Health Checks

Each service exposes a health check endpoint:

| Service | Endpoint |
|---|---|
| Backend | `GET /health/live` (liveness), `GET /health/ready` (readiness) |
| Postgres | `pg_isready -U sentinelx -d sentinelx` |
| Redis | `redis-cli ping` (expects `PONG`) |
| Elasticsearch | `GET /_cluster/health` |

Verify all services are healthy:
```
docker compose ps
```

Check individual service logs:
```
docker compose logs backend
docker compose logs postgres
docker compose logs elasticsearch
```

## Testing

Run backend tests:
```
docker compose exec backend pytest -v
```

Or locally (requires Python environment):
```
cd backend && pytest -v
```

## Production Considerations

### JWT Secret
Change `JWT_SECRET` in `.env` to a cryptographically strong random value:
```
openssl rand -hex 32
```

### Database Passwords
Replace `POSTGRES_PASSWORD` in the environment with a strong password.

### Elasticsearch Security
Enable `xpack.security.enabled=true` in production and configure user authentication. Remove the `xpack.security.enabled=false` override from `docker-compose.yml`.

### HTTPS
Place a reverse proxy (nginx, Traefik, Caddy) in front of the frontend and backend. Use Let's Encrypt for TLS certificates.

### Resource Requirements
- Minimum: 4 CPU cores, 8 GB RAM
- Recommended: 8 CPU cores, 16 GB RAM
- Elasticsearch alone requires at least 1 GB RAM

### Backend Workers
For production, run the backend with multiple workers:
```
command: uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
```

Remove the `--reload` flag and the volume mount in production.

### Logging
Set `LOG_LEVEL=WARNING` in production to reduce verbosity. Configure log aggregation with the ELK stack or a managed service.

## Troubleshooting

### Elasticsearch fails to start
- Ensure `vm.max_map_count` is set on the host: `sysctl -w vm.max_map_count=262144`
- Reduce memory in `ES_JAVA_OPTS` if the host has limited RAM

### Postgres connection refused
- Wait for the health check to pass before running migrations
- Check: `docker compose logs postgres`

### Port conflicts
- Change the host port mappings in `docker-compose.yml` if 5173, 8000, or 5432 are already in use
- Example: `"3000:80"` for the frontend

### Permission denied for volumes
- On Linux, ensure the container user owns the mounted directories
- The backend container runs as user `1001:1001`

### Docker Compose command not found
- Docker Compose is built into Docker >= 24.0 as `docker compose` (no hyphen)
- Use `docker-compose` (hyphen) if using the standalone version
