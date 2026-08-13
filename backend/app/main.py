from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api.v1.ai import router as ai_router
from app.api.v1.alerts import router as alerts_router
from app.api.v1.auth import router as auth_router
from app.api.v1.detections import router as detections_router
from app.api.v1.events import router as events_router
from app.api.v1.hunt import router as hunt_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.intelligence import router as intelligence_router
from app.api.v1.iocs import router as iocs_router
from app.api.v1.mitre import router as mitre_router
from app.api.v1.settings import router as settings_router
from app.api.v1.settings import seed_settings
from app.api.v1.oauth import router as oauth_router
from app.api.v1.responses import router as responses_router
from app.api.v1.users import router as users_router
from app.config import get_settings
from app.database import AsyncSessionLocal, Base, async_engine
from app.logging_config import setup_logging
from app.middleware.request_id import RequestIDMiddleware
from app.services.mitre_service import sync_mitre_data

logger = structlog.get_logger()
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    setup_logging()
    async with async_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    try:
        async with AsyncSessionLocal() as session:
            await sync_mitre_data(session)
            await seed_settings(session)
            await session.commit()
    except Exception as e:
        logger.warning("mitre_seed_failed", error=str(e))
    yield
    await async_engine.dispose()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS.split(","),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={"detail": jsonable_encoder(exc.errors())},
        )

    @app.exception_handler(Exception)
    async def general_exception_handler(request: Request, exc: Exception):
        logger.error("Unhandled exception", exc_info=exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
        }

    @app.get("/health/live")
    async def health_live():
        return {"status": "alive"}

    @app.get("/health/ready")
    async def health_ready():
        checks = {}
        healthy_count = 0
        total_checks = 0

        try:
            async with async_engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            checks["database"] = "ok"
            healthy_count += 1
        except Exception as e:
            checks["database"] = str(e)
        total_checks += 1

        try:
            import redis.asyncio as aioredis

            r = aioredis.from_url(settings.REDIS_URL, socket_connect_timeout=2)
            await r.ping()
            await r.aclose()
            checks["redis"] = "ok"
            healthy_count += 1
        except Exception as e:
            checks["redis"] = str(e)
        total_checks += 1

        try:
            from elasticsearch import AsyncElasticsearch

            es = AsyncElasticsearch(settings.ELASTICSEARCH_URL)
            await es.info()
            await es.close()
            checks["elasticsearch"] = "ok"
            healthy_count += 1
        except Exception as e:
            checks["elasticsearch"] = str(e)
        total_checks += 1

        if healthy_count == total_checks:
            status = "ready"
        elif healthy_count > 0:
            status = "degraded"
        else:
            status = "unhealthy"

        return {"status": status, "checks": checks}

    app.include_router(auth_router)
    app.include_router(ai_router)
    app.include_router(events_router)
    app.include_router(users_router)
    app.include_router(intelligence_router)
    app.include_router(settings_router)
    app.include_router(detections_router)
    app.include_router(alerts_router)
    app.include_router(incidents_router)
    app.include_router(iocs_router)
    app.include_router(hunt_router)
    app.include_router(mitre_router)
    app.include_router(oauth_router)
    app.include_router(responses_router)

    return app


app = create_app()
