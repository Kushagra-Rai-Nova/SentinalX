import pytest
from app.models.user import User
from app.security.auth import (
    create_access_token,
    hash_password,
    verify_password,
)
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_app_startup():
    from app.main import create_app

    app = create_app()
    assert app.title == "SentinelX"


@pytest.mark.asyncio
async def test_health_endpoint(test_client: AsyncClient):
    resp = await test_client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["app"] == "SentinelX"


@pytest.mark.asyncio
async def test_health_live(test_client: AsyncClient):
    resp = await test_client.get("/health/live")
    assert resp.status_code == 200
    assert resp.json()["status"] == "alive"


@pytest.mark.asyncio
async def test_health_ready(test_client: AsyncClient):
    resp = await test_client.get("/health/ready")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] in ("ready", "degraded", "unhealthy")


@pytest.mark.asyncio
async def test_login(test_client: AsyncClient, test_user: User):
    resp = await test_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@sentinelx.io", "password": "admin123"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_login_invalid(test_client: AsyncClient, test_user: User):
    resp = await test_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@sentinelx.io", "password": "wrongpassword"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_jwt_validation(test_client: AsyncClient, test_user: User):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["email"] == "admin@sentinelx.io"
    assert data["username"] == "admin"


@pytest.mark.asyncio
async def test_protected_endpoint(test_client: AsyncClient):
    resp = await test_client.get("/api/v1/auth/me")
    assert resp.status_code in (401, 403)


@pytest.mark.asyncio
async def test_rbac_authorization(test_client: AsyncClient, viewer_user: User):
    token = create_access_token({"sub": str(viewer_user.id)})
    resp = await test_client.get(
        "/api/v1/users/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_password_hashing():
    hashed = hash_password("testpassword")
    assert verify_password("testpassword", hashed) is True
    assert verify_password("wrongpassword", hashed) is False


@pytest.mark.asyncio
async def test_user_creation(test_client: AsyncClient, test_user: User):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/users/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "email": "newguy@sentinelx.io",
            "username": "newguy",
            "password": "newguy123",
            "full_name": "New Guy",
            "role": "VIEWER",
            "is_active": True,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["email"] == "newguy@sentinelx.io"
    assert data["username"] == "newguy"
    assert "id" in data


@pytest.mark.asyncio
async def test_logout(test_client: AsyncClient, test_user: User):
    login_resp = await test_client.post(
        "/api/v1/auth/login",
        json={"email": "admin@sentinelx.io", "password": "admin123"},
    )
    tokens = login_resp.json()
    refresh_token = tokens["refresh_token"]
    access_token = tokens["access_token"]

    resp = await test_client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"refresh_token": refresh_token},
    )
    assert resp.status_code == 200
    assert resp.json()["message"] == "Logged out successfully"

    resp2 = await test_client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert resp2.status_code == 401
