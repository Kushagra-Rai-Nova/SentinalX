import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import RedirectResponse

from app.api.deps import get_db
from app.config import get_settings
from app.models.user import RefreshToken, User
from app.security.auth import (
    create_access_token,
    create_refresh_token,
    get_token_hash,
    hash_password,
)

router = APIRouter(prefix="/api/v1/auth/oauth", tags=["OAuth"])

# ponytail: no `state`/PKCE guard, callback validates client_secret server-side so a forged
# code can't mint a session; add PKCE when mimicking the public-client UX matters.
PROVIDERS = {
    "google": {
        "authorize": "https://accounts.google.com/o/oauth2/v2/auth",
        "token": "https://oauth2.googleapis.com/token",
        "userinfo": "https://www.googleapis.com/oauth2/v2/userinfo",
        "scope": "openid email profile",
    },
    "microsoft": {
        "authorize": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "token": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "userinfo": "https://graph.microsoft.com/v1.0/me",
        "scope": "openid email profile",
    },
}


def _creds(provider: str) -> tuple[str, str]:
    settings = get_settings()
    if provider == "google":
        return settings.GOOGLE_CLIENT_ID, settings.GOOGLE_CLIENT_SECRET
    if provider == "microsoft":
        return settings.MICROSOFT_CLIENT_ID, settings.MICROSOFT_CLIENT_SECRET
    raise HTTPException(status_code=404, detail="Unknown OAuth provider")


def _email_from(info: dict) -> str:
    return info.get("email") or info.get("userPrincipalName") or info.get("mail")


async def _find_or_create(db: AsyncSession, email: str, name: str) -> User:
    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()
    if user:
        return user
    base = (email.split("@")[0] or "user")[:100]
    username = base
    taken = True
    while taken:
        result = await db.execute(select(User).where(User.username == username))
        taken = result.scalar_one_or_none() is not None
        if taken:
            username = f"{base}{uuid.uuid4().hex[:4]}"
    user = User(
        email=email,
        username=username,
        # ponytail: random placeholder bcrypt hash keeps have NO password viable.
        hashed_password=hash_password(uuid.uuid4().hex),
        full_name=name,
        role="VIEWER",
    )
    db.add(user)
    await db.flush()
    await db.refresh(user)
    return user


def _issue_tokens(db: AsyncSession, user: User) -> tuple[str, str]:
    access = create_access_token({"sub": str(user.id)})
    refresh = create_refresh_token({"sub": str(user.id)})
    db.add(
        RefreshToken(
            token_hash=get_token_hash(refresh),
            user_id=user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(days=7),
        )
    )
    return access, refresh


@router.get("/{provider}/authorize")
async def oauth_authorize(provider: str, request: Request):
    conf = PROVIDERS.get(provider)
    client_id, _ = _creds(provider)
    if not client_id:
        raise HTTPException(status_code=404, detail=f"{provider} OAuth is not configured")
    redirect_uri = f"{str(request.base_url).rstrip('/')}/api/v1/auth/oauth/{provider}/callback"
    url = conf["authorize"] + "?" + urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": conf["scope"],
            "access_type": "offline",
        }
    )
    return {"authorize": url}


@router.get("/{provider}/callback")
async def oauth_callback(
    provider: str,
    code: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    if provider not in PROVIDERS:
        raise HTTPException(status_code=404, detail="Unknown OAuth provider")
    client_id, client_secret = _creds(provider)
    if not client_id or not client_secret:
        raise HTTPException(status_code=400, detail=f"{provider} OAuth is not configured")
    redirect_uri = f"{str(request.base_url).rstrip('/')}/api/v1/auth/oauth/{provider}/callback"
    conf = PROVIDERS[provider]

    async with httpx.AsyncClient() as c:
        tr = await c.post(
            conf["token"],
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": redirect_uri,
            },
        )
        if tr.status_code != 200:
            raise HTTPException(status_code=400, detail="OAuth code exchange failed")
        access_token = tr.json().get("access_token")
        ui = await c.get(
            conf["userinfo"], headers={"Authorization": f"Bearer {access_token}"}
        )
        if ui.status_code != 200:
            raise HTTPException(status_code=400, detail="OAuth user lookup failed")
        info = ui.json()

    email = _email_from(info)
    name = info.get("name") or info.get("displayName")
    if not email:
        raise HTTPException(status_code=400, detail="Provider returned no email")

    user = await _find_or_create(db, email, name or "")
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Account is inactive")
    access, refresh = _issue_tokens(db, user)
    await db.commit()

    settings = get_settings()
    target = f"{settings.OAUTH_REDIRECT_BASE_URL}/oauth/callback"
    return RedirectResponse(url=f"{target}#access_token={access}&refresh_token={refresh}")