from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.security import HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.exceptions import UnauthorizedError
from app.core.permissions import PermissionChecker
from app.core.security import get_public_key
from app.schemas import (
    GoogleLoginRequest,
    LoginRequest,
    RefreshTokenRequest,
    RegisterRequest,
    TokenResponse,
)
from app.services.auth import AuthService

http_bearer = HTTPBearer(auto_error=False)
router = APIRouter()


def _set_auth_cookie(response: Response, refresh_token: str):
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=settings.auth.COOKIE_HTTPONLY,
        secure=settings.auth.COOKIE_SECURE,
        samesite="lax",
        path="/auth",
        max_age=7 * 24 * 3600,
    )


@router.post("/login", response_model=TokenResponse)
def login(request: LoginRequest, response: Response, db: Session = Depends(get_db)):
    auth_service = AuthService(db)
    result = auth_service.login(request)
    _set_auth_cookie(response, result["refresh_token"])
    return {
        "access_token": result["access_token"],
        "refresh_token": result["refresh_token"],
        "token_type": "Bearer",
        "user_id": result["user_id"],
    }


@router.post("/register", response_model=TokenResponse)
def register(
    request: RegisterRequest, response: Response, db: Session = Depends(get_db)
):
    auth_service = AuthService(db)
    result = auth_service.register(request)
    _set_auth_cookie(response, result["refresh_token"])
    return {
        "access_token": result["access_token"],
        "refresh_token": result["refresh_token"],
        "token_type": "Bearer",
        "message": "Registration successful.",
        "user_id": result["user_id"],
    }


@router.post("/google", response_model=TokenResponse)
def google_login(
    request: GoogleLoginRequest, response: Response, db: Session = Depends(get_db)
):
    auth_service = AuthService(db)
    result = auth_service.google_login(request)
    _set_auth_cookie(response, result["refresh_token"])
    return {
        "access_token": result["access_token"],
        "refresh_token": result["refresh_token"],
        "token_type": "Bearer",
        "message": "Authentication successful.",
        "user_id": result["user_id"],
    }


@router.post("/refresh", response_model=TokenResponse)
def refresh(
    request: Request,
    response: Response,
    body: RefreshTokenRequest | None = None,
    db: Session = Depends(get_db),
):
    token = None
    if body and body.refresh_token:
        token = body.refresh_token
    else:
        token = request.cookies.get("refresh_token")

    auth_service = AuthService(db)
    result = auth_service.refresh_token(token)

    _set_auth_cookie(response, result["refresh_token"])
    return {
        "access_token": result["access_token"],
        "refresh_token": result["refresh_token"],
        "token_type": "Bearer",
        "user_id": result["user_id"],
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    body: RefreshTokenRequest | None = None,
    db: Session = Depends(get_db),
):
    token = None
    if body and body.refresh_token:
        token = body.refresh_token
    else:
        token = request.cookies.get("refresh_token")

    if token:
        auth_service = AuthService(db)
        auth_service.logout(token)

    response.delete_cookie(key="refresh_token", path="/auth")
    return {"detail": "Successfully logged out"}


@router.get("/public-key")
def get_pub_key():
    return {"public_key": get_public_key()}


@router.get("/me")
def get_me(request: Request, token: str = Depends(http_bearer)):
    user = getattr(request.state, "user", None)
    if not user:
        raise UnauthorizedError("Not authenticated")
    return {
        "user_id": user.get("sub"),
        "email": user.get("email"),
        "role": user.get("role"),
        "tenant_id": user.get("tenant_id"),
    }


@router.post("/token")
async def token(
    request: Request,
    grant_type: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    audience: str | None = Form(None),
    db: Session = Depends(get_db),
):
    gt = grant_type
    cid = client_id
    secret = client_secret

    if not gt or not cid or not secret:
        try:
            body = await request.json()
            gt = body.get("grant_type")
            cid = body.get("client_id")
            secret = body.get("client_secret")
        except Exception:
            pass

    auth_service = AuthService(db)
    result = auth_service.create_m2m_token(gt, cid, secret)

    return {
        "access_token": result["access_token"],
        "token_type": "Bearer",
        "expires_in": result["expires_in"],
    }


@router.get("/users")
def list_users(
    db: Session = Depends(get_db),
    current_user: dict = Depends(PermissionChecker("user:read")),
    token: str = Depends(http_bearer),
):
    auth_service = AuthService(db)
    users = auth_service.get_all_users()
    return {"users": [{"id": u.id, "email": u.email, "role": u.role} for u in users]}


@router.get("/users/{user_id}")
def get_user_detail(
    user_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(PermissionChecker("user:read")),
    token: str = Depends(http_bearer),
):
    auth_service = AuthService(db)
    u = auth_service.get_user_by_id(user_id)
    return {"id": u.id, "email": u.email, "role": u.role}
