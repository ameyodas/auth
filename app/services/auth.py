import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.core.config import permissions, settings
from app.core.exceptions import (
    BadRequestError,
    ConflictError,
    NotFoundError,
    UnauthorizedError,
)
from app.core.security import (
    create_m2m_token,
    create_user_token,
    hash_password,
    verify_password,
)
from app.core.social import verify_google_token
from app.models import User, UserRefreshToken, UserSocialIdentity
from app.schemas import GoogleLoginRequest, LoginRequest, RegisterRequest


class AuthService:
    def __init__(self, db: Session):
        self.db = db

    def _hash_token(self, token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _create_refresh_token(self, user_id: str) -> str:
        refresh_token = secrets.token_urlsafe(32)
        expires_at = datetime.now(UTC).replace(tzinfo=None) + timedelta(days=7)
        db_token = UserRefreshToken(
            user_id=user_id,
            token_hash=self._hash_token(refresh_token),
            expires_at=expires_at,
        )
        self.db.add(db_token)
        self.db.commit()
        return refresh_token

    def _create_access_token(self, user: User) -> str:
        return create_user_token(
            user_id=user.id,
            role=user.role,
            tenant_id=settings.tenant.ID,
            email=user.email,
            expires_delta=timedelta(minutes=15),
        )

    def login(self, request: LoginRequest) -> dict:
        user = self.db.query(User).filter(User.email == request.email).first()
        if not user or not verify_password(request.password, user.password_hash):
            raise UnauthorizedError("Invalid email or password")

        access_token = self._create_access_token(user)
        refresh_token = self._create_refresh_token(user.id)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user_id": user.id,
        }

    def register(self, request: RegisterRequest) -> dict:
        if self.db.query(User).filter(User.email == request.email).first():
            raise ConflictError("Email already registered")

        role = request.role.strip().lower() if request.role else ""
        if not role:
            raise BadRequestError("role is mandatory")

        if role not in permissions.role_permissions:
            valid_roles = ", ".join(permissions.role_permissions.keys())
            raise BadRequestError(f"Invalid role. Must be one of: {valid_roles}")

        new_user = User(
            id=str(uuid.uuid4()),
            email=request.email,
            password_hash=hash_password(request.password),
            role=role,
        )
        self.db.add(new_user)
        self.db.commit()
        self.db.refresh(new_user)

        access_token = self._create_access_token(new_user)
        refresh_token = self._create_refresh_token(new_user.id)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user_id": new_user.id,
        }

    def google_login(self, request: GoogleLoginRequest) -> dict:
        token_claims = verify_google_token(request.id_token)
        email = token_claims["email"]
        provider_user_id = token_claims["provider_user_id"]

        if not email:
            raise BadRequestError("Google token does not contain an email address.")

        social_identity = (
            self.db.query(UserSocialIdentity)
            .filter(
                UserSocialIdentity.provider == "google",
                UserSocialIdentity.provider_user_id == provider_user_id,
            )
            .first()
        )

        user = None
        if social_identity:
            user = (
                self.db.query(User).filter(User.id == social_identity.user_id).first()
            )
        else:
            user = self.db.query(User).filter(User.email == email).first()
            if user:
                new_identity = UserSocialIdentity(
                    user_id=user.id,
                    provider="google",
                    provider_user_id=provider_user_id,
                )
                self.db.add(new_identity)
                self.db.commit()
            else:
                role = request.role.strip().lower() if request.role else "user"
                if role not in permissions.role_permissions:
                    valid_roles = ", ".join(permissions.role_permissions.keys())
                    raise BadRequestError(f"Invalid role. Must be: {valid_roles}")

                user = User(
                    id=str(uuid.uuid4()),
                    email=email,
                    password_hash="OAUTH_GOOGLE",
                    role=role,
                )
                self.db.add(user)
                self.db.commit()
                self.db.refresh(user)

                new_identity = UserSocialIdentity(
                    user_id=user.id,
                    provider="google",
                    provider_user_id=provider_user_id,
                )
                self.db.add(new_identity)
                self.db.commit()

        if not user:
            raise NotFoundError("User account not found.")

        access_token = self._create_access_token(user)
        refresh_token = self._create_refresh_token(user.id)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user_id": user.id,
        }

    def refresh_token(self, token: str) -> dict:
        if not token:
            raise UnauthorizedError("Refresh token is missing")

        db_token = (
            self.db.query(UserRefreshToken)
            .filter(UserRefreshToken.token_hash == self._hash_token(token))
            .first()
        )
        if not db_token:
            raise UnauthorizedError("Invalid refresh token")

        if db_token.expires_at < datetime.now(UTC).replace(tzinfo=None):
            self.db.delete(db_token)
            self.db.commit()
            raise UnauthorizedError("Refresh token has expired")

        user = self.db.query(User).filter(User.id == db_token.user_id).first()
        if not user:
            self.db.delete(db_token)
            self.db.commit()
            raise UnauthorizedError("User not found")

        self.db.delete(db_token)
        self.db.commit()

        access_token = self._create_access_token(user)
        new_refresh_token = self._create_refresh_token(user.id)

        return {
            "access_token": access_token,
            "refresh_token": new_refresh_token,
            "user_id": user.id,
        }

    def logout(self, token: str) -> None:
        if token:
            db_token = (
                self.db.query(UserRefreshToken)
                .filter(UserRefreshToken.token_hash == self._hash_token(token))
                .first()
            )
            if db_token:
                self.db.delete(db_token)
                self.db.commit()

    def create_m2m_token(
        self, grant_type: str, client_id: str, client_secret: str
    ) -> dict:
        if not grant_type or not client_id or not client_secret:
            raise BadRequestError(
                "Missing required parameters: grant_type, client_id, client_secret"
            )

        if grant_type != "client_credentials":
            raise BadRequestError(
                "Unsupported grant_type. Must be 'client_credentials'"
            )

        client_config = permissions.clients.get(client_id)
        if not client_config or client_config.get("client_secret") != client_secret:
            raise UnauthorizedError("Invalid client credentials")

        scopes = client_config.get("scopes", [])
        token_str = create_m2m_token(client_id, scopes)

        return {
            "access_token": token_str,
            "expires_in": settings.auth.JWT_EXPIRE_HOURS * 3600,
        }

    def get_all_users(self) -> list:
        return self.db.query(User).all()

    def get_user_by_id(self, user_id: str) -> User:
        user = self.db.query(User).filter(User.id == user_id).first()
        if not user:
            raise NotFoundError("User not found")
        return user
