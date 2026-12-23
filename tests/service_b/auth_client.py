import time
from typing import Any

import httpx2
import jwt
from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import HTTPBearer
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint


def load_settings() -> dict[str, Any]:
    import json
    import os

    try:
        with open(".config/security.json") as f:
            return json.load(f)
    except FileNotFoundError:
        pass

    module_dir = os.path.dirname(__file__)
    project_root = os.path.abspath(os.path.join(module_dir, "../../.."))
    config_path = os.path.join(project_root, ".config", "security.json")

    try:
        with open(config_path) as f:
            return json.load(f)
    except FileNotFoundError:
        return {
            "role_permissions": {
                "user": [],
                "staff": [],
                "resource-admin": [
                    "resource:read",
                    "resource:write",
                    "resource:delete",
                ],
                "admin": [
                    "user:read",
                ],
            },
            "clients": {
                "test-service-a": {
                    "client_secret": "super-secret-key-a",
                    "scopes": ["resource:read", "resource:write"],
                },
                "test-service-b": {
                    "client_secret": "super-secret-key-b",
                    "scopes": ["resource:read"],
                },
            },
        }


settings = load_settings()


class AuthServerUnreachableError(RuntimeError):
    """Raised when the Auth Service is unreachable or connection fails."""

    pass


class M2MAuth(httpx2.Auth):
    """M2M client-credentials auth flow. Supports both sync (httpx2.Client) and async (httpx2.AsyncClient)."""

    def __init__(self, client_id: str, client_secret: str, token_url: str):
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_url = token_url
        self._token = None
        self._expires_at = 0

    def _needs_refresh(self) -> bool:
        return not self._token or time.time() >= self._expires_at

    def _token_request_data(self) -> dict:
        return {
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }

    def _handle_token_response(self, response):
        response.raise_for_status()
        data = response.json()
        self._token = data["access_token"]
        self._expires_at = time.time() + data.get("expires_in", 3600) - 60  # 60s buffer

    def sync_auth_flow(self, request):
        if self._needs_refresh():
            with httpx2.Client() as client:
                try:
                    self._handle_token_response(
                        client.post(self.token_url, data=self._token_request_data())
                    )
                except httpx2.HTTPStatusError as e:
                    raise RuntimeError(f"M2M Token exchange failed: {e}") from e
                except httpx2.RequestError as e:
                    raise AuthServerUnreachableError(
                        f"Auth server is unreachable: {e}"
                    ) from e
                except Exception as e:
                    raise RuntimeError(f"M2M Token exchange failed: {e}") from e

        request.headers["Authorization"] = f"Bearer {self._token}"
        yield request

    async def async_auth_flow(self, request):
        if self._needs_refresh():
            async with httpx2.AsyncClient() as client:
                try:
                    self._handle_token_response(
                        await client.post(
                            self.token_url, data=self._token_request_data()
                        )
                    )
                except httpx2.HTTPStatusError as e:
                    raise RuntimeError(f"M2M Token exchange failed: {e}") from e
                except httpx2.RequestError as e:
                    raise AuthServerUnreachableError(
                        f"Auth server is unreachable: {e}"
                    ) from e
                except Exception as e:
                    raise RuntimeError(f"M2M Token exchange failed: {e}") from e

        request.headers["Authorization"] = f"Bearer {self._token}"
        yield request


class ServiceAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, auth_service_url: str, public_paths: list[str] = None):
        super().__init__(app)
        self.auth_service_url = auth_service_url
        self.public_paths = public_paths or ["/docs", "/health", "/openapi.json"]
        self._public_key = None

    def _get_public_key(self) -> str:
        if self._public_key is None:
            try:
                response = httpx2.get(f"{self.auth_service_url}/auth/public-key")
                response.raise_for_status()
                self._public_key = response.json()["public_key"]
            except Exception as e:
                raise RuntimeError(
                    f"Failed to fetch public key from Auth Service: {e}"
                ) from e
        return self._public_key

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.url.path in self.public_paths:
            return await call_next(request)

        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return Response(
                content='{"detail": "Missing or invalid authorization credentials"}',
                status_code=401,
                media_type="application/json",
            )

        token = auth_header.split(" ")[1]
        try:
            pub_key = self._get_public_key()
            payload = jwt.decode(
                token, pub_key, algorithms=["RS256"], options={"verify_aud": False}
            )
            is_service = payload.get("gty") == "client-credentials"

            request.state.is_service = is_service
            request.state.subject = payload.get("sub")
            request.state.scopes = payload.get("scopes", [])
            request.state.user = payload if not is_service else None

        except Exception as e:
            return Response(
                content=f'{{"detail": "Invalid or expired token: {str(e)}"}}',
                status_code=401,
                media_type="application/json",
            )

        return await call_next(request)


bearer_scheme = HTTPBearer(auto_error=False)


class PermissionChecker:
    def __init__(self, required_scope: str):
        self.required_scope = required_scope

    def __call__(self, request: Request, token=Depends(bearer_scheme)) -> dict:
        # 1. Check if this is an M2M (Machine-to-Machine) service request
        is_service = getattr(request.state, "is_service", False)

        if is_service:
            scopes = getattr(request.state, "scopes", [])
            if self.required_scope not in scopes:
                raise HTTPException(
                    status_code=403,
                    detail="Forbidden: Service does not have permission to perform this action.",
                )

            # Unified Return format for M2M
            return {
                "sub": getattr(request.state, "subject", ""),
                "is_service": True,
                "scopes": scopes,
                "role": None,  # Services don't typically have traditional roles
                "raw_data": None,  # No additional human data
            }

        # 2. Otherwise, fall back to Human User verification
        user = getattr(request.state, "user", None)
        if not user:
            raise HTTPException(status_code=401, detail="Not authenticated")

        user_role = user.get("role")
        user_permissions = settings.get("role_permissions", {}).get(user_role, [])

        if self.required_scope not in user_permissions:
            raise HTTPException(
                status_code=403,
                detail="Forbidden: You do not have permission to perform this action.",
            )

        # Unified Return format for Human Users
        return {
            # Attempt to safely grab the user's identifier (adjust keys based on your user schema)
            "sub": user.get("sub", user.get("id", user.get("email", "unknown_user"))),
            "is_service": False,
            "scopes": user_permissions,
            "role": user_role,
            "raw_data": user,  # Pass the original user object for endpoints that need it
        }
