# External Service Integration Guide

This guide describes how external services (client services, resource servers, or workers) must integrate with the Auth Service. It details the shared integration components, configuration requirements, and provides code snippets for immediate use.

---

## 1. Prerequisites & Dependencies

To communicate with the Auth Service and decode RS256 JWT tokens, the external service needs the following Python packages installed:
```bash
pip install fastapi httpx PyJWT cryptography starlette
```

---

## 2. Integration Architecture

Downstream services generally fall into two categories:
1. **Resource Servers (Callees)**: Services that expose endpoints and must verify incoming bearer tokens (e.g., verifying user JWTs or checking M2M scopes).
2. **Client Services (Callers)**: Services that call other protected APIs and must negotiate and attach M2M tokens automatically.

```
   [Client Service (Caller)]                        [Resource Server (Callee)]
               |                                                 |
               |-- Uses M2MAuth to append Bearer JWT ----------->|
               |                                                 |-- Uses ServiceAuthMiddleware
               |                                                 |   to verify JWT & parse scopes
```

---

## 3. Implementing the Integration Package (`auth.py`)

Create a module named `auth.py` in your external service codebase. Copy the following implementation:

```python
# auth.py
# Part of Auth Service
# Don't modify this file

import time

import httpx2
import jwt
from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import HTTPBearer
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint


class AuthServerUnreachableError(RuntimeError):
    """Raised when the Auth Service is unreachable or connection fails."""

    pass


class M2MAuth(httpx2.Auth):
    """M2M client-credentials auth flow. Supports both sync (httpx.Client) and async (httpx.AsyncClient)."""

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

        from .orchestrator import bypass

        self._bypass = bypass()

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
        optional = request.url.path in self.public_paths

        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            if optional or self._bypass:
                request.state.is_service = False
                request.state.subject = None
                request.state.scopes = []
                request.state.user = None
                return await call_next(request)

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
            if self._bypass or optional:
                request.state.is_service = False
                request.state.subject = None
                request.state.scopes = []
                request.state.user = None
                return await call_next(request)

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

        from .orchestrator import bypass, load_permissions

        self.permissions = load_permissions()
        self._bypass = bypass()

    def __call__(self, request: Request, token=Depends(bearer_scheme)) -> dict:
        # 1. Check if this is an M2M (Machine-to-Machine) service request
        is_service = getattr(request.state, "is_service", False)

        if is_service:
            scopes = getattr(request.state, "scopes", [])
            if self.required_scope not in scopes and not self._bypass:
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
        user_permissions = self.permissions.get("role_permissions", {}).get(
            user_role, []
        )

        if self.required_scope not in user_permissions and not self._bypass:
            raise HTTPException(
                status_code=403,
                detail="Forbidden: You do not have permission to perform this action.",
            )

        # Unified Return format for Human Users
        return {
            "sub": user.get("sub"),
            "is_service": False,
            "scopes": user_permissions,
            "role": user_role,
            "raw_data": user,  # Pass the original user object for endpoints that need it
        }
   ```

Create another modules `orchestrator.py` in your external service codebase. Copy the following implementation:

```python
# orchestrator.py
# Implement your own settings loading logic here

from fastapi import FastAPI
from app.core.config import settings, permissions

def load_permissions() -> dict:
    return permissions.role_permissions

def bypass() -> bool:
    return settings.master.BYPASS_AUTH
```

---

## 4. Setup Guide for the Resource Server Team (Callee)

If you are building an API that needs to verify incoming calls:

1. **Register the Middleware**:
   Add the middleware to your FastAPI app instance, passing the Auth Service URL:
   ```python
   from fastapi import FastAPI
   from auth import ServiceAuthMiddleware

   app = FastAPI()

   AUTH_SERVICE_URL = "http://localhost:8010"  # Configurable in prod

   app.add_middleware(
       ServiceAuthMiddleware,
       auth_service_url=AUTH_SERVICE_URL,
       public_paths=["/docs", "/openapi.json", "/health"]
   )
   ```

2. **Protect Endpoints with Scopes**:
   Import `PermissionChecker` to perform role/permission validation:
   ```python
   from fastapi import APIRouter, Depends
   from auth import PermissionChecker

   router = APIRouter()

   @router.get("/data")
   def read_protected_data(caller: dict = Depends(PermissionChecker("resource:read"))):
       # caller dict has unified keys: sub, is_service, scopes, role, raw_data
       return {
           "status": "success",
           "message": "Authorized!",
           "caller_identity": caller["sub"],
           "caller_type": "Service" if caller["is_service"] else "User"
       }
   ```

---

## 5. Setup Guide for the Client Service Team (Caller)

If you are building a service that needs to call protected endpoints:

1. **Configure M2M Credentials**:
   Obtain your `client_id` and `client_secret` registered with the Auth Service.
2. **Execute Calls with HTTPX**:
   Instantiate the HTTPX client and pass the `M2MAuth` helper:
   ```python
   import httpx
   from auth import M2MAuth

   # Config
   CLIENT_ID = "my-service-client-id"
   CLIENT_SECRET = "my-client-secret"
   TOKEN_URL = "http://localhost:8010/auth/token"

   m2m_auth = M2MAuth(
       client_id=CLIENT_ID,
       client_secret=CLIENT_SECRET,
       token_url=TOKEN_URL
   )

   async def call_external_api():
       async with httpx.AsyncClient(auth=m2m_auth) as client:
           # M2MAuth automatically obtains, caches, and appends the Bearer token
           response = await client.get("http://localhost:8020/data")
           return response.json()
   ```
