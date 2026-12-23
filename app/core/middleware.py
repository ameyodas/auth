from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.core.security import verify_token


class GatewayAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        path = request.url.path

        # Public endpoints that bypass JWT validation
        public_paths = [
            "/auth/login",
            "/auth/register",
            "/auth/google",
            "/auth/public-key",
            "/auth/token",
            "/auth/refresh",
            "/auth/logout",
            "/docs",
            "/openapi.json",
            "/health",
        ]

        if path in public_paths:
            return await call_next(request)

        # Validate JWT token on all other paths
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return Response(
                content='{"detail": "Missing or invalid authorization credentials"}',
                status_code=401,
                media_type="application/json",
            )

        token = auth_header.split(" ")[1]
        try:
            payload = verify_token(token)

            # Inject headers to simulate API Gateway forwarding
            headers = dict(request.scope.get("headers", []))

            # Check if this is a Machine-to-Machine (M2M) token
            is_service = payload.get("gty") == "client-credentials"

            if is_service:
                # --- M2M CONTEXT ---
                request.state.is_service = True
                request.state.client_id = payload.get("sub")
                request.state.scopes = payload.get("scopes", [])

                # Forward service identity headers
                headers[b"x-service-id"] = str(payload.get("sub", "")).encode("utf-8")
                headers[b"x-service-scopes"] = ",".join(
                    payload.get("scopes", [])
                ).encode("utf-8")

            else:
                # --- USER CONTEXT ---
                request.state.is_service = False
                request.state.user = payload

                # Forward human user identity headers
                headers[b"x-user-id"] = str(payload.get("sub", "")).encode("utf-8")
                headers[b"x-user-role"] = str(payload.get("role", "")).encode("utf-8")
                headers[b"x-tenant-id"] = str(payload.get("tenant_id", "")).encode(
                    "utf-8"
                )

            request.scope["headers"] = [(k, v) for k, v in headers.items()]

        except Exception:
            # Tip: Log the exception locally to help debug token issues
            return Response(
                content='{"detail": "Invalid or expired token"}',
                status_code=401,
                media_type="application/json",
            )

        return await call_next(request)
