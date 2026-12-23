import sys
from pathlib import Path

import httpx2
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

# Ensure test/service_a is in import path to import auth_client
sys.path.insert(0, str(Path(__file__).parent / "service_a"))
from auth_client import M2MAuth, PermissionChecker, ServiceAuthMiddleware

from app.core.security import create_m2m_token, create_user_token, get_public_key


def test_m2m_auth_sync(mocker):
    # Mock httpx2.Response object
    mock_response = mocker.MagicMock(spec=httpx2.Response)
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "mock-m2m-token-xyz",
        "expires_in": 3600,
    }

    mock_post = mocker.patch("httpx2.Client.post", return_value=mock_response)

    # Instantiate M2MAuth handler
    handler = M2MAuth("client-1", "secret-1", "http://auth/token")

    # Mock the request object
    class DummyRequest:
        def __init__(self):
            self.headers = {}

    req = DummyRequest()
    # Execute sync auth flow
    flow = handler.sync_auth_flow(req)
    # The sync_auth_flow is a generator; calling next executes it
    next(flow)

    assert req.headers["Authorization"] == "Bearer mock-m2m-token-xyz"
    mock_post.assert_called_once()


@pytest.mark.asyncio
async def test_m2m_auth_async(mocker):
    # Mock httpx2.Response object
    mock_response = mocker.MagicMock(spec=httpx2.Response)
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "mock-async-token-abc",
        "expires_in": 3600,
    }

    mock_post = mocker.patch("httpx2.AsyncClient.post", return_value=mock_response)

    # Instantiate handler
    handler = M2MAuth("client-1", "secret-1", "http://auth/token")

    # Mock the request
    class DummyRequest:
        def __init__(self):
            self.headers = {}

    req = DummyRequest()
    # Execute async flow
    flow = handler.async_auth_flow(req)
    await anext(flow)

    assert req.headers["Authorization"] == "Bearer mock-async-token-abc"
    mock_post.assert_called_once()


def test_service_auth_middleware_flow(mocker):
    # Mock central auth public key request
    mock_get = mocker.patch("httpx2.get")
    mock_get.return_value.status_code = 200
    mock_get.return_value.json.return_value = {"public_key": get_public_key()}

    # Create dummy FastAPI app
    app = FastAPI()
    app.add_middleware(
        ServiceAuthMiddleware,
        auth_service_url="http://auth-service",
        public_paths=["/public"],
    )

    @app.get("/public")
    def public_route():
        return {"status": "public"}

    @app.get("/private")
    def private_route(request: Request):
        return {
            "status": "secure",
            "is_service": request.state.is_service,
            "subject": request.state.subject,
            "scopes": request.state.scopes,
        }

    client = TestClient(app)

    # 1. Test public route (bypass auth)
    res = client.get("/public")
    assert res.status_code == 200
    assert res.json() == {"status": "public"}

    # 2. Test private route missing credentials -> 401
    res = client.get("/private")
    assert res.status_code == 401
    assert "Missing or invalid authorization credentials" in res.json()["detail"]

    # 3. Test private route with valid user token
    user_token = create_user_token("user-1", "user", "default", "u1@example.com")
    res = client.get("/private", headers={"Authorization": f"Bearer {user_token}"})
    assert res.status_code == 200
    data = res.json()
    assert data["is_service"] is False
    assert data["subject"] == "user-1"

    # 4. Test private route with valid M2M token
    m2m_token = create_m2m_token("service-a", ["resource:read"])
    res = client.get("/private", headers={"Authorization": f"Bearer {m2m_token}"})
    assert res.status_code == 200
    data = res.json()
    assert data["is_service"] is True
    assert data["subject"] == "service-a"
    assert "resource:read" in data["scopes"]


def test_permission_checker():
    # Setup dummy request with M2M context
    class DummyRequest:
        def __init__(self, is_service, scopes=None, user=None):
            self.state = type("State", (), {})()
            self.state.is_service = is_service
            if is_service:
                self.state.subject = "test-service"
                self.state.scopes = scopes or []
            else:
                self.state.user = user

    # 1. Test Service (M2M) scope validation
    checker = PermissionChecker("resource:read")
    req = DummyRequest(is_service=True, scopes=["resource:read"])
    result = checker(req, token=None)
    assert result["is_service"] is True
    assert result["sub"] == "test-service"

    # Forbidden Service scope check
    req_forbidden = DummyRequest(is_service=True, scopes=["resource:write"])
    with pytest.raises(pytest.importorskip("fastapi").HTTPException) as exc_info:
        checker(req_forbidden, token=None)
    assert exc_info.value.status_code == 403

    # 2. Test User Role validation (role permissions from settings)
    req_admin = DummyRequest(
        is_service=False, user={"sub": "admin-1", "role": "resource-admin"}
    )
    result = checker(req_admin, token=None)
    assert result["is_service"] is False
    assert result["role"] == "resource-admin"
    assert "resource:read" in result["scopes"]

    # Regular user checking scope resource:read -> Forbidden (user has no scopes)
    req_user = DummyRequest(is_service=False, user={"sub": "basic-1", "role": "user"})
    with pytest.raises(pytest.importorskip("fastapi").HTTPException) as exc_info:
        checker(req_user, token=None)
    assert exc_info.value.status_code == 403
