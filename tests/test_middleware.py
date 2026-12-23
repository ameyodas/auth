from app.core.security import create_m2m_token, create_user_token


def test_public_endpoints_bypass_auth(client):
    # Verify health check is public and doesn't require auth
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "healthy", "version": "0.2.7"}

    # Verify public key endpoint is public
    res = client.get("/auth/public-key")
    assert res.status_code == 200
    assert "public_key" in res.json()


def test_private_endpoint_missing_auth(client):
    # GET /auth/me is private and should reject requests with no token
    res = client.get("/auth/me")
    assert res.status_code == 401
    assert "Missing or invalid authorization credentials" in res.text


def test_private_endpoint_invalid_token(client):
    # GET /auth/me should reject invalid token
    res = client.get("/auth/me", headers={"Authorization": "Bearer invalidtoken"})
    assert res.status_code == 401
    assert "Invalid or expired token" in res.text


def test_private_endpoint_valid_user_token(client):
    token = create_user_token(
        user_id="user-123",
        role="user",
        tenant_id="my-tenant",
        email="user@example.com",
    )
    res = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    data = res.json()
    assert data["user_id"] == "user-123"
    assert data["role"] == "user"
    assert data["tenant_id"] == "my-tenant"
    assert data["email"] == "user@example.com"


def test_private_endpoint_service_token_rejected_on_user_only(client):
    # M2M token has service type (gty: client-credentials)
    # /auth/me tries to read request.state.user which is None for services
    token = create_m2m_token(client_id="my-service", scopes=["resource:read"])
    res = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    # Should raise 401 not authenticated because it is not a human user context
    assert res.status_code == 401
