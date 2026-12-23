from app.core.security import create_user_token


def test_health_endpoint(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "healthy", "version": "0.2.7"}


def test_public_key_endpoint(client):
    res = client.get("/auth/public-key")
    assert res.status_code == 200
    assert "public_key" in res.json()


def test_register_endpoints(client):
    # 1. Register user
    res = client.post(
        "/auth/register",
        json={
            "email": "user@example.com",
            "password": "password-123",
            "role": "user",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["access_token"] is not None
    assert data["refresh_token"] is not None
    assert data["user_id"] is not None
    assert "message" in data

    # 2. Register admin
    res = client.post(
        "/auth/register",
        json={
            "email": "admin@example.com",
            "password": "password-123",
            "role": "admin",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["access_token"] is not None
    assert data["refresh_token"] is not None

    # 3. Register duplicate email
    res = client.post(
        "/auth/register",
        json={
            "email": "user@example.com",
            "password": "password-123",
            "role": "user",
        },
    )
    assert res.status_code == 409
    assert "Email already registered" in res.json()["detail"]

    # 4. Register with invalid role
    res = client.post(
        "/auth/register",
        json={
            "email": "other@example.com",
            "password": "password-123",
            "role": "super-user",
        },
    )
    assert res.status_code == 400
    assert "Invalid role" in res.json()["detail"]


def test_login_flow(client):
    reg_res = client.post(
        "/auth/register",
        json={
            "email": "new_admin@example.com",
            "password": "secure-pwd-123",
            "role": "admin",
        },
    )
    assert reg_res.status_code == 200
    user_id = reg_res.json()["user_id"]

    login_res = client.post(
        "/auth/login",
        json={"email": "new_admin@example.com", "password": "secure-pwd-123"},
    )
    assert login_res.status_code == 200
    login_data = login_res.json()
    assert login_data["access_token"] is not None
    assert login_data["refresh_token"] is not None
    assert login_data["user_id"] == user_id


def test_login_invalid_credentials(client):
    # Register user
    client.post(
        "/auth/register",
        json={
            "email": "basic@example.com",
            "password": "password-123",
            "role": "user",
        },
    )

    # Login with wrong password
    res = client.post(
        "/auth/login",
        json={"email": "basic@example.com", "password": "wrong-password"},
    )
    assert res.status_code == 401
    assert "Invalid email or password" in res.json()["detail"]

    # Login with wrong email
    res = client.post(
        "/auth/login",
        json={"email": "non-existent@example.com", "password": "password-123"},
    )
    assert res.status_code == 401


def test_refresh_token_rotation_and_revocation(client):
    # 1. Register and Login to get tokens
    client.post(
        "/auth/register",
        json={
            "email": "rotator@example.com",
            "password": "password-123",
            "role": "user",
        },
    )
    login_res = client.post(
        "/auth/login",
        json={"email": "rotator@example.com", "password": "password-123"},
    )
    refresh_token_1 = login_res.json()["refresh_token"]

    # 2. Refresh tokens using request body (refresh token rotation)
    refresh_res_1 = client.post(
        "/auth/refresh", json={"refresh_token": refresh_token_1}
    )
    assert refresh_res_1.status_code == 200
    data_1 = refresh_res_1.json()
    refresh_token_2 = data_1["refresh_token"]
    assert refresh_token_2 != refresh_token_1

    # 3. Attempt to reuse rotated refresh_token_1 (should fail)
    reuse_res = client.post("/auth/refresh", json={"refresh_token": refresh_token_1})
    assert reuse_res.status_code == 401
    assert "Invalid refresh token" in reuse_res.json()["detail"]

    # 4. Refresh tokens using request cookies
    # Set the cookie manually
    client.cookies.set("refresh_token", refresh_token_2)
    refresh_res_2 = client.post("/auth/refresh")
    assert refresh_res_2.status_code == 200
    data_2 = refresh_res_2.json()
    refresh_token_3 = data_2["refresh_token"]
    assert refresh_token_3 != refresh_token_2

    # 5. Logout (should revoke refresh_token_3 and clear cookie)
    logout_res = client.post("/auth/logout", json={"refresh_token": refresh_token_3})
    assert logout_res.status_code == 200

    # 6. Try to refresh after logout (should fail)
    post_logout_res = client.post(
        "/auth/refresh", json={"refresh_token": refresh_token_3}
    )
    assert post_logout_res.status_code == 401


def test_m2m_token_credentials(client):
    # 1. Request token with valid client id and secret
    res = client.post(
        "/auth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "test-service-b",
            "client_secret": "super-secret-key-b",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["access_token"] is not None
    assert data["token_type"] == "Bearer"

    # 2. Request token via json body
    res = client.post(
        "/auth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": "test-service-b",
            "client_secret": "super-secret-key-b",
        },
    )
    assert res.status_code == 200

    # 3. Invalid credentials
    res = client.post(
        "/auth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "test-service-b",
            "client_secret": "wrong-secret",
        },
    )
    assert res.status_code == 401

    # 4. Missing parameters
    res = client.post(
        "/auth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "test-service-b",
        },
    )
    assert res.status_code == 400


def test_users_retrieval(client):
    # Create test users
    admin_token = create_user_token("admin-id", "admin", "default", "admin@example.com")
    user_token = create_user_token("user-id", "user", "default", "user@example.com")

    # 1. Register a user so we have someone in database
    reg_res = client.post(
        "/auth/register",
        json={
            "email": "user1@example.com",
            "password": "password-123",
            "role": "user",
        },
    )
    user1_id = reg_res.json()["user_id"]

    # 2. List users as non-admin (should fail)
    res = client.get("/auth/users", headers={"Authorization": f"Bearer {user_token}"})
    assert res.status_code == 403

    # 3. List users as admin (should succeed)
    res = client.get("/auth/users", headers={"Authorization": f"Bearer {admin_token}"})
    assert res.status_code == 200
    data = res.json()
    assert "users" in data
    emails = [u["email"] for u in data["users"]]
    assert "user1@example.com" in emails

    # 4. Get user detail as non-admin (should fail)
    res = client.get(
        f"/auth/users/{user1_id}",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert res.status_code == 403

    # 5. Get user detail as admin (should succeed)
    res = client.get(
        f"/auth/users/{user1_id}", headers={"Authorization": f"Bearer {admin_token}"}
    )
    assert res.status_code == 200
    assert res.json()["email"] == "user1@example.com"

    # 6. Non-existent user detail as admin (should return 404)
    res = client.get(
        "/auth/users/non-existent-id",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert res.status_code == 404


def test_google_login_flow(client, mocker, monkeypatch):
    monkeypatch.setattr(
        "app.core.config.settings.socials.GOOGLE", "mock-google-client-id"
    )

    # Mock the verification claims
    mock_verify = mocker.patch(
        "app.services.auth.verify_google_token",
        return_value={
            "email": "google_new@example.com",
            "provider_user_id": "google-sub-xyz",
        },
    )

    # 1. New Google Login (role: user) -> issues session tokens
    res = client.post(
        "/auth/google", json={"id_token": "valid-token-str", "role": "user"}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["access_token"] is not None
    assert data["refresh_token"] is not None
    assert data["user_id"] is not None
    user_id = data["user_id"]

    # 2. Existing Google Login (subsequent login)
    mock_verify.return_value = {
        "email": "google_new@example.com",
        "provider_user_id": "google-sub-xyz",
    }
    res = client.post(
        "/auth/google", json={"id_token": "valid-token-str", "role": "user"}
    )
    assert res.status_code == 200
    assert res.json()["user_id"] == user_id

    # 3. Google Login auto-linking (existing password account)
    # First, register via standard password flow
    client.post(
        "/auth/register",
        json={
            "email": "linked@example.com",
            "password": "password-123",
            "role": "user",
        },
    )
    # Then login via Google with same email
    mock_verify.return_value = {
        "email": "linked@example.com",
        "provider_user_id": "google-sub-linked",
    }
    res = client.post(
        "/auth/google", json={"id_token": "valid-token-str", "role": "user"}
    )
    assert res.status_code == 200
    assert res.json()["access_token"] is not None

    # 4. Google Login with new admin role
    mock_verify.return_value = {
        "email": "google_admin@example.com",
        "provider_user_id": "google-sub-admin",
    }
    res = client.post(
        "/auth/google", json={"id_token": "valid-token-str", "role": "admin"}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["access_token"] is not None
