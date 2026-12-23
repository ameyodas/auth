import jwt
import pytest

from app.core.security import (
    create_m2m_token,
    create_user_token,
    get_public_key,
    hash_password,
    verify_password,
    verify_token,
)


def test_password_hashing():
    pwd = "my-secure-password"
    hashed = hash_password(pwd)
    assert hashed != pwd
    assert verify_password(pwd, hashed) is True
    assert verify_password("wrong-password", hashed) is False
    assert verify_password(pwd, "invalid_hash_string") is False


def test_create_user_token():
    user_id = "test-user-123"
    role = "admin"
    tenant_id = "tenant-xyz"
    email = "test@example.com"

    token = create_user_token(
        user_id=user_id, role=role, tenant_id=tenant_id, email=email
    )
    assert isinstance(token, str)

    # Decode and check claims
    payload = verify_token(token)
    assert payload["sub"] == user_id
    assert payload["role"] == role
    assert payload["tenant_id"] == tenant_id
    assert payload["email"] == email
    assert payload["type"] == "user"
    assert "exp" in payload


def test_create_m2m_token():
    client_id = "service-abc"
    scopes = ["resource:read", "resource:write"]

    token = create_m2m_token(client_id=client_id, scopes=scopes)
    assert isinstance(token, str)

    # Decode and check claims
    payload = verify_token(token)
    assert payload["sub"] == client_id
    assert payload["gty"] == "client-credentials"
    assert payload["scopes"] == scopes
    assert "exp" in payload


def test_verify_invalid_token():
    # Verify tampered token raises jwt.PyJWTError
    with pytest.raises(jwt.PyJWTError):
        verify_token("invalid.token.value")


def test_get_public_key():
    pub_key = get_public_key()
    assert pub_key is not None
    assert "-----BEGIN PUBLIC KEY-----" in pub_key
