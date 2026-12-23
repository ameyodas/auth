import pytest

from app.core.exceptions import ServiceUnavailableError, UnauthorizedError


def test_fetch_google_jwks(mocker):
    mock_get = mocker.patch("httpx2.get")
    mock_get.return_value.status_code = 200
    mock_get.return_value.json.return_value = {"keys": [{"kid": "123", "alg": "RS256"}]}

    from app.core.social import JWK_CACHES, fetch_google_jwks

    # Reset cache to force HTTP call
    JWK_CACHES["google"] = {"keys": None, "fetched_at": 0}

    keys = fetch_google_jwks()
    assert keys == [{"kid": "123", "alg": "RS256"}]
    mock_get.assert_called_once_with("https://www.googleapis.com/oauth2/v3/certs")


def test_fetch_google_jwks_error(mocker):
    mocker.patch("httpx2.get", side_effect=Exception("Connection refused"))

    from app.core.social import JWK_CACHES, fetch_google_jwks

    JWK_CACHES["google"] = {"keys": None, "fetched_at": 0}

    with pytest.raises(ServiceUnavailableError) as exc_info:
        fetch_google_jwks()
    assert exc_info.value.status_code == 503
    assert "Failed to retrieve Google JWKS" in exc_info.value.detail


def test_verify_google_token_missing_client_id(monkeypatch):
    monkeypatch.setattr("app.core.config.settings.socials.GOOGLE", None)

    from app.core.social import verify_google_token

    with pytest.raises(ServiceUnavailableError) as exc_info:
        verify_google_token("dummy-token")
    assert exc_info.value.status_code == 503
    assert "GOOGLE_CLIENT_ID is not configured" in exc_info.value.detail


def test_verify_google_token_success(mocker, monkeypatch):
    monkeypatch.setattr("app.core.config.settings.socials.GOOGLE", "mock-client-id")

    mocker.patch("app.core.social.fetch_google_jwks", return_value=[{"kid": "key-123"}])
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "key-123"})
    mocker.patch("jwt.algorithms.RSAAlgorithm.from_jwk", return_value="pub-key")
    mocker.patch(
        "jwt.decode",
        return_value={
            "email": "user@gmail.com",
            "sub": "11223344",
            "iss": "https://accounts.google.com",
        },
    )

    from app.core.social import verify_google_token

    result = verify_google_token("dummy-token")
    assert result == {"email": "user@gmail.com", "provider_user_id": "11223344"}


def test_verify_google_token_invalid_issuer(mocker, monkeypatch):
    monkeypatch.setattr("app.core.config.settings.socials.GOOGLE", "mock-client-id")

    mocker.patch("app.core.social.fetch_google_jwks", return_value=[{"kid": "key-123"}])
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "key-123"})
    mocker.patch("jwt.algorithms.RSAAlgorithm.from_jwk", return_value="pub-key")
    mocker.patch(
        "jwt.decode",
        return_value={
            "email": "user@gmail.com",
            "sub": "11223344",
            "iss": "https://malicious-issuer.com",
        },
    )

    from app.core.social import verify_google_token

    with pytest.raises(UnauthorizedError) as exc_info:
        verify_google_token("dummy-token")
    assert exc_info.value.status_code == 401
    assert "Invalid Google ID Token" in exc_info.value.detail
