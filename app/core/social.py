import time

import httpx2
import jwt

from app.core.config import settings
from app.core.exceptions import ServiceUnavailableError, UnauthorizedError

# In-memory cache for provider JWKs
JWK_CACHES = {"google": {"keys": None, "fetched_at": 0}}
CACHE_TTL = 3600


def fetch_google_jwks() -> list:
    cache = JWK_CACHES["google"]
    if not cache["keys"] or (time.time() - cache["fetched_at"] > CACHE_TTL):
        try:
            res = httpx2.get("https://www.googleapis.com/oauth2/v3/certs")
            res.raise_for_status()
            keys = res.json().get("keys", [])
            JWK_CACHES["google"] = {"keys": keys, "fetched_at": time.time()}
        except Exception as e:
            raise ServiceUnavailableError(
                f"Failed to retrieve Google JWKS: {str(e)}"
            ) from e
    return JWK_CACHES["google"]["keys"]


def verify_google_token(id_token_str: str) -> dict:
    client_id = settings.socials.GOOGLE

    if not client_id:
        raise ServiceUnavailableError("GOOGLE_CLIENT_ID is not configured in settings.")

    keys = fetch_google_jwks()

    try:
        header = jwt.get_unverified_header(id_token_str)
        jwk = next(k for k in keys if k["kid"] == header["kid"])
        public_key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk)

        payload = jwt.decode(
            id_token_str,
            public_key,
            algorithms=["RS256"],
            audience=client_id,
            options={"verify_iss": False},
        )

        issuer = payload.get("iss", "")
        if issuer not in ["accounts.google.com", "https://accounts.google.com"]:
            raise ValueError(f"Invalid issuer: {issuer}")

        return {"email": payload.get("email"), "provider_user_id": payload.get("sub")}
    except Exception as e:
        raise UnauthorizedError(f"Invalid Google ID Token: {str(e)}") from e
