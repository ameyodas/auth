import logging
import os
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import settings

logger = logging.getLogger(__name__)

# Key loading/generation
PRIVATE_KEY = None
PUBLIC_KEY = None

try:
    with open(settings.auth.JWT_PRIVATE_KEY_PATH) as f:
        PRIVATE_KEY = f.read()
    with open(settings.auth.JWT_PUBLIC_KEY_PATH) as f:
        PUBLIC_KEY = f.read()

except FileNotFoundError as e:
    logger.warning(
        f"Public and private key files not found at "
        f"{settings.auth.JWT_PRIVATE_KEY_PATH} or {settings.auth.JWT_PUBLIC_KEY_PATH}."
    )
    if settings.master.AUTO_GENERATE_KEYS:
        logger.info(
            "AUTO_GENERATE_KEYS is enabled. Generating new public and private keys..."
        )

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        PRIVATE_KEY = private_pem.decode("utf-8")
        PUBLIC_KEY = public_pem.decode("utf-8")

        os.makedirs(os.path.dirname(settings.auth.JWT_PRIVATE_KEY_PATH), exist_ok=True)
        os.makedirs(os.path.dirname(settings.auth.JWT_PUBLIC_KEY_PATH), exist_ok=True)
        with open(settings.auth.JWT_PRIVATE_KEY_PATH, "wb") as f:
            f.write(private_pem)
        with open(settings.auth.JWT_PUBLIC_KEY_PATH, "wb") as f:
            f.write(public_pem)
    else:
        raise e


def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        password_bytes = password.encode("utf-8")
        hashed_bytes = hashed.encode("utf-8")
        return bcrypt.checkpw(password_bytes, hashed_bytes)
    except Exception:
        return False


def create_access_token(data: dict, expires_delta: timedelta = None):
    payload = data.copy()
    if expires_delta:
        payload["exp"] = datetime.now(UTC) + expires_delta
    else:
        payload["exp"] = datetime.now(UTC) + timedelta(
            hours=settings.auth.JWT_EXPIRE_HOURS
        )
    return jwt.encode(payload, PRIVATE_KEY, algorithm=settings.auth.JWT_ALGORITHM)


def create_user_token(
    user_id: str, role: str, tenant_id: str, email: str, expires_delta: timedelta = None
) -> str:
    """Helper to ensure user tokens have consistent claims."""
    payload = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "tenant_id": tenant_id,
        "type": "user",
    }
    return create_access_token(payload, expires_delta)


def create_m2m_token(client_id: str, scopes: list[str] = None) -> str:
    """Helper to ensure service tokens have consistent M2M claims."""
    payload = {
        "sub": str(client_id),
        "gty": "client-credentials",  # Standard OAuth2 claim for M2M
        "scopes": scopes or [],  # Permissions for the service
    }
    return create_access_token(payload)


def verify_token(token: str):
    return jwt.decode(token, PUBLIC_KEY, algorithms=[settings.auth.JWT_ALGORITHM])


def get_public_key() -> str:
    return PUBLIC_KEY
