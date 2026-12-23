import json
import logging
import os

from cryptography.fernet import Fernet

from app.core.config import settings

logger = logging.getLogger(__name__)

ENCRYPTION_KEY = None

try:
    with open(settings.db.DB_ENCRYPTION_KEY_PATH, encoding="utf-8") as f:
        ENCRYPTION_KEY = f.read().strip()

except FileNotFoundError as e:
    logger.warning(
        f"Encryption key file not found at {settings.db.DB_ENCRYPTION_KEY_PATH}."
    )
    if settings.master.AUTO_GENERATE_KEYS:
        logger.info("AUTO_GENERATE_KEYS is enabled. Generating new encryption key...")
        ENCRYPTION_KEY = Fernet.generate_key().decode()
        os.makedirs(os.path.dirname(settings.db.DB_ENCRYPTION_KEY_PATH), exist_ok=True)
        with open(settings.db.DB_ENCRYPTION_KEY_PATH, "w", encoding="utf-8") as f:
            f.write(ENCRYPTION_KEY)
    else:
        raise e

cipher = Fernet(ENCRYPTION_KEY.encode())


def encrypt_data(data: dict) -> str:
    """Serializes and encrypts a dictionary payload if encryption key is present; otherwise returns plain JSON string."""
    json_bytes = json.dumps(data).encode("utf-8")
    encrypted_bytes = cipher.encrypt(json_bytes)
    return encrypted_bytes.decode("utf-8")


def decrypt_data(encrypted_str: str) -> dict:
    """Decrypts a ciphertext string back to a dictionary; falls back to loading as plain JSON if cipher is not configured or decryption fails."""
    try:
        encrypted_bytes = encrypted_str.encode("utf-8")
        decrypted_bytes = cipher.decrypt(encrypted_bytes)
        return json.loads(decrypted_bytes.decode("utf-8"))
    except Exception as decrypt_err:
        logger.warning(
            f"Decryption failed: {decrypt_err}. Attempting fallback to plaintext JSON."
        )
        # If decryption fails, check if the string itself is valid JSON (e.g. legacy plaintext data)
        try:
            return json.loads(encrypted_str)
        except Exception:
            raise ValueError(
                "Failed to decrypt credentials, and payload is not valid plaintext JSON."
            ) from decrypt_err
