import pytest

from app.core.encryption import decrypt_data, encrypt_data


def test_encryption_decryption_flow():
    data = {"secret_key": "some-api-key", "nested": {"val": 123}}
    encrypted = encrypt_data(data)
    assert isinstance(encrypted, str)
    assert encrypted != str(data)

    decrypted = decrypt_data(encrypted)
    assert decrypted == data


def test_decryption_fallback_plaintext():
    # Verify fallback to plaintext JSON string if cipher decryption fails
    plaintext_json = '{"client_secret": "raw-secret-key-123"}'
    decrypted = decrypt_data(plaintext_json)
    assert decrypted == {"client_secret": "raw-secret-key-123"}


def test_decryption_invalid_data():
    # Verify invalid JSON and invalid cipher raises ValueError
    with pytest.raises(ValueError, match="Failed to decrypt credentials"):
        decrypt_data("not-valid-json-or-ciphertext")
