from app.core.config import permissions, settings


def test_settings_load():
    # Verify master settings are loaded/available
    assert settings.master is not None
    assert isinstance(settings.master.SERVICE_PORT, int)

    # Verify auth settings are loaded/available
    assert settings.auth is not None
    assert settings.auth.JWT_ALGORITHM == "RS256"

    # Verify db settings are loaded/available
    assert settings.db is not None

    # Verify role permissions are initialized
    assert permissions.role_permissions is not None
    assert "admin" in permissions.role_permissions
    assert "user" in permissions.role_permissions
