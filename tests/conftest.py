# ruff: noqa: E402
import atexit
import os
import shutil
import tempfile

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import permissions, settings

# Create an isolated temporary directory for test keys to avoid touching any production/dev keys
test_keys_dir = tempfile.mkdtemp()
settings.auth.JWT_PRIVATE_KEY_PATH = os.path.join(test_keys_dir, "private_key.pem")
settings.auth.JWT_PUBLIC_KEY_PATH = os.path.join(test_keys_dir, "public_key.pem")
settings.db.DB_ENCRYPTION_KEY_PATH = os.path.join(test_keys_dir, "db_encryption.key")
settings.master.AUTO_GENERATE_KEYS = True
permissions.role_permissions.update(
    {
        "user": [],
        "staff": [],
        "resource-admin": [
            "resource:read",
            "resource:write",
            "resource:delete",
        ],
        "admin": [
            "user:read",
        ],
    }
)
permissions.clients.update(
    {
        "test-service-a": {
            "client_secret": "super-secret-key-a",
            "scopes": ["resource:read", "resource:write"],
        },
        "test-service-b": {
            "client_secret": "super-secret-key-b",
            "scopes": ["resource:read"],
        },
    }
)

# Register cleanup on exit
atexit.register(lambda: shutil.rmtree(test_keys_dir, ignore_errors=True))

from app.core.database import Base, get_db  # isort: skip
from app.main import app  # isort: skip

# Import models to register them on Base.metadata

# In-memory SQLite with StaticPool so all connections share the same database
SQLALCHEMY_DATABASE_URL = "sqlite://"
test_engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(name="db_session", scope="function")
def db_session_fixture():
    # Bind the engine and create tables
    Base.metadata.create_all(bind=test_engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=test_engine)


@pytest.fixture(name="client", scope="function")
def client_fixture(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    from fastapi.testclient import TestClient

    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
