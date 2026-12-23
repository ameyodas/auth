# Automated Testing Documentation

This document explains the technical architecture, database isolation, and test verification flows configured in the pytest-based test suite.

---

## 1. Test Environment Setup

The test orchestrator uses **`pytest`** to execute tests in complete isolation. Rather than spawning background server subprocesses on local ports (which can result in port collisions and orphaned processes), the tests run directly in-memory against a mock environment:

```
+-------------------------------------------------------------+
|                           pytest                            |
|                     (Test Orchestrator)                     |
+-------------------------------------------------------------+
            |                    |                    |
            v                    v                    v
  +------------------+ +------------------+ +------------------+
  |  conftest.py     | |  Test Cases      | |  Mock Clients    |
  |  (Database/Client│ |  (API & Core)    | |  (Google, HTTP)  |
  |   Fixtures)      | |                  | |                  |
  +------------------+ +------------------+ +------------------+
```

1. **Database Isolation**: The `db_session` fixture creates an in-memory SQLite database (`sqlite://`) using SQLAlchemy's `StaticPool`. Tables are dynamically created at the start of each test function and dropped at the end, guaranteeing zero test interference.
2. **FastAPI TestClient**: The `client` fixture overrides the `get_db` dependency of the FastAPI application, redirecting all API queries to the isolated in-memory test database.
3. **Mocking External APIs**: External integrations (such as Google OAuth endpoint calls) are mocked out using `pytest-mock` to guarantee that the tests do not make actual network requests and can execute instantly.

---

## 2. Testing Shared Service Components (`auth_client.py`)

We verify the central authentication client utilities (`M2MAuth`, `ServiceAuthMiddleware`, and `PermissionChecker`) that are used by microservices:

* **`M2MAuth` (HTTPX2 Auth handler)**: Tests sync and async automated token negotiation. It verifies that when the client requests an M2M token from `/auth/token`, it caches the token, handles expiration refresh buffers, and appends the proper `Authorization: Bearer <token>` header to outgoing HTTP requests.
* **`ServiceAuthMiddleware` (FastAPI Middleware)**: Tests signature verification. We register this middleware on a test FastAPI instance and verify it intercepts requests, decodes scopes/claims, and handles valid/invalid/missing tokens correctly.
* **`PermissionChecker`**: Verifies permission checks. We assert it blocks or permits calls for M2M services (checking JWT scopes) and human users (checking role permissions configured in `.config/security.json`).

---

## 3. Test Cases & Execution Flows

### User Registration (`test_auth_api.py`)
- **Registration**: Asserts that registering with any valid role issues access/refresh tokens.
- **Role Validation**: Asserts that registering with invalid roles gets rejected with `400 Bad Request`.
- **Duplicate Registration**: Asserts that duplicate registrations are blocked.

### User Login & Refresh Token Rotation
- **Successful Credentials Verification**: Asserts that valid credentials yield active access/refresh tokens.
- **Refresh Token Rotation**: Verifies that refreshing via request body or cookies returns a new rotated token pair, revokes the old refresh token, and blocks replay attacks (reusing old tokens yields `401 Unauthorized`).
- **Logout**: Asserts that logging out revokes the active refresh token and clears client cookies.

### Machine-to-Machine (M2M) Authentication
- Verifies that calling `POST /auth/token` with valid client credentials returns an M2M bearer token.
- Asserts that invalid credentials, missing parameters, or unsupported grant types return correct errors (`401` or `400`).

### Role-Based Access Controls
- Verifies that user management list (`GET /auth/users`) and details (`GET /auth/users/{user_id}`) restrict access to admin tokens, returning `403 Forbidden` for standard user tokens.

### Google Social Sign-In
- Mocks Google validation claims to verify Google account registrations, session token issuances, auto-linking of existing password accounts with the same email, and role parameter security.

---

## 4. Running the Tests

To run the full test suite with verbose detail:

```bash
PYTHONPATH=. pytest -v
```n.
