# Auth Service Documentation

This document provides a comprehensive technical overview of the Auth Service, detailing its architecture, startup sequence, token issue & verification lifecycles, database schema, hybrid web/mobile delivery strategy, and API endpoints.

---

## 1. Architectural Overview & Request Flows

The Auth Service acts as the central Identity and Access Management (IAM) provider for the ecosystem. The architecture is designed to orchestrate three key stages: **Startup**, **Token Issuance**, and **Decentralized Verification**.

```
+-----------------------------------------------------------------------------------------+
|                                  ARCHITECTURAL ECOSYSTEM                                |
+-----------------------------------------------------------------------------------------+

 [Step 1: Spawns]            +---------------------------------+
   |------------------------>|          Auth Service           |
   |                         |          (Port 8010)            |
   |                         +---------------+-----------------+
   |                                         |
   |                                         | [Step 4: GET /auth/public-key]
   |                                         | (Fetched and cached by Callee)
   |                                         v
 [Step 2: Spawns]            +---------------+-----------------+
   |------------------------>|      Service A (Callee)         |
   |                         |          (Port 8020)            |
   |                         +---------------+-----------------+
   |                                         ^
   |                                         | [Step 5: Incoming call with Bearer Token]
   |                                         | (Verified locally via cached public key)
   v                                         |
 [Step 3: Spawns]            +---------------+-----------------+
   |------------------------>|      Service B (Caller)         |
                             |          (Port 8030)            |
                             +---------------------------------+
```

### 1.1 Step-by-Step Sequence & Request Flows

#### 1. Startup Sequence
1. **Service Spawning**: The system spawns the Auth Service (port `8010`), Service A (port `8020`), and Service B (port `8030`).
2. **Keypair Initialization**: On boot, the Auth Service loads the asymmetric RSA keys (`private_key.pem`, `public_key.pem`) from `.keys/`. If these files are missing and `settings.master.AUTO_GENERATE_KEYS` is set to `true` in `settings.json`, the service automatically creates the `.keys/` directory and generates a new **RS256 Private/Public keypair**. If they are missing and `AUTO_GENERATE_KEYS` is `false`, a `FileNotFoundError` is raised.
3. **Database Setup**: Database migrations are managed via Alembic. Ensure `uv run alembic upgrade head` has been executed to establish the schema.
4. **Admin User Seeding**: The initial admin user can be provisioned using the command-line utility script `scripts/provision.py` by passing `--email`, `--password` and `--role` arguments.

#### 2. Token Issuance Flow
Tokens are issued exclusively by the central **Auth Service**:
* **Human Users**: Negotiated via `/auth/register` or `/auth/login` (returns a short-lived user JWT access token and a long-lived random refresh token).
* **Services**: Negotiated via `/auth/token` using a **Client Credentials Grant** (returns a scoped M2M access JWT).

#### 3. Token Propagation (Outbound Calls)
* **Web/Mobile Client**: Attaches the user JWT as a header: `Authorization: Bearer <jwt>`.
* **Worker Service B**: Uses the internal `M2MAuth` HTTPX handler. It intercepts outbound requests, retrieves/caches the M2M token, and automatically appends it to headers.

#### 4. Callee Verification Flow (Service A)
Downstream services verify tokens locally without calling the Auth Service for every request:
1. When a call arrives, Service A's `ServiceAuthMiddleware` checks the `Authorization` header.
2. It fetches the RSA public key from the Auth Service (`GET /auth/public-key`) once and **caches it locally**.
3. It decodes the JWT signature using the cached public key, checking expiration and payload.
4. Custom route dependencies (`PermissionChecker`) assert that the claims contain required scopes (e.g. `resource:read`).
5. Service A executes the route logic and responds to the client.

```
Client (User/Service B)            Service A (Callee)               Auth Service
  |                                       |                              |
  |-- 1. GET /api/do-work (JWT) --------->|                              |
  |                                       |-- 2. Fetch Public Key ------>|
  |                                       |<-- 3. Public Key PEM --------|
  |                                       |                              |
  |                                       |-- 4. Decode & Verify JWT     |
  |                                       |      (Signature & Expiry)    |
  |                                       |-- 5. Scope Validation        |
  |<-- 6. Success Response (JSON) --------|                              |
```

---

## 2. Core Security & Session Rotation

### 2.1 Short-Lived User Tokens
User access tokens are short-lived (**15 minutes**), ensuring that if a user token is intercepted, its validity window is extremely small.

### 2.2 Refresh Token Rotation (RTR) & Hashing
To protect users against session hijacking and replay attacks:
1. **Hashing (SHA-256)**: When a refresh token is generated, the Auth Service hashes it using SHA-256 before writing to the database column (`UserRefreshToken.token_hash`). Only the plaintext version is returned to the client.
2. **Rotation**: When a client refreshes, the Auth Service verifies the hash, **deletes the old hash from SQLite**, writes a new hashed token, and issues a brand-new token pair.
3. **Replay Rejection**: If an attacker attempts to reuse a revoked refresh token, the server yields a `401 Unauthorized` response.
4. **Automated Cleanup**: A periodic background task (`cleanup_expired_tokens_loop`) automatically sweeps the database and deletes expired tokens to optimize storage and performance.

### 2.3 Initial Seeding
The first admin account can be seeded by running the `scripts/provision.py` script with the `--email`, `--password` and `--role` command-line options.

---

## 3. Database Schema

The SQLite database (`.db/auth.db`) contains two tables:

### 3.1 `users` Table
```sql
CREATE TABLE users (
    id VARCHAR PRIMARY KEY,
    email VARCHAR UNIQUE NOT NULL,
    password_hash VARCHAR NOT NULL,
    role VARCHAR NOT NULL
);
```

### 3.2 `user_refresh_tokens` Table
```sql
CREATE TABLE user_refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id VARCHAR NOT NULL,
    token_hash VARCHAR UNIQUE NOT NULL,
    expires_at DATETIME NOT NULL
);
CREATE INDEX ix_user_refresh_tokens_user_id ON user_refresh_tokens (user_id);
CREATE UNIQUE INDEX ix_user_refresh_tokens_token_hash ON user_refresh_tokens (token_hash);
```

### 3.3 `user_social_identities` Table
```sql
CREATE TABLE user_social_identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id VARCHAR NOT NULL,
    provider VARCHAR NOT NULL,
    provider_user_id VARCHAR NOT NULL,
    linked_at DATETIME NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE(provider, provider_user_id)
);
CREATE INDEX ix_user_social_identities_user_id ON user_social_identities (user_id);
```

---

## 4. Hybrid Web/Mobile Delivery Strategy

The service supports both browser and mobile clients simultaneously:
* **Browsers (Cookie-based)**: Refresh tokens are set via `Set-Cookie` with `HttpOnly; SameSite=Lax; Path=/auth;` settings. Both the `HttpOnly` and `Secure` flags are configurable via `settings.json` (`cookie_httponly` and `cookie_secure`). When `HttpOnly` is enabled, client-side JavaScript cannot read the cookie, completely mitigating **Cross-Site Scripting (XSS)** token theft.
* **Mobile Apps (JSON-based)**: Refresh tokens are returned in the JSON body. Native apps store the token in secure system sandboxes (e.g. iOS Keychain).

---

## 5. Detailed API Endpoints Reference

### 5.1 Authentication Endpoints (`/auth`)

#### 1. Register User
* **Path**: `POST /auth/register`
* **Request Body**:
  ```json
  {
    "email": "user@example.com",
    "password": "strong-password-123",
    "role": "admin"
  }
  ```
* **Response (JSON & Cookie)**:
  - Header: `Set-Cookie: refresh_token=<plain>; HttpOnly; Path=/auth`
  - Body (`TokenResponse`):
    ```json
    {
      "access_token": "eyJhbGciOi...",
      "refresh_token": "RVkevZTd...",
      "token_type": "Bearer",
      "message": "Registration successful.",
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948"
    }
    ```

#### 2. Login User
* **Path**: `POST /auth/login`
* **Request Body**:
  ```json
  {
    "email": "user@example.com",
    "password": "strong-password-123"
  }
  ```
* **Response**:
  - Header: `Set-Cookie: refresh_token=<plain>; HttpOnly; Path=/auth`
  - Body:
    ```json
    {
      "access_token": "eyJhbGciOi...",
      "refresh_token": "RVkevZTd...",
      "token_type": "Bearer",
      "message": null,
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948"
    }
    ```

#### 3. Google Sign-in
* **Path**: `POST /auth/google`
* **Description**: Register or Login using a Google ID token. If the user's email does not exist in the database, registers a new user with the requested role (defaults to `user`). If the email already exists, automatically links the Google social identity and logs the user in (ignoring the requested role).
* **Request Body**:
  ```json
  {
    "id_token": "eyJhbGciOi...",
    "role": "user"
  }
  ```
* **Response**:
  - Header: `Set-Cookie: refresh_token=<plain>; HttpOnly; Path=/auth`
  - Body:
    ```json
    {
      "access_token": "eyJhbGciOi...",
      "refresh_token": "RVkevZTd...",
      "token_type": "Bearer",
      "message": "Authentication successful.",
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948"
    }
    ```

#### 4. Refresh Session
* **Path**: `POST /auth/refresh`
* **Request Header**: Optional cookie containing `refresh_token` (web).
* **Request Body**: Optional JSON body `{"refresh_token": "..."}` (mobile).
* **Response**: Same as Login (returns rotated access & refresh tokens).

#### 5. Logout User
* **Path**: `POST /auth/logout`
* **Request**: Optional cookie or body. Deletes database session.
* **Response**:
  - Header: Wipes cookie (`Max-Age=0`).
  - Body: `{"detail": "Successfully logged out"}`

#### 6. Get Public Key
* **Path**: `GET /auth/public-key`
* **Response**:
  ```json
  {
    "public_key": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkq..."
  }
  ```

#### 7. Client Credentials Grant (M2M)
* **Path**: `POST /auth/token`
* **Content-Type**: `application/x-www-form-urlencoded` or `application/json`
* **Parameters**:
  - `grant_type`: `"client_credentials"`
  - `client_id`: `"service-b-client-id"`
  - `client_secret`: `"..."`
* **Response**:
  ```json
  {
    "access_token": "eyJhbGc...",
    "token_type": "Bearer",
    "expires_in": 28800
  }
  ```

#### 8. User Details
* **Path**: `GET /auth/me`
* **Headers**: `Authorization: Bearer <user_access_token>`
* **Response**:
  ```json
  {
    "user_id": "aedf79ba...",
    "email": "user@example.com",
    "role": "admin",
    "tenant_id": "default"
  }
  ```

---

### 5.2 Utility Endpoints

Utility endpoints are designed for diagnostic and spec access, bypassing validation.

#### 1. System Health Status
* **Path**: `GET /health`
* **Response**:
  ```json
  {
    "status": "healthy"
  }
  ```

#### 2. Swagger UI Documentation
* **Path**: `GET /docs`
* **Response**: Interactive API console HTML.

#### 3. OpenAPI Schema
* **Path**: `GET /openapi.json`
* **Response**: The raw OpenAPI JSON specification schema.

---

### 5.3 User Management Endpoints

#### 1. List Users
* **Path**: `GET /auth/users`
* **Headers**: `Authorization: Bearer <admin_access_token>`
* **Permission Required**: `user:read` (Admin role)
* **Response**:
  ```json
  {
    "users": [
      {
        "id": "aedf79ba...",
        "email": "user@example.com",
        "role": "admin"
      }
    ]
  }
  ```

#### 2. Get User Detail
* **Path**: `GET /auth/users/{user_id}`
* **Headers**: `Authorization: Bearer <admin_access_token>`
* **Permission Required**: `user:read` (Admin role)
* **Response**:
  ```json
  {
    "id": "aedf79ba...",
    "email": "user@example.com",
    "role": "admin"
  }
  ```

