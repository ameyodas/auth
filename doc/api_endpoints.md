# Auth API Endpoints Reference

This document provides a complete, structured, and detailed specification of all API endpoints exposed by the Auth Service. 

---

## 1. Authentication & Security Mechanics

### 1.1 Authentication Types

The service supports two primary authentication modes:
1. **Human User Context**: Users register and login. The service issues a short-lived access token (JWT, valid for 15 minutes) and a long-lived refresh token (random string, valid for 7 days, with Refresh Token Rotation).
2. **Machine-to-Machine (M2M) Service Context**: Services authenticate using the Client Credentials grant (`POST /auth/token`) to obtain a scoped access token (JWT).

### 1.2 Access & Refresh Token Headers
- **Access Tokens**: Must be sent in the HTTP `Authorization` header on all protected paths as a Bearer token:
  ```http
  Authorization: Bearer <jwt_access_token>
  ```
- **Refresh Tokens**: Delivered to web clients via secure, HttpOnly, SameSite cookie:
  ```http
  Set-Cookie: refresh_token=<plaintext_token>; HttpOnly; Secure; SameSite=Lax; Path=/auth; Max-Age=604800
  ```
  And also returned in the JSON body response for mobile/native clients that manage keychains.

### 1.3 Downstream Forwarding (Gateway Middleware)
When downstream API Gateway middleware (`GatewayAuthMiddleware`) validates the Bearer token, it injects identity headers to downstream components:
* **For Human Users**:
  - `x-user-id`: User ID (sub claim)
  - `x-user-role`: User Role (e.g. `user`, `staff`, `resource-admin`, `admin`)
  - `x-tenant-id`: Tenant ID
* **For Services (M2M)**:
  - `x-service-id`: Client ID (sub claim)
  - `x-service-scopes`: Comma-separated scope list (e.g. `resource:read,resource:write`)

### 1.4 Role Permissions
Role permissions are defined in `.config/security.json`:
- `user`: No permissions by default.
- `staff`: No permissions by default.
- `resource-admin`: Resource management permissions: `resource:read`, `resource:write`, `resource:delete`.
- `admin`: User management permissions: `user:read`.

---

## 2. API Endpoint Directory

- **Public Authentication**
  - [POST /auth/register](#1-register-user)
  - [POST /auth/login](#2-login-user)
  - [POST /auth/google](#3-google-sign-in)
  - [POST /auth/refresh](#4-refresh-session)
  - [POST /auth/logout](#5-logout-user)
  - [POST /auth/token](#6-client-credentials-grant-m2m)
- **User Profile & Management**
  - [GET /auth/me](#7-get-current-user-details)
  - [GET /auth/users](#8-list-all-users-admin-only)
  - [GET /auth/users/{user_id}](#9-get-user-details-admin-only)
- **System Utilities & Specifications**
  - [GET /auth/public-key](#10-get-public-key)
  - [GET /health](#11-health-check)
  - [GET /docs](#12-interactive-documentation-swagger-ui)
  - [GET /openapi.json](#13-openapi-schema-specification)

---

## 3. Endpoint Reference

### 1. Register User

* **Path**: `POST /auth/register`
* **Description**: Register a new user.
* **Authentication**: None (Public).
* **Request Content-Type**: `application/json`
* **Request Schema (`RegisterRequest`)**:
  | Field | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `email` | string | Yes | Email address of the user. |
  | `password` | string | Yes | Plaintext password. |
  | `role` | string | Yes | Desired role. Must be one of the roles defined in `.config/security.json` (by default: `user`, `staff`, `resource-admin`, `admin`). |

* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Cookies Set**: `refresh_token` (Web clients)
  - **Response Body (`TokenResponse`)**:
    ```json
    {
      "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
      "refresh_token": "aTcyRXZrZXZaVGRfa...",
      "token_type": "Bearer",
      "message": "Registration successful.",
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948"
    }
    ```

---

### 2. Login User

* **Path**: `POST /auth/login`
* **Description**: Authenticate using email and password. Returns JWT access token and refresh token, and sets the HTTP response cookie for browsers.
* **Authentication**: None (Public).
* **Request Content-Type**: `application/json`
* **Request Schema (`LoginRequest`)**:
  | Field | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `email` | string | Yes | Email address of the user. |
  | `password` | string | Yes | User password. |

* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Cookies Set**: `refresh_token`
  - **Response Body (`TokenResponse`)**:
    ```json
    {
      "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
      "refresh_token": "aTcyRXZrZXZaVGRfa...",
      "token_type": "Bearer",
      "message": null,
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948"
    }
    ```

* **Error Responses**:
  - **`401 Unauthorized`**: Incorrect email or password.
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Invalid email or password"
}
    ```

---

### 3. Google Sign-in

* **Path**: `POST /auth/google`
* **Description**: Register or Login using a Google ID token. If the user's email does not exist in the database, registers a new user with the requested role (defaults to `user`). If the email already exists, automatically links the Google social identity and logs the user in (ignoring the requested role).
* **Authentication**: None (Public).
* **Request Content-Type**: `application/json`
* **Request Schema (`GoogleLoginRequest`)**:
  | Field | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `id_token` | string | Yes | The cryptographically signed Google ID token (JWT) returned by Google's client SDK. |
  | `role` | string | No | Desired role for new registrations. Defaults to `user`. Ignored for existing users. |

* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Cookies Set**: `refresh_token`
  - **Response Body (`TokenResponse`)**:
    ```json
    {
      "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
      "refresh_token": "aTcyRXZrZXZaVGRfa...",
      "token_type": "Bearer",
      "message": "Authentication successful.",
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948"
    }
    ```

---

### 4. Refresh Session

* **Path**: `POST /auth/refresh`
* **Description**: Perform Refresh Token Rotation (RTR). Deletes the old refresh token, registers a new refresh token hash, and returns a new access & refresh token pair. Works via cookie (web) or JSON body (mobile/native).
* **Authentication**: Public (authenticates via current refresh token).
* **Request Content-Type**: `application/json` (optional body)
* **Request Parameters**:
  - **Cookie (Optional)**: `refresh_token` header cookie.
  - **Body (Optional, `RefreshTokenRequest`)**:
    | Field | Type | Required | Description |
    | :--- | :--- | :--- | :--- |
    | `refresh_token` | string | No | Refresh token if not sent via cookie. |

* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Cookies Set**: Updated `refresh_token` (new rotated token value)
  - **Response Body (`TokenResponse`)**:
    ```json
    {
      "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
      "refresh_token": "bV9mY2QxYTUyZTQ5...",
      "token_type": "Bearer",
      "message": null,
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948"
    }
    ```

* **Error Responses**:
  - **`401 Unauthorized`**: Token missing, expired, or invalid. (If expired or invalid, it deletes the token entry from the database).
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Refresh token is missing"
}
    ```
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Refresh token has expired"
}
    ```

---

### 5. Logout User

* **Path**: `POST /auth/logout`
* **Description**: Revoke user session. Deletes the active refresh token from the database and clears the browser cookie.
* **Authentication**: Public (authenticates via current refresh token).
* **Request Content-Type**: `application/json` (optional body)
* **Request Parameters**:
  - **Cookie (Optional)**: `refresh_token` header cookie.
  - **Body (Optional, `RefreshTokenRequest`)**:
    | Field | Type | Required | Description |
    | :--- | :--- | :--- | :--- |
    | `refresh_token` | string | No | Refresh token value (for mobile clients). |

* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Cookies Modified**: `refresh_token` is cleared (`Max-Age=0`)
  - **Response Body**:
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Successfully logged out"
}
    ```

---

### 6. Client Credentials Grant (M2M)

* **Path**: `POST /auth/token`
* **Description**: Service-to-service Machine-to-Machine authentication. Yields a scoped access token.
* **Authentication**: Client credentials (configured in `.config/security.json`).
* **Request Content-Type**: Supports either `application/x-www-form-urlencoded` OR `application/json`.
* **Request Parameters**:
  | Field | Type | Required | Description |
  | :--- | :--- | :--- | :--- |
  | `grant_type` | string | Yes | Must be exactly `"client_credentials"`. |
  | `client_id` | string | Yes | Registered service identifier. |
  | `client_secret` | string | Yes | Configured secret for the service. |
  | `audience` | string | No | Target resource identifier (optional, ignored in check). |

* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Response Body**:
    ```json
    {
      "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
      "token_type": "Bearer",
      "expires_in": 28800
    }
    ```

* **Error Responses**:
  - **`400 Bad Request`**: Missing inputs or invalid grant type.
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Missing required parameters: grant_type, client_id, client_secret"
}
    ```
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Unsupported grant_type. Must be 'client_credentials'"
}
    ```
  - **`401 Unauthorized`**: Incorrect credentials.
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Invalid client credentials"
}
    ```

---

### 7. Get Current User Details

* **Path**: `GET /auth/me`
* **Description**: Retrieve the profile metadata of the human user associated with the active token.
* **Authentication**: Required (`Authorization: Bearer <user_access_token>`).
* **Response Body**:
  - **Status Code**: `200 OK`
  - **Response Body**:
    ```json
    {
      "user_id": "c8d07000-4b4d-4501-aadc-a65a99109948",
      "email": "user@example.com",
      "role": "user",
      "tenant_id": "default"
    }
    ```

* **Error Responses**:
  - **`401 Unauthorized`**: Access token is missing, expired, or invalid.
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Missing or invalid authorization credentials"
}
    ```

---

### 8. List All Users (Admin Only)

* **Path**: `GET /auth/users`
* **Description**: List all registered users (IDs, emails, and roles).
* **Authentication**: Required. Requires `user:read` scope/permission. (Held by `admin` role by default).
* **Request Headers**:
  - `Authorization: Bearer <admin_access_token>`
* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Response Body**:
    ```json
    {
      "users": [
        {
          "id": "c8d07000-4b4d-4501-aadc-a65a99109948",
          "email": "admin@example.com",
          "role": "admin"
        },
        {
          "id": "9a12a3bc-1123-456b-a25e-3990bbf812bc",
          "email": "staff@example.com",
          "role": "staff"
        }
      ]
    }
    ```

* **Error Responses**:
  - **`403 Forbidden`**: Token is valid, but the caller's role doesn't have the `user:read` permission.
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "Forbidden: You do not have permission to perform this action."
}
    ```

---

### 9. Get User Details (Admin Only)

* **Path**: `GET /auth/users/{user_id}`
* **Description**: Get full details of a specific user.
* **Authentication**: Required. Requires `user:read` scope/permission. (Held by `admin` role by default).
* **Request Headers**:
  - `Authorization: Bearer <admin_access_token>`
* **Path Parameters**:
  - `user_id` (string, required): The unique ID of the target user.

* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Response Body**:
    ```json
    {
      "id": "9a12a3bc-1123-456b-a25e-3990bbf812bc",
      "email": "staff@example.com",
      "role": "staff"
    }
    ```

* **Error Responses**:
  - **`403 Forbidden`**: Missing `user:read` permission.
  - **`404 Not Found`**: The requested `user_id` does not exist in the database.
    ```json
    {
  "status": "error",
  "error_code": "APP_ERROR",
  "detail": "User not found"
}
    ```

---

### 10. Get Public Key

* **Path**: `GET /auth/public-key`
* **Description**: Retrieve the RS256 PEM-formatted public key for locally validating JWT access tokens.
* **Authentication**: None (Public).
* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Response Body**:
    ```json
    {
      "public_key": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAv1K58w...\n-----END PUBLIC KEY-----\n"
    }
    ```

---

### 11. Health Check

* **Path**: `GET /health`
* **Description**: Returns the operational status of the auth service.
* **Authentication**: None (Public).
* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Response Body**:
    ```json
    {
      "status": "healthy"
    }
    ```

---

### 12. Interactive Documentation (Swagger UI)

* **Path**: `GET /docs`
* **Description**: Renders interactive web UI documentation for testing the APIs.
* **Authentication**: None (Public).
* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Content-Type**: `text/html`
  - **Response Body**: Swagger UI HTML document.

---

### 13. OpenAPI Schema Specification

* **Path**: `GET /openapi.json`
* **Description**: Get raw OpenAPI 3.0 specification metadata in JSON format.
* **Authentication**: None (Public).
* **Successful Response**:
  - **Status Code**: `200 OK`
  - **Response Body**: OpenAPI Schema JSON object.
