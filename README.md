# Auth

A comprehensive JWT-based authentication and authorization service for modern applications. Supports both human user authentication and machine-to-machine (M2M) service authentication with decentralized token verification.

---

## Features

- **JWT-based Authentication**: RS256-signed tokens with asymmetric cryptography
- **Dual Token Strategy**: Short-lived access tokens (15 min) + long-lived refresh tokens
- **Refresh Token Rotation**: Automatic token rotation with SHA-256 hashing for replay protection
- **Hybrid Client Support**: Cookie-based (web) and JSON body-based (mobile) token delivery
- **M2M Authentication**: OAuth 2.0 Client Credentials Grant for service-to-service communication
- **Decentralized Verification**: Downstream services verify tokens locally using cached public keys
- **Scope-based Authorization**: Fine-grained permission control via JWT scopes
- **Social Sign-in (Google)**: Register/Login with Google ID token, featuring automatic account linking by email and future-proof design for additional identity providers

---

## Tech Stack

- **Framework**: FastAPI (ASGI)
- **Database**: SQLite (local) / PostgreSQL (production)
- **ORM**: SQLAlchemy 2.0 (Declarative Mapping)
- **Auth**: PyJWT, bcrypt, cryptography (Fernet)
- **Dependencies**: Python-dotenv, httpx2, psycopg2-binary, alembic
- **Code Quality**: Ruff (Linter and Formatter)
- **Test Framework**: Pytest (with pytest-mock, pytest-asyncio)

---

## Architecture

```
┌─────────────────┐      ┌─────────────────┐      ┌─────────────────┐
│   Auth Service  │      │   Service A     │      │   Service B     │
│                 │      │   (Resource)    │      │   (Caller)      │
│  - Token Issue  │─────▶│  - Verify JWT   │◀─────│  - M2M Client   │
│  - Public Key   │      │  - Scope Check  │      │  - Auto Token   │
│  - User DB      │      │                 │      │    Management   │
└─────────────────┘      └─────────────────┘      └─────────────────┘
```

---

## Getting Started

### Prerequisites

- Python 3.12+
- [`uv`](https://github.com/astral-sh/uv) (Fast Python packaging tool)
- PostgreSQL or SQLite (default)

### Installation

Clone the repository and sync virtual environment dependencies:
```bash
git clone <repository-url>
cd auth
uv sync
```

---

## Configuration

The service uses a layered configuration system that cleanly separates sensitive secrets from non-secret system settings. Values in JSON config files can reference environment variables using the `{{env: VAR_NAME}}` template syntax.

### 1. Environment Variables (`.env`)

Sensitive credentials that are referenced by `{{env:}}` placeholders in config files:

```env
TENANT_ID="default"
GOOGLE_CLIENT_ID="your-google-client-id"
DB_URL="sqlite:///.db/auth.db"
```

### 2. Service Settings (`.config/settings.json`)

Non-secret service settings. Use `{{env: VAR_NAME}}` to reference `.env` values:

```json
{
  "master": {
    "service_port": 8010,
    "auto_generate_keys": false
  },
  "auth": {
    "jwt_private_key_path": ".keys/private_key.pem",
    "jwt_public_key_path": ".keys/public_key.pem",
    "jwt_algorithm": "RS256",
    "jwt_expire_hours": 8,
    "cookie_secure": false,
    "cookie_httponly": true
  },
  "db": {
    "database_url": "{{env: DB_URL}}",
    "db_encryption_key_path": ".keys/db_encryption.key"
  },
  "tenant": {
    "id": "{{env: TENANT_ID}}"
  },
  "socials": {
    "google": "{{env: GOOGLE_CLIENT_ID}}"
  }
}
```

### 3. Security & Permissions (`.config/security.json`)

Role-based permissions and M2M client scope credentials:

```json
{
    "role_permissions": {
        "user": [],
        "staff": [],
        "resource-admin": ["resource:read", "resource:write", "resource:delete"],
        "admin": ["user:read"]
    },
    "clients": {
        "test-service-a": {
            "client_secret": "super-secret-key-a",
            "scopes": ["resource:read", "resource:write"]
        }
    }
}
```

> **Tip**: Copy `.example.config/` to `.config/` and `.example.env` to `.env` to get started quickly. RSA keys are auto-generated on startup only if `auto_generate_keys` is set to `true` in `settings.json`.

---

## Database Setup & Migrations

Database tables are managed via Alembic migrations:

```bash
# Apply migrations to initialize the database schema
uv run alembic upgrade head
```

### Seeding the Admin User

After starting the service, run the admin provisioning script:
```bash
uv run python scripts/provision.py --email admin@example.com --role admin --password securepassword
```

### Database Reset (Clean Script)

```bash
# Wipe everything and automatically reinitialize via Alembic
uv run python scripts/clean.py --all --init
```

---

## Running the Application

### Local Development

```bash
uv run uvicorn app.main:app --host 0.0.0.0 --port 8010 --reload
```

Swagger documentation is available at: `http://localhost:8010/docs`

### Docker Compose

```bash
docker compose up -d --build
```

The container entrypoint (`docker-entrypoint.sh`) runs `alembic upgrade head` before starting the server, so pending migrations are applied automatically on every start.

---

## API Endpoints

### Authentication (`/auth`)

- `POST /auth/register` — Register a new user
- `POST /auth/login` — Login and receive tokens
- `POST /auth/refresh` — Refresh access token
- `POST /auth/logout` — Logout and revoke session
- `GET /auth/public-key` — Fetch RSA public key for verification
- `POST /auth/token` — M2M client credentials grant
- `GET /auth/me` — Get current user details
- `GET /auth/users` — List all users (admin only)
- `GET /auth/users/{id}` — Get user details (admin only)

### Utilities

- `GET /health` — Get system health status and version
- `GET /docs` — Interactive Swagger UI documentation

---

## Testing

The project includes a comprehensive test suite covering configuration, cryptography, security, API middleware, social sign-in, endpoints, and M2M client integration:

```bash
uv run pytest -v
```

Tests run on an isolated, in-memory SQLite database (`sqlite://`) to avoid affecting local databases.

---

## Project Structure

```
auth/
├── app/
│   ├── api/           # API route handlers
│   ├── core/          # Config, database, middleware, security
│   ├── models/        # SQLAlchemy models
│   ├── schemas/       # Pydantic schemas
│   └── services/      # Business logic layer
├── alembic/           # Database migrations
├── scripts/           # Utility scripts (clean, provision)
├── tests/             # Integration tests
│   ├── service_a/     # Mock resource service
│   └── service_b/     # Mock client service
├── doc/               # Documentation
├── .config/           # Runtime configuration
├── .example.config/   # Example configuration templates
├── .keys/             # RSA keys
├── pyproject.toml     # Project metadata & dependencies
└── README.md
```

---

## Security Features

### Refresh Token Rotation
- Tokens are hashed with SHA-256 before storage
- Each refresh generates a new token pair
- Old tokens are immediately revoked
- Replay attacks are prevented via hash validation
- Automated cleanup of expired tokens via periodic background task

### Token Delivery Strategies
- **Web**: HttpOnly cookies prevent XSS token theft (configurable via `cookie_httponly` in `settings.json`)
- **Mobile**: JSON body for secure storage in device keychains

### Decentralized Verification
- Downstream services cache public keys
- No network calls to Auth Service for verification
- Reduced latency and improved reliability

---

## Documentation

- [Auth Service Documentation](doc/auth_service.md) — Architecture, API reference, security details
- [API Endpoints Reference](doc/api_endpoints.md) — Full endpoint specification
- [Integration Testing](doc/integration_testing.md) — Test architecture and flows
- [External Service Integration](doc/external_service_integration.md) — M2M integration guide

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
