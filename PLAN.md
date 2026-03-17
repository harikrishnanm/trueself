# TrueSelf: OpenID Connect Provider — Implementation Plan

## 1. Project Overview

**TrueSelf** is a standards-compliant OpenID Connect 1.0 Provider written in Go, designed for horizontal scaling on Kubernetes. It uses a two-tier storage architecture: **PostgreSQL** for durable state (users, clients, tokens, audit) and **Valkey** for ephemeral state (sessions, authorization codes, PAR requests, rate limits). For local development, SQLite and an in-memory cache replace PostgreSQL and Valkey respectively. It implements the Authorization Code Flow with mandatory PKCE, dynamic client registration, full session/logout management, and advanced features including Pushed Authorization Requests (PAR) and DPoP sender-constrained tokens.

---

## 2. Project Structure

```
trueself/
├── cmd/
│   └── trueself/
│       └── main.go                  # Entrypoint: config loading, server bootstrap
├── internal/
│   ├── config/
│   │   └── config.go               # Configuration struct, env/file loading
│   ├── server/
│   │   ├── server.go               # HTTP server setup, middleware chain
│   │   └── routes.go               # Route registration
│   ├── handler/
│   │   ├── discovery.go            # WebFinger + .well-known/openid-configuration
│   │   ├── registration.go         # Dynamic Client Registration (POST /register)
│   │   ├── authorize.go            # Authorization endpoint (GET/POST /authorize)
│   │   ├── token.go                # Token endpoint (POST /token)
│   │   ├── userinfo.go             # UserInfo endpoint (GET/POST /userinfo)
│   │   ├── jwks.go                 # JWKS endpoint (GET /jwks.json)
│   │   ├── logout.go               # RP-initiated, front-channel, back-channel logout
│   │   ├── par.go                  # Pushed Authorization Requests (POST /par)
│   │   └── introspect.go           # Token introspection (POST /introspect)
│   ├── middleware/
│   │   ├── logging.go              # Request logging
│   │   ├── recovery.go             # Panic recovery
│   │   ├── cors.go                 # CORS headers
│   │   ├── ratelimit.go            # Rate limiting
│   │   └── csrf.go                 # CSRF protection for HTML forms
│   ├── authn/
│   │   ├── clientauth.go           # Client authentication dispatcher
│   │   ├── secret_basic.go         # client_secret_basic
│   │   ├── secret_post.go          # client_secret_post
│   │   └── private_key_jwt.go      # private_key_jwt
│   ├── token/
│   │   ├── idtoken.go              # ID Token JWT construction + signing
│   │   ├── accesstoken.go          # Access token generation (opaque + optional JWT)
│   │   ├── refreshtoken.go         # Refresh token generation + rotation
│   │   ├── logouttoken.go          # Logout Token JWT for back-channel logout
│   │   └── dpop.go                 # DPoP proof validation and binding
│   ├── crypto/
│   │   ├── keys.go                 # Key generation, rotation, storage
│   │   └── jwks.go                 # JWKS document builder
│   ├── session/
│   │   └── manager.go              # Session lifecycle (create, get, destroy) — delegates to Cache
│   ├── consent/
│   │   └── consent.go              # Consent screen logic + storage
│   ├── store/                      # Durable storage (PostgreSQL / SQLite)
│   │   ├── store.go                # Store interface — users, clients, tokens, consent, audit
│   │   ├── sqlite.go               # SQLite implementation (local dev)
│   │   ├── postgres.go             # PostgreSQL implementation (production)
│   │   └── migrations/
│   │       ├── 001_initial.up.sql
│   │       ├── 001_initial.down.sql
│   │       ├── 002_par_dpop.up.sql
│   │       └── 002_par_dpop.down.sql
│   ├── cache/                      # Ephemeral storage (Valkey / in-memory)
│   │   ├── cache.go                # Cache interface — sessions, auth codes, PAR, rate limits, DPoP nonces
│   │   ├── valkey.go               # Valkey implementation (production)
│   │   └── memory.go               # In-memory implementation (local dev / tests)
│   ├── model/
│   │   ├── client.go               # Client entity
│   │   ├── authcode.go             # Authorization code entity
│   │   ├── token.go                # Token (access, refresh) entities
│   │   ├── session.go              # Session entity
│   │   ├── user.go                 # User entity
│   │   ├── consent.go              # Consent grant entity
│   │   └── par.go                  # PAR request_uri entity
│   ├── oidc/
│   │   ├── claims.go               # Claims mapping (scope -> claims sets)
│   │   ├── scopes.go               # Scope definitions and validation
│   │   ├── errors.go               # OIDC error codes and JSON responses
│   │   └── metadata.go             # Provider metadata struct
│   ├── pkce/
│   │   └── pkce.go                 # PKCE challenge/verifier validation (S256, plain)
│   └── scim/
│       ├── handler.go              # SCIM /Users, /Groups endpoints (stub/integration)
│       └── mapping.go              # SCIM externalId <-> OIDC sub mapping
├── internal/
│   └── admin/
│       ├── handler.go              # Admin API handlers (clients, users, sessions, keys)
│       ├── middleware.go           # Admin auth middleware (admin session or API key)
│       └── routes.go              # Admin API route registration
├── web/
│   ├── templates/                  # Server-rendered auth flow pages (Go html/template)
│   │   ├── layout.html            # Base layout with shared head/styles
│   │   ├── login.html             # Login page
│   │   ├── consent.html           # Consent screen
│   │   ├── logout.html            # Logout confirmation
│   │   └── error.html             # Error display
│   └── app/                       # SPA (React + TypeScript + Vite)
│       ├── package.json
│       ├── tsconfig.json
│       ├── vite.config.ts
│       ├── index.html
│       └── src/
│           ├── main.tsx            # App entry point, router setup
│           ├── api/
│           │   └── client.ts       # Typed API client for admin + self-service endpoints
│           ├── hooks/
│           │   └── useAuth.ts      # Auth state hook (current user, logout)
│           ├── layouts/
│           │   ├── AdminLayout.tsx  # Sidebar + header for admin views
│           │   └── AccountLayout.tsx # Sidebar + header for self-service views
│           ├── pages/
│           │   ├── admin/
│           │   │   ├── Dashboard.tsx       # Overview: active sessions, tokens issued, clients
│           │   │   ├── Clients.tsx         # List/search clients
│           │   │   ├── ClientDetail.tsx    # View/edit single client, rotate secret
│           │   │   ├── ClientCreate.tsx    # Register a new client manually
│           │   │   ├── Users.tsx           # List/search users
│           │   │   ├── UserDetail.tsx      # View/edit user, reset password, view sessions
│           │   │   ├── UserCreate.tsx      # Create a new user
│           │   │   ├── Sessions.tsx        # Active sessions list, bulk revoke
│           │   │   ├── SigningKeys.tsx     # View keys, trigger rotation
│           │   │   └── AuditLog.tsx        # Security events log
│           │   └── account/
│           │       ├── Profile.tsx         # View/edit own profile
│           │       ├── Security.tsx        # Change password, view login history
│           │       ├── Sessions.tsx        # Own active sessions, revoke
│           │       └── ConnectedApps.tsx   # Consent grants, revoke access
│           └── components/
│               ├── DataTable.tsx    # Reusable sortable/filterable table
│               ├── Modal.tsx        # Confirmation dialogs
│               ├── Badge.tsx        # Status badges (active, revoked, expired)
│               ├── Sidebar.tsx      # Navigation sidebar
│               └── ProtectedRoute.tsx # Route guard checking auth state
├── testdata/
│   ├── keys/                       # Test RSA/EC keys
│   └── fixtures/                   # JSON fixtures for integration tests
├── go.mod
├── go.sum
├── Makefile
├── Dockerfile
├── docker-compose.yml              # PostgreSQL + Valkey + trueself for local testing
├── deploy/
│   └── k8s/
│       ├── deployment.yaml         # Multi-replica Deployment
│       ├── service.yaml            # ClusterIP Service
│       ├── ingress.yaml            # Ingress with TLS
│       ├── configmap.yaml          # TOML config
│       └── secrets.yaml            # Master secret, DB DSN, Valkey password
├── .env.example
├── SPEC.md
└── PLAN.md
```

---

## 3. Data Architecture

TrueSelf uses a two-tier storage model:

- **Store (PostgreSQL / SQLite):** Durable, relational data that must survive restarts — users, clients, tokens, consent grants, signing keys, audit log.
- **Cache (Valkey / in-memory):** Ephemeral, short-lived data accessed on the hot path — sessions, authorization codes, PAR requests, rate limit counters, DPoP nonce deduplication, JWKS cache.

### 3.0 Deployment Topology

```
┌─────────────────────────────────────────┐
│           Load Balancer (k8s ingress)   │
└──────┬──────────┬──────────┬────────────┘
       │          │          │
  ┌────▼───┐ ┌───▼────┐ ┌───▼────┐
  │trueself│ │trueself│ │trueself│   ← identical stateless replicas
  │replica │ │replica │ │replica │
  └────┬────┘ └───┬────┘ └───┬────┘
       │          │          │
  ┌────▼──────────▼──────────▼────┐
  │          PostgreSQL            │   ← durable state
  └───────────────────────────────┘
  ┌────▼──────────▼──────────▼────┐
  │            Valkey               │   ← ephemeral state
  └───────────────────────────────┘
```

**Local dev:** SQLite file replaces PostgreSQL, in-memory `sync.Map` replaces Valkey. No external dependencies needed to run locally.

### Store Tables (PostgreSQL / SQLite)

All tables use `TEXT` primary keys (UUIDs generated in application code) to avoid integer sequence leakage. Timestamps are stored as `TIMESTAMPTZ` (PostgreSQL) / `TEXT` ISO-8601 (SQLite).

### 3.1 `users`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | UUID, maps to OIDC `sub` claim |
| `username` | TEXT UNIQUE NOT NULL | Login identifier |
| `email` | TEXT | |
| `email_verified` | BOOLEAN | |
| `password_hash` | TEXT NOT NULL | argon2id hash |
| `name` | TEXT | Display name |
| `given_name` | TEXT | |
| `family_name` | TEXT | |
| `picture` | TEXT | URL |
| `locale` | TEXT | |
| `phone_number` | TEXT | |
| `phone_number_verified` | BOOLEAN | |
| `address_json` | TEXT | JSON blob for address claim |
| `role` | TEXT DEFAULT 'user' | `user` or `admin` |
| `scim_external_id` | TEXT | SCIM integration mapping |
| `created_at` | TIMESTAMP | |
| `updated_at` | TIMESTAMP | |

### 3.2 `clients`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | `client_id` (UUID) |
| `secret_hash` | TEXT | bcrypt hash of client_secret (NULL for public clients) |
| `application_type` | TEXT | `web` or `native` |
| `redirect_uris` | TEXT | JSON array |
| `grant_types` | TEXT | JSON array: `["authorization_code", "refresh_token"]` |
| `response_types` | TEXT | JSON array: `["code"]` |
| `token_endpoint_auth_method` | TEXT | `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `none` |
| `client_name` | TEXT | |
| `logo_uri` | TEXT | |
| `scope` | TEXT | Space-delimited allowed scopes |
| `contacts` | TEXT | JSON array of email addresses |
| `jwks_uri` | TEXT | For `private_key_jwt` |
| `jwks` | TEXT | Inline JWKS JSON (alternative to jwks_uri) |
| `frontchannel_logout_uri` | TEXT | |
| `frontchannel_logout_session_required` | BOOLEAN | |
| `backchannel_logout_uri` | TEXT | |
| `backchannel_logout_session_required` | BOOLEAN | |
| `post_logout_redirect_uris` | TEXT | JSON array |
| `require_par` | BOOLEAN | Whether this client must use PAR |
| `dpop_bound_access_tokens` | BOOLEAN | Whether tokens must be DPoP-bound |
| `registration_access_token_hash` | TEXT | For client configuration endpoint |
| `created_at` | TIMESTAMP | |

### 3.3 `access_tokens`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | Token identifier (jti) |
| `token_hash` | TEXT UNIQUE | SHA-256 hash of the opaque token value |
| `client_id` | TEXT FK | |
| `user_id` | TEXT FK | |
| `scope` | TEXT | |
| `session_id` | TEXT | References session in cache (for revocation on logout) |
| `auth_code_id` | TEXT | The code this token was issued from (for replay revocation) |
| `expires_at` | TIMESTAMP | |
| `created_at` | TIMESTAMP | |
| `revoked` | BOOLEAN DEFAULT FALSE | |
| `dpop_jkt` | TEXT | DPoP public key thumbprint |

### 3.4 `refresh_tokens`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | |
| `token_hash` | TEXT UNIQUE | SHA-256 hash |
| `client_id` | TEXT FK | |
| `user_id` | TEXT FK | |
| `scope` | TEXT | |
| `session_id` | TEXT | References session in cache |
| `auth_code_id` | TEXT | The code this token was issued from |
| `expires_at` | TIMESTAMP | |
| `created_at` | TIMESTAMP | |
| `revoked` | BOOLEAN DEFAULT FALSE | |
| `replaced_by` | TEXT | For rotation: points to successor token ID |

### 3.5 `consent_grants`

UNIQUE constraint on `(user_id, client_id)`.

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | |
| `user_id` | TEXT FK | |
| `client_id` | TEXT FK | |
| `scope` | TEXT | Granted scopes |
| `created_at` | TIMESTAMP | |
| `expires_at` | TIMESTAMP | NULL = permanent until revoked |

### 3.6 `signing_keys`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | Key ID (`kid`) |
| `algorithm` | TEXT | `ES256` or `PS256` |
| `private_key_pem` | TEXT | PEM-encoded, encrypted at rest |
| `public_key_jwk` | TEXT | JSON representation for JWKS |
| `status` | TEXT | `active`, `rotated`, `revoked` |
| `created_at` | TIMESTAMP | |
| `rotated_at` | TIMESTAMP | |

### 3.7 `audit_log`

| Column | Type | Notes |
|---|---|---|
| `id` | TEXT PK | UUID |
| `event_type` | TEXT NOT NULL | `login_success`, `login_failure`, `logout`, `token_issued`, `token_revoked`, `consent_granted`, `consent_revoked`, `client_created`, `client_deleted`, `user_created`, `password_changed`, `key_rotated` |
| `actor_id` | TEXT | User or client who performed the action (NULL for system events) |
| `actor_type` | TEXT | `user`, `admin`, `client`, `system` |
| `target_type` | TEXT | `user`, `client`, `session`, `token`, `key` |
| `target_id` | TEXT | ID of the affected entity |
| `ip_address` | TEXT | |
| `user_agent` | TEXT | |
| `metadata` | TEXT | JSON blob with event-specific details |
| `created_at` | TIMESTAMP | Indexed for time-range queries |

### Cache Keys (Valkey / in-memory)

All cache entries use structured key prefixes and are serialized as JSON. TTLs are enforced by Valkey `SETEX`/`PSETEX` (or `time.AfterFunc` in the in-memory implementation).

### 3.8 Sessions

**Key:** `session:{session_id}`
**TTL:** Configurable (default: 12h absolute, sliding 30m idle via `EXPIRE` refresh on access)

```json
{
  "id": "uuid",
  "user_id": "uuid",
  "auth_time": "2026-03-16T10:00:00Z",
  "acr": "urn:trueself:acr:password",
  "amr": ["pwd"],
  "client_ids": ["client-uuid-1", "client-uuid-2"],
  "created_at": "2026-03-16T10:00:00Z"
}
```

- `client_ids` replaces the old `session_clients` table — updated when tokens are issued for a new client under this session
- On logout, iterate `client_ids` to determine which RPs need front/back-channel logout notifications
- Session revocation: `DEL session:{id}`, then revoke all tokens with matching `session_id` in the Store

**Secondary index:** `user_sessions:{user_id}` → Valkey SET of `session_id`s. Enables "list all sessions for user" and "revoke all sessions for user".

### 3.9 Authorization Codes

**Key:** `authcode:{code_hash}` (SHA-256 hash of the code, not the raw code)
**TTL:** 60 seconds (hard, non-renewable)

```json
{
  "code_id": "uuid",
  "client_id": "uuid",
  "user_id": "uuid",
  "redirect_uri": "https://app.example.com/callback",
  "scope": "openid profile email",
  "nonce": "random-nonce",
  "code_challenge": "base64url-encoded-challenge",
  "code_challenge_method": "S256",
  "session_id": "uuid",
  "dpop_jkt": "thumbprint-or-null",
  "created_at": "2026-03-16T10:00:00Z"
}
```

- Consumed via atomic `GET` + `DEL` (Valkey `GETDEL` command) — guarantees single-use
- `code_id` is stored on the resulting access/refresh tokens (`auth_code_id` column) — if a replayed code arrives after the original was consumed, use `code_id` to find and revoke all tokens from that code in the Store

### 3.10 PAR Requests

**Key:** `par:{request_uri}` (the full `urn:ietf:params:oauth:request_uri:<uuid>`)
**TTL:** 60 seconds

```json
{
  "client_id": "uuid",
  "parameters": {
    "response_type": "code",
    "redirect_uri": "https://app.example.com/callback",
    "scope": "openid profile",
    "state": "random-state",
    "nonce": "random-nonce",
    "code_challenge": "...",
    "code_challenge_method": "S256"
  },
  "created_at": "2026-03-16T10:00:00Z"
}
```

- Consumed via `GETDEL` — same single-use pattern as auth codes

### 3.11 Rate Limiting

**Key:** `ratelimit:{endpoint}:{client_ip}` or `ratelimit:{endpoint}:{client_id}`
**TTL:** Window size (e.g., 60s)

Uses Valkey `INCR` + `EXPIRE` for fixed-window, or sorted sets for sliding-window rate limiting.

### 3.12 DPoP Nonce Deduplication

**Key:** `dpop_jti:{jti_hash}`
**TTL:** 5 minutes (DPoP proof validity window)

Simple existence check via `SET NX` — if key already exists, the `jti` is a replay.

### 3.13 JWKS Cache

**Key:** `jwks:current`
**TTL:** 5 minutes (or invalidated on key rotation)

Caches the serialized JWKS JSON to avoid rebuilding from the Store on every request. All replicas read the same cached copy.

---

## 4. HTTP Endpoints

| Method | Path | Handler | Description |
|---|---|---|---|
| GET | `/.well-known/webfinger` | `handler.WebFinger` | Issuer discovery via WebFinger (RFC 7033) |
| GET | `/.well-known/openid-configuration` | `handler.OpenIDConfiguration` | Provider metadata document |
| POST | `/register` | `handler.RegisterClient` | Dynamic Client Registration |
| GET | `/register/{client_id}` | `handler.GetClientConfig` | Client configuration endpoint (read) |
| GET | `/authorize` | `handler.Authorize` | Authorization endpoint (renders login/consent) |
| POST | `/authorize` | `handler.AuthorizeSubmit` | Authorization endpoint (form submission) |
| POST | `/token` | `handler.Token` | Token endpoint (code exchange, refresh) |
| GET | `/userinfo` | `handler.UserInfo` | UserInfo (Bearer token) |
| POST | `/userinfo` | `handler.UserInfo` | UserInfo (Bearer token, form-encoded) |
| GET | `/jwks.json` | `handler.JWKS` | JSON Web Key Set |
| GET | `/end-session` | `handler.EndSession` | RP-initiated logout |
| POST | `/end-session` | `handler.EndSessionConfirm` | Logout confirmation |
| POST | `/par` | `handler.PushedAuthorizationRequest` | Pushed Authorization Requests |
| POST | `/introspect` | `handler.Introspect` | Token introspection (RFC 7662) |
| POST | `/revoke` | `handler.Revoke` | Token revocation (RFC 7009) |
| GET | `/scim/v2/Users` | `scim.ListUsers` | SCIM user listing |
| POST | `/scim/v2/Users` | `scim.CreateUser` | SCIM user provisioning |
| GET | `/scim/v2/Users/{id}` | `scim.GetUser` | SCIM get user |
| PUT | `/scim/v2/Users/{id}` | `scim.UpdateUser` | SCIM replace user |
| PATCH | `/scim/v2/Users/{id}` | `scim.PatchUser` | SCIM partial update |
| DELETE | `/scim/v2/Users/{id}` | `scim.DeleteUser` | SCIM deprovision |

### Admin API (`/api/admin/*` — requires admin role)

| Method | Path | Handler | Description |
|---|---|---|---|
| GET | `/api/admin/dashboard` | `admin.Dashboard` | Aggregate stats (users, clients, active sessions, tokens) |
| GET | `/api/admin/clients` | `admin.ListClients` | List/search clients (paginated) |
| POST | `/api/admin/clients` | `admin.CreateClient` | Create client manually |
| GET | `/api/admin/clients/{id}` | `admin.GetClient` | Get client details |
| PUT | `/api/admin/clients/{id}` | `admin.UpdateClient` | Update client metadata |
| DELETE | `/api/admin/clients/{id}` | `admin.DeleteClient` | Delete client |
| POST | `/api/admin/clients/{id}/rotate-secret` | `admin.RotateClientSecret` | Generate new client_secret |
| GET | `/api/admin/users` | `admin.ListUsers` | List/search users (paginated) |
| POST | `/api/admin/users` | `admin.CreateUser` | Create user |
| GET | `/api/admin/users/{id}` | `admin.GetUser` | Get user details + sessions |
| PUT | `/api/admin/users/{id}` | `admin.UpdateUser` | Update user profile |
| DELETE | `/api/admin/users/{id}` | `admin.DeleteUser` | Deactivate/delete user |
| POST | `/api/admin/users/{id}/reset-password` | `admin.ResetPassword` | Admin-initiated password reset |
| GET | `/api/admin/sessions` | `admin.ListSessions` | List active sessions (filterable) |
| DELETE | `/api/admin/sessions/{id}` | `admin.RevokeSession` | Revoke a session + its tokens |
| POST | `/api/admin/sessions/revoke-all` | `admin.RevokeAllSessions` | Revoke all sessions for a user |
| GET | `/api/admin/signing-keys` | `admin.ListSigningKeys` | List signing keys + status |
| POST | `/api/admin/signing-keys/rotate` | `admin.RotateSigningKey` | Trigger key rotation |
| GET | `/api/admin/audit-log` | `admin.AuditLog` | Security events (paginated, filterable) |

### Self-Service API (`/api/account/*` — requires authenticated user)

| Method | Path | Handler | Description |
|---|---|---|---|
| GET | `/api/account/profile` | `account.GetProfile` | Get own profile |
| PUT | `/api/account/profile` | `account.UpdateProfile` | Update own profile fields |
| POST | `/api/account/change-password` | `account.ChangePassword` | Change own password (requires current) |
| GET | `/api/account/sessions` | `account.ListSessions` | List own active sessions |
| DELETE | `/api/account/sessions/{id}` | `account.RevokeSession` | Revoke one of own sessions |
| GET | `/api/account/connected-apps` | `account.ListConsentGrants` | List apps with consent grants |
| DELETE | `/api/account/connected-apps/{client_id}` | `account.RevokeConsent` | Revoke consent + tokens for an app |
| GET | `/api/account/login-history` | `account.LoginHistory` | Recent login events |

---

## 5. Dependencies

| Concern | Library | Rationale |
|---|---|---|
| HTTP Router | `net/http` (Go 1.22+ pattern matching) | Zero deps; method+path patterns are sufficient |
| JWT signing | `github.com/go-jose/go-jose/v4` | Maintained fork of square/go-jose; JWS, JWE, JWK, ES256, PS256 |
| Passwords | `golang.org/x/crypto/argon2` + `crypto/rand` | Standard library + official x/crypto |
| SQLite | `modernc.org/sqlite` | Pure Go — no CGo, easy cross-compilation |
| PostgreSQL | `github.com/jackc/pgx/v5` | Best-in-class Go PG driver |
| SQL | `database/sql` (stdlib) | Standard interface; raw SQL, no ORM |
| Valkey/Redis | `github.com/redis/go-redis/v9` | Works with both Valkey and Redis; supports pipelining, Lua scripts, pub/sub |
| Migrations | `github.com/golang-migrate/migrate/v4` | Supports sqlite + postgres; file-based |
| UUIDs | `github.com/google/uuid` | Standard UUID v4 generation |
| Config | `github.com/caarlos0/env/v11` + `github.com/BurntSushi/toml` | Env vars for secrets, TOML for structure |
| Logging | `log/slog` (Go 1.21+) | Structured logging, stdlib |
| Testing | `testing` + `github.com/stretchr/testify` | Assertions and mocking |
| HTTP tests | `net/http/httptest` | Stdlib test server |
| Templates | `html/template` (stdlib) | Server-rendered auth flow pages |

### Frontend (SPA)

| Concern | Library | Rationale |
|---|---|---|
| Framework | React 19 + TypeScript | Mature ecosystem, strong typing |
| Build tool | Vite | Fast HMR, simple config, good Go integration (proxy dev server) |
| Routing | React Router v7 | Standard SPA routing |
| Styling | Tailwind CSS v4 | Utility-first, no custom CSS files, consistent design |
| HTTP client | `ky` (or plain `fetch` wrapper) | Lightweight, typed, interceptors for auth |
| Tables | TanStack Table | Headless, sortable/filterable/paginated tables |
| Forms | React Hook Form + Zod | Performant forms with schema validation |
| Icons | Lucide React | Clean, consistent icon set |
| Toasts | Sonner | Lightweight toast notifications |

---

## 6. Implementation Phases

### Phase 1: Foundation — Discovery + JWKS + Storage Layer

**Goal:** Running server with both storage tiers, discovery, and key management.

1. Initialize Go module (`go mod init github.com/harikm/trueself`)
2. `internal/config/config.go` — load issuer URL, listen address, DB DSN, cache config, key config, token lifetimes from env + TOML
3. `internal/store/store.go` — define the `Store` interface (users, clients, tokens, consent, signing keys, audit)
4. `internal/store/migrations/001_initial.up.sql` — all Store tables from section 3.1–3.7
5. `internal/store/sqlite.go` — SQLite implementation of `Store`
6. `internal/cache/cache.go` — define the `Cache` interface:
   ```go
   type Cache interface {
       // Sessions
       SetSession(ctx, id string, data *Session, ttl time.Duration) error
       GetSession(ctx, id string) (*Session, error)
       DeleteSession(ctx, id string) error
       AddUserSession(ctx, userID, sessionID string) error
       GetUserSessions(ctx, userID string) ([]string, error)
       RefreshSessionTTL(ctx, id string, ttl time.Duration) error

       // Authorization Codes (atomic get-and-delete for single-use)
       SetAuthCode(ctx, codeHash string, data *AuthCode, ttl time.Duration) error
       ConsumeAuthCode(ctx, codeHash string) (*AuthCode, error)  // GETDEL

       // PAR Requests (atomic get-and-delete)
       SetPARRequest(ctx, requestURI string, data *PARRequest, ttl time.Duration) error
       ConsumePARRequest(ctx, requestURI string) (*PARRequest, error)

       // Rate Limiting
       IncrementRateLimit(ctx, key string, window time.Duration) (int64, error)

       // DPoP Nonce Deduplication
       CheckAndSetDPoPJTI(ctx, jtiHash string, ttl time.Duration) (bool, error)  // SET NX

       // JWKS Cache
       GetJWKS(ctx context.Context) ([]byte, error)
       SetJWKS(ctx context.Context, data []byte, ttl time.Duration) error
       InvalidateJWKS(ctx context.Context) error
   }
   ```
7. `internal/cache/memory.go` — in-memory implementation using `sync.Map` + TTL goroutines
8. `internal/crypto/keys.go` — generate ES256 key pair on first startup, store in `signing_keys` table, load active key on boot
9. `internal/crypto/jwks.go` — build JWKS JSON from active + recently-rotated keys, write-through to Cache
10. `handler.JWKS` — `GET /jwks.json` (read from Cache, fallback to Store)
11. `handler.OpenIDConfiguration` — `GET /.well-known/openid-configuration` returning full metadata JSON
12. `handler.WebFinger` — `GET /.well-known/webfinger` with `resource` and `rel` handling, identifier normalization
13. `internal/oidc/errors.go` — standard error response builder
14. Wire up `cmd/trueself/main.go`, `internal/server/server.go`, `internal/server/routes.go`
15. Middleware: logging, recovery, CORS

**Deliverable:** Server responds to discovery requests and serves JWKS. Both Store and Cache interfaces defined and wired up with local-dev implementations.

### Phase 2: Client Registration + Authorization Code Flow + PKCE

**Goal:** Complete the core authentication flow end-to-end.

1. `handler.RegisterClient` — `POST /register`:
   - Validate `redirect_uris` (exact match scheme, no fragments for web, custom scheme/loopback for native)
   - Generate `client_id` (UUID) and `client_secret` (random 256-bit, returned once)
   - Store hashed secret; return 201 with full client metadata
   - Optional: require Initial Access Token via `Authorization: Bearer <IAT>`
2. `internal/pkce/pkce.go`:
   - `VerifyChallenge(verifier, challenge, method) -> bool`
   - Only support `S256`; reject `plain` in production mode
3. `handler.Authorize` — `GET /authorize`:
   - Parse and validate: `response_type=code`, `client_id`, `redirect_uri` (exact match), `scope` (must include `openid`), `state`, `nonce`, `code_challenge`, `code_challenge_method`
   - If not authenticated → render login page; after login → create session
   - Check `consent_grants`; if none or insufficient scope → render consent page
   - On consent → generate authorization code (cryptographically random, 256-bit)
   - Store code in Cache via `SetAuthCode()` with 60-second TTL
   - Redirect to `redirect_uri?code=<code>&state=<state>`
4. Login/consent HTML templates and form handlers
5. `internal/session/manager.go` — create session in Cache via `SetSession()`, set secure HTTP-only cookie, retrieve session via `GetSession()`, refresh TTL on access via `RefreshSessionTTL()`
6. `internal/consent/consent.go` — persist and query consent grants (Store, not Cache — consent is durable)

**Deliverable:** Full authorization code flow — RP redirects user, user logs in, consents, gets redirected back with a code.

### Phase 3: Token Endpoint + ID Token + UserInfo

**Goal:** Exchange codes for tokens, issue ID Tokens, serve user claims.

1. `internal/authn/clientauth.go` — dispatcher detecting and delegating to the appropriate client auth method:
   - `secret_basic.go` — parse `Authorization: Basic`, compare bcrypt hash
   - `secret_post.go` — read `client_id` + `client_secret` from POST body
   - `private_key_jwt.go` — validate `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, verify JWT against client's registered JWKS
2. `handler.Token` — `POST /token`:
   - **`grant_type=authorization_code`:**
     - Authenticate client
     - Consume code atomically via `Cache.ConsumeAuthCode()` (`GETDEL`); if nil → code expired or already used
     - Verify `client_id` matches, `redirect_uri` matches
     - Verify PKCE: `SHA256(code_verifier) == code_challenge`
     - Store `code_id` on issued tokens; if a replayed code arrives (returns nil from `ConsumeAuthCode`), revoke all tokens with that `auth_code_id` in the Store
     - Generate opaque access token (256-bit random, stored as SHA-256 hash)
     - Generate refresh token (stored as SHA-256 hash)
     - Build and sign ID Token JWT
   - **`grant_type=refresh_token`:**
     - Authenticate client
     - Validate refresh token: revocation, expiry
     - Rotation: issue new refresh token, mark old as `replaced_by`
     - Issue new access token + ID Token
3. `internal/token/idtoken.go`:
   - Claims: `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash`, `acr`, `amr`
   - Sign with ES256, set `kid` in JWT header
   - `at_hash`: left half of SHA-256 of access token value
4. `handler.UserInfo` — `GET/POST /userinfo`:
   - Extract Bearer token from `Authorization` header
   - Look up access token by hash; verify not expired, not revoked
   - Return claims based on granted scopes:
     - `profile` → `name`, `family_name`, `given_name`, `picture`, `locale`
     - `email` → `email`, `email_verified`
     - `phone` → `phone_number`, `phone_number_verified`
     - `address` → `address` JSON object
   - `sub` always returned

**Deliverable:** Full token exchange, JWT ID Tokens, working UserInfo endpoint.

### Phase 4: Session Management and Logout

**Goal:** All three logout mechanisms operational.

1. `handler.EndSession` — `GET /end-session` (RP-initiated logout):
   - Accept `id_token_hint`, `post_logout_redirect_uri`, `state`, `client_id`
   - Validate `id_token_hint` signature, extract `sub`
   - Verify `post_logout_redirect_uri` is registered for the client
   - Render logout confirmation page
   - On confirm: destroy session via `Cache.DeleteSession()`, revoke all tokens with matching `session_id` in Store
2. Front-channel logout:
   - During logout, read session's `client_ids` list from Cache to find all RPs with active sessions
   - For each RP with `frontchannel_logout_uri` → render hidden `<iframe>` pointing to it
   - If `frontchannel_logout_session_required` → append `iss` and `sid` query params
3. Back-channel logout:
   - Build Logout Token JWT:
     - Claims: `iss`, `sub`, `aud`, `iat`, `jti`, `events` (`http://schemas.openid.net/event/backchannel-logout`), `sid` (if required)
     - Must NOT contain `nonce`
   - For each RP with `backchannel_logout_uri` → POST `logout_token=<JWT>` (Content-Type: `application/x-www-form-urlencoded`)
   - Fan-out with goroutines + timeout; log failures, don't block user
4. Add logout-related fields to discovery metadata

**Deliverable:** RP-initiated, front-channel, and back-channel logout working.

### Phase 5: PAR, DPoP, SCIM, Introspection, Revocation

**Goal:** FAPI 2.0 readiness and SCIM integration.

1. **Pushed Authorization Requests (PAR):**
   - `handler.PushedAuthorizationRequest` — `POST /par`:
     - Authenticate client (same as token endpoint)
     - Accept all authorization parameters in POST body
     - Generate `request_uri` (`urn:ietf:params:oauth:request_uri:<uuid>`)
     - Store in Cache via `SetPARRequest()` with 60-second TTL; return 201 with `request_uri` + `expires_in`
   - Modify `handler.Authorize` to accept `request_uri`:
     - Consume atomically via `Cache.ConsumePARRequest()` (`GETDEL`); if nil → expired or already used
     - Reject direct parameters if client has `require_par=true`
   - Add `pushed_authorization_request_endpoint` to discovery metadata
2. **DPoP:**
   - `internal/token/dpop.go`:
     - Parse `DPoP` header from requests
     - Validate proof JWT: `typ=dpop+jwt`, asymmetric `alg`, `htm` matches method, `htu` matches URL, `iat` is recent
     - Check `jti` uniqueness via `Cache.CheckAndSetDPoPJTI()` (atomic `SET NX`)
     - Extract JWK thumbprint (`jkt`)
   - At token issuance: if DPoP present → bind token to `jkt`, set `token_type=DPoP`
   - At resource endpoints: if token is DPoP-bound → require valid proof with matching `jkt` and `ath`
   - Add `dpop_signing_alg_values_supported` to discovery metadata
3. **SCIM:**
   - `internal/scim/handler.go` — basic SCIM 2.0 `/Users` endpoints (list, create, get, update, patch, delete)
   - `internal/scim/mapping.go` — `externalId` ↔ `sub` mapping
   - Protect with Bearer token auth (service account)
4. **Introspection + Revocation:**
   - `POST /introspect` (RFC 7662): authenticate client, return `active`, `scope`, `client_id`, `sub`, `exp`, etc.
   - `POST /revoke` (RFC 7009): authenticate client, revoke token, always return 200

**Deliverable:** PAR, DPoP, SCIM, introspection, and revocation endpoints.

### Phase 6: UI — Auth Flow Pages + Admin Dashboard + Self-Service Portal

**Goal:** Complete user-facing UI for all three surfaces.

#### 6a: Server-Rendered Auth Flow Pages

1. `web/templates/layout.html` — base layout with Tailwind CSS (loaded via CDN or embedded), shared header/footer
2. `web/templates/login.html`:
   - Username/password form, CSRF token
   - Error messages (invalid credentials, account locked)
   - Clean, centered card layout
3. `web/templates/consent.html`:
   - Shows requesting client name + logo
   - Lists requested scopes with human-readable descriptions
   - "Allow" / "Deny" buttons
   - "Remember this decision" checkbox
4. `web/templates/logout.html`:
   - Confirmation prompt: "Are you sure you want to sign out?"
   - Shows which apps will be logged out (front-channel)
   - Hidden iframes for front-channel logout (rendered after confirmation)
5. `web/templates/error.html`:
   - Error code, description, request ID
   - "Go back" link
6. Embed templates into the binary via `embed.FS` for single-binary deployment

#### 6b: SPA Setup + Admin Dashboard

1. Initialize `web/app/` — Vite + React + TypeScript + Tailwind
2. `src/api/client.ts`:
   - Typed fetch wrapper with session cookie auth
   - Request/response interceptors (401 → redirect to login)
   - Types generated from/matching Go model structs
3. `src/hooks/useAuth.ts`:
   - `GET /api/account/profile` on mount to check auth state
   - Exposes `user`, `isAdmin`, `logout()`
4. `src/layouts/AdminLayout.tsx`:
   - Sidebar navigation: Dashboard, Clients, Users, Sessions, Signing Keys, Audit Log
   - Top bar with admin user info + logout
   - Responsive: collapsible sidebar on mobile
5. Admin pages:
   - **Dashboard** (`Dashboard.tsx`): stat cards (total users, active clients, active sessions, tokens issued today), recent audit events table
   - **Clients** (`Clients.tsx`): searchable table with columns: name, client_id, type, created, status. Click → detail view
   - **Client Detail** (`ClientDetail.tsx`): view all metadata, edit redirect_uris/grant_types, rotate secret (shows new secret once in modal), delete with confirmation
   - **Client Create** (`ClientCreate.tsx`): form for redirect_uris, application_type, grant_types, token_endpoint_auth_method, logout URIs
   - **Users** (`Users.tsx`): searchable table: username, email, role, created, last login. Click → detail
   - **User Detail** (`UserDetail.tsx`): view/edit profile, list active sessions, reset password, toggle role
   - **User Create** (`UserCreate.tsx`): form for username, email, password, role
   - **Sessions** (`Sessions.tsx`): table of active sessions: user, IP, auth_time, last_used, connected clients. Revoke individual or bulk
   - **Signing Keys** (`SigningKeys.tsx`): table of keys: kid, algorithm, status, created, rotated. "Rotate Now" button
   - **Audit Log** (`AuditLog.tsx`): filterable table: timestamp, event_type, actor, target, IP. Date range picker, event type filter

#### 6c: User Self-Service Portal

1. `src/layouts/AccountLayout.tsx`:
   - Sidebar: Profile, Security, Sessions, Connected Apps
   - Simpler than admin layout — focused on personal account
2. Account pages:
   - **Profile** (`Profile.tsx`): view/edit name, email, picture, locale, phone. Save changes via `PUT /api/account/profile`
   - **Security** (`Security.tsx`): change password form (current + new + confirm), recent login history table (timestamp, IP, user agent, success/failure)
   - **Sessions** (`Sessions.tsx`): list own active sessions: device/browser (parsed from UA), IP, started, last active. Current session highlighted. "Revoke" per session, "Revoke all other sessions" button
   - **Connected Apps** (`ConnectedApps.tsx`): list of apps with consent: client name, logo, granted scopes, granted date. "Revoke access" button per app (deletes consent + revokes tokens)

#### 6d: Build Integration

1. Vite config: `base: '/ui/'` — SPA served under `/ui/` path
2. Go server: in production, serve the built SPA files from `web/app/dist/` via `embed.FS` at `/ui/*` with SPA fallback (any non-API `/ui/*` path → `index.html`)
3. Development: `vite dev` proxy → Go backend (API calls forwarded, no CORS issues)
4. Makefile targets: `make frontend` (build SPA), `make build` (build Go binary with embedded frontend)

**Deliverable:** Complete auth flow UI, admin dashboard for managing the provider, and user self-service portal.

### Phase 7: Hardening + Conformance

**Goal:** Production readiness and OIDC certification.

1. `internal/cache/valkey.go` — Valkey implementation of `Cache` interface using `go-redis/v9`
2. `internal/store/postgres.go` — PostgreSQL implementation of `Store` interface
3. Key rotation: scheduled rotation (configurable interval), invalidate JWKS cache via `Cache.InvalidateJWKS()` on rotation
4. Rate limiting on `/token`, `/authorize`, `/register`, `/par` via `Cache.IncrementRateLimit()`
5. CSRF protection on login/consent forms (double-submit cookie)
6. Input validation audit
7. Security headers: `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`
8. CSP for SPA: allow only self-hosted scripts, restrict inline styles to Tailwind
9. Run against OpenID Foundation Conformance Suite (Basic OP, Config OP, Dynamic OP)
10. Database query optimization; indexes on `token_hash`, `session_id`, `auth_code_id`, `client_id`, `user_id`, `audit_log.created_at`, `audit_log.event_type`
11. Dockerfile + docker-compose with PostgreSQL + Valkey
12. Kubernetes manifests: Deployment (multiple replicas), Service, Ingress, ConfigMap, Secrets, PDB
13. Graceful shutdown with in-flight request draining
14. Frontend production build: minification, code splitting, asset hashing, gzip pre-compression
15. Health checks: `/healthz` (liveness — process alive), `/readyz` (readiness — Store + Cache connections healthy)

---

## 7. Security Considerations

### 7.1 Token Security
- Authorization codes: single-use, 60-second lifetime, bound to `client_id` + `redirect_uri` + PKCE challenge
- Code replay → revoke all tokens issued from that code (OAuth 2.0 Security BCP)
- Access tokens are opaque random values; only SHA-256 hashes stored; never logged
- Refresh token rotation with replay detection: rotated-out token presented → revoke entire token family

### 7.2 Cryptography
- Signing: ES256 (default), PS256 (alternative); `none` algorithm prohibited and never accepted
- Private keys encrypted at rest (AES-256-GCM with key derived from master secret)
- All random values via `crypto/rand`

### 7.3 Client Security
- `client_secret` stored as bcrypt hash (cost 12), never plaintext
- `redirect_uri` exact string matching — no wildcards or partial matching
- Native clients: loopback (`http://127.0.0.1:<port>`) or custom URI schemes; HTTPS not required for loopback
- Web clients: HTTPS redirect URIs enforced

### 7.4 Session Security
- Cookies: `Secure`, `HttpOnly`, `SameSite=Lax`, path-restricted
- Session ID regenerated after authentication (fixation prevention)
- Idle and absolute timeouts

### 7.5 Input Validation
- All `redirect_uri` validated against registered URIs before any redirect
- `state` round-tripped but never interpreted
- JSON input size-limited (64KB max for registration)
- `prompt=none` returns `login_required` if unauthenticated — never silently authenticates

### 7.6 Transport Security
- HTTPS required for all endpoints in production (issuer must use `https://`)
- HSTS with long `max-age`

---

## 8. Testing Strategy

### 8.1 Unit Tests
- `internal/pkce` — S256 verification, `plain` rejection
- `internal/authn` — each client auth method in isolation
- `internal/token/idtoken.go` — JWT structure, required claims, signature validation
- `internal/token/dpop.go` — valid/invalid proofs, replay detection
- `internal/crypto/keys.go` — key generation, rotation lifecycle
- `internal/oidc/errors.go` — error code mapping and JSON structure
- `internal/oidc/claims.go` — scope-to-claims mapping

### 8.2 Integration Tests
Full-flow tests using `httptest.NewServer` with the complete router:
- **Happy path:** Register → Authorize → Login → Consent → Code → Token → UserInfo
- **PKCE enforcement:** Missing `code_challenge` rejected; wrong `code_verifier` rejected
- **Code replay:** Second use revokes all associated tokens
- **Refresh rotation:** Rotated-out token revokes the family
- **Client auth:** Each method succeeds and fails correctly
- **PAR flow:** `POST /par` → use `request_uri` at `/authorize`
- **DPoP flow:** Token with DPoP proof → bound token → UserInfo with proof
- **Logout flows:** RP-initiated, front-channel iframes, back-channel POST delivery

All integration tests use SQLite + in-memory Cache (fast, no external deps).

### 8.3 Store + Cache Tests
- Both SQLite and PostgreSQL tested against the same `Store` interface test suite
- Both in-memory and Valkey tested against the same `Cache` interface test suite
- `testcontainers-go` for PostgreSQL and Valkey in CI
- Cache tests verify atomicity: concurrent `ConsumeAuthCode` calls on the same code — exactly one succeeds

### 8.4 Conformance Tests
- OpenID Foundation Conformance Suite — Basic OP, Config OP, Dynamic OP profiles
- Document intentional deviations

### 8.5 Security Tests
- Fuzz test authorization endpoint parameter parsing
- Timing-safe comparison for secrets and tokens
- Verify no token values in logs or error responses

---

## 9. Configuration

Precedence (highest wins): **Environment variables** → **TOML file** → **Defaults**

```toml
[server]
listen_addr = ":8080"
issuer = "https://id.example.com"
external_url = "https://id.example.com"

[database]
driver = "sqlite"                          # "sqlite" or "postgres"
dsn = "trueself.db"                        # file path or connection string

[cache]
driver = "memory"                          # "memory" or "valkey"
addr = "localhost:6379"                    # Valkey/Redis address
password = ""                              # env: TRUESELF_CACHE_PASSWORD
db = 0                                     # Valkey database number
key_prefix = "trueself:"                   # Namespace prefix for all keys
pool_size = 10                             # Connection pool size per replica

[keys]
master_secret = ""                         # env: TRUESELF_KEYS_MASTER_SECRET
signing_algorithm = "ES256"                # ES256 or PS256
rotation_interval = "720h"                 # 30 days

[tokens]
authorization_code_lifetime = "60s"
access_token_lifetime = "1h"
refresh_token_lifetime = "720h"
id_token_lifetime = "1h"

[session]
cookie_name = "trueself_sid"
idle_timeout = "30m"
absolute_timeout = "12h"

[registration]
require_initial_access_token = false
initial_access_token = ""                  # env: TRUESELF_REGISTRATION_IAT

[security]
require_pkce = true
allowed_pkce_methods = ["S256"]
require_par = false
dpop_enabled = true
bcrypt_cost = 12

[scim]
enabled = false
bearer_token = ""                          # env: TRUESELF_SCIM_TOKEN
```

Environment variable convention: `TRUESELF_SECTION_KEY` (e.g., `TRUESELF_DATABASE_DSN`).

---

## 10. Architectural Decisions

1. **Two-Tier Storage (Store + Cache):** Durable data lives in PostgreSQL via the `Store` interface. Ephemeral, hot-path data lives in Valkey via the `Cache` interface. Each has two implementations: SQLite/in-memory for local dev, PostgreSQL/Valkey for production. Handlers accept both at construction. This enables horizontal scaling — replicas are stateless, all shared state is in PostgreSQL + Valkey.

2. **No ORM:** Raw SQL with `database/sql`. Transparent, no abstraction leaks, easy dialect-specific queries where SQLite and PostgreSQL differ.

3. **Handler Functions over Methods:** Each handler closes over its dependencies (store, cache, key manager, config) rather than methods on a large struct. Explicit dependencies, straightforward testing.

4. **Opaque Access Tokens:** Access tokens are opaque random strings (not JWTs), stored as hashes in the Store. Enables instant revocation via DB lookup. JWT access tokens are a future option.

5. **Single Binary:** Server + migration runner + embedded SPA in one binary (`trueself migrate up`, `trueself serve`). The frontend is built at compile time and embedded via `embed.FS`.

6. **Hybrid UI Architecture:** Server-rendered Go templates for auth flow pages (login, consent, logout) — these are security-critical and must work without JS. React SPA for admin dashboard and user self-service — these benefit from rich interactivity. The SPA communicates with the backend via JSON APIs using session cookies (same-origin, no CORS complexity).

7. **Auth Flow Pages Are Not the SPA:** Login/consent/logout are intentionally NOT part of the React app. They are server-rendered HTML forms that POST directly to the Go backend. This avoids JS dependencies in the critical auth path, ensures they work with JS disabled, and prevents token/credential exposure to client-side code.

8. **Valkey over Redis:** Valkey is the Linux Foundation fork of Redis, API-compatible, and fully open source (BSD license). The Go client (`go-redis/v9`) works with both — switching between Valkey and Redis is a deployment config change, not a code change.

9. **Atomic Cache Operations for Security:** Authorization codes and PAR requests use `GETDEL` for consumption — the read and delete are atomic, guaranteeing single-use even under concurrent requests from multiple replicas. Sessions use `GET` + `EXPIRE` refresh for sliding window idle timeout.
