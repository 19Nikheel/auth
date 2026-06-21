# 🔐 Auth Service — Spring Authorization Server

A production-grade, multi-tenant OAuth2 Authorization Server built on **Spring Security OAuth2 Authorization Server**. It serves as a central identity provider supporting four distinct user types, per-client role resolution, a hybrid Redis + PostgreSQL token storage strategy, versioned refresh token rotation with replay detection, and device-level session binding — all running on Java 21 virtual threads.

---

## 📋 Table of Contents

- [What This Is](#what-this-is)
- [Tech Stack](#tech-stack)
- [User Type Model](#user-type-model)
- [Architecture Overview](#architecture-overview)
- [Database Schema & Strategy](#database-schema--strategy)
- [Hybrid Token Storage: Redis + PostgreSQL](#hybrid-token-storage-redis--postgresql)
- [Refresh Token Rotation & Replay Detection](#refresh-token-rotation--replay-detection)
- [Role System](#role-system)
- [Token Customization](#token-customization)
- [Security Filters](#security-filters)
- [Cookie Strategy](#cookie-strategy)
- [Client Management](#client-management)
- [Registration Flows](#registration-flows)
- [API Reference](#api-reference)
- [Project Structure](#project-structure)
- [Configuration](#configuration)
- [Getting Started](#getting-started)

---

## What This Is

This is not a simple JWT-issuing service. It is a full **Spring Authorization Server** implementation (`spring-security-oauth2-authorization-server`) supporting the standard OAuth2 Authorization Code flow with PKCE, augmented with:

- A custom `OAuth2AuthorizationService` that routes short-lived data (auth codes, state) to **Redis** and long-lived data (refresh tokens) to **PostgreSQL**
- A per-device refresh token model where one row = one device session, with JTI rotation and `v1/v2/v3` replay detection columns
- A `OAuth2TokenCustomizer` that injects per-client roles, user type, device ID, and force-password-change flag into every JWT
- A `RoleProviderFactory` that selects between local DB roles (`AUTH_DB`) or an external HTTP API (`OWN_DB`) per client, with **Resilience4j** circuit breakers on the external path
- Four user types with distinct registration paths and authorization constraints
- MAU-owned client management with bulk user registration from Excel or an external API

---

## Tech Stack

| Layer | Technology |
|---|---|
| Core Framework | Spring Boot 3.5.x, Java 21 |
| Authorization Server | `spring-security-oauth2-authorization-server` 1.5.7 |
| Virtual Threads | Java 21 Project Loom (`spring.threads.virtual.enabled: true`) |
| Database | PostgreSQL 14+ with Flyway migrations |
| Cache / Short-lived tokens | Redis with Spring Session + Lettuce pool |
| Resilience | Resilience4j 2.4.0 (circuit breaker + time limiter) |
| External HTTP | Spring WebFlux `WebClient` |
| JWT signing | RSA 2048-bit key pair (Nimbus JOSE) |
| Mapping | MapStruct 1.6.3 |
| Excel parsing | Apache POI 5.5.1 |
| Template engine | Thymeleaf (login + dashboard pages) |
| Monitoring | Spring Actuator |

---

## User Type Model

The system defines four user types, each with different identity scope and access semantics:

```
┌─────────────────┬──────────────────────────────────────────────────────────┐
│ UserType        │ Description                                              │
├─────────────────┼──────────────────────────────────────────────────────────┤
│ TYPE_MAU        │ Main App User — the owner/operator identity. Can create  │
│                 │ OAuth2 clients, register users into those clients, issue  │
│                 │ presigned URLs, and manage tokens. Universal identity.   │
├─────────────────┼──────────────────────────────────────────────────────────┤
│ TYPE_STANDARD   │ Standard User — universal identity with username and     │
│                 │ password. Can access multiple clients if roles are        │
│                 │ assigned. Self-registered via /auth/register.            │
├─────────────────┼──────────────────────────────────────────────────────────┤
│ TYPE_PRESIGNED  │ Pre-signed URL User — registered by clicking a           │
│                 │ MAU-generated presigned link. Gets a specific role on a  │
│                 │ specific client automatically at registration time.       │
├─────────────────┼──────────────────────────────────────────────────────────┤
│ TYPE_CLIENT_ONLY│ Client-locked User — hard-locked to one specific client. │
│                 │ Created by MAU via bulk Excel import or external API pull.│
│                 │ Cannot authorize against any other client. Always created │
│                 │ with forcePasswordChange = true.                         │
└─────────────────┴──────────────────────────────────────────────────────────┘
```

**`allowedClientId`** on the `User` entity enforces the `TYPE_CLIENT_ONLY` restriction at two enforcement points:
1. `ClientOnlyAuthorizationFilter` — blocks `/oauth2/authorize` before it reaches the authorization server
2. `OAuth2TokenCustomizerImpl` — throws `access_denied` if the requested `client_id` doesn't match during token issuance

---

## Architecture Overview

```
Client Application                Auth Service                      External
       │                               │                              Systems
       │── GET /oauth2/authorize ──────▶│                               │
       │   ?client_id=&code_challenge= │                               │
       │                               │── ClientOnlyAuthorizationFilter│
       │                               │── Login page (Thymeleaf)       │
       │◀── 302 /login ────────────────│                               │
       │                               │                               │
       │── POST /auth/login ───────────▶│                               │
       │   { username, password,        │── BCrypt verify               │
       │     clientId, deviceId }       │── Build JWT access token      │
       │◀── { roles, userType } + ──────│── Set HttpOnly cookies        │
       │    access_token (cookie)       │   access_token  (path=/)      │
       │    refresh_token (cookie)      │   refresh_token (path=/auth/refresh)
       │                               │                               │
       │── POST /auth/callback ─────────▶│                               │
       │   { code, code_verifier,       │── Exchange code → tokens      │
       │     clientId, redirectUri }    │── Set HttpOnly cookies        │
       │◀── { roles, userType } + ──────│                               │
       │    cookies                     │                               │
       │                               │                               │
       │── POST /auth/refresh ──────────▶│                               │
       │   Cookie: refresh_token        │── Lookup RefreshToken by JTI  │
       │   Header: X-Device-Id          │── Validate device_id matches  │
       │                               │── Rotate v1/v2/v3 columns     │
       │◀── New access_token cookie ────│── Issue new access token      │
       │                               │                               │
       │── [Authenticated request] ─────▶│                               │
       │   Cookie: access_token         │── DeviceValidationFilter      │
       │   Header: X-Device-Id          │── Validate device_id in JWT   │
       │◀── Response ───────────────────│   matches X-Device-Id header  │
       │                               │                               │
       │                               │── OAuth2TokenCustomizerImpl    │
       │                               │   ├─ RoleProviderFactory       │
       │                               │   │  ├─ LocalRoleProvider      │
       │                               │   │  │  (query user_client_roles)
       │                               │   │  └─ ExternalRoleProvider   │
       │                               │   │     (WebClient + CB) ──────▶
       │                               │   └─ inject roles, user_type,  │
       │                               │      client_id, device_id      │
```

---

## Database Schema & Strategy

All schema is managed by **Flyway** (`V1__init_schema.sql`, `V2__add_refresh_token_rotation.sql`).

### Tables

#### `users`
The central identity table. UUID primary key generated by PostgreSQL.

```
users
├── id               UUID PK (auto-generated)
├── username         TEXT UNIQUE NOT NULL
├── password         TEXT NOT NULL (BCrypt hash)
├── phone            TEXT
├── alt_phone        TEXT
├── type             TEXT NOT NULL  (UserType enum: TYPE_MAU / TYPE_STANDARD / TYPE_PRESIGNED / TYPE_CLIENT_ONLY)
├── allowed_client_id TEXT          (only for TYPE_CLIENT_ONLY — enforced at filter + token level)
├── force_password_change BOOLEAN DEFAULT false
├── enabled          BOOLEAN DEFAULT true
└── created_at       TIMESTAMP NOT NULL (set by @PrePersist)
```

#### `oauth2_registered_client` (Spring Authorization Server standard table)
Populated by `JdbcRegisteredClientRepository` when a new OAuth2 client is created via `ClientService`.

#### `oauth_clients` (custom metadata table)
Mirrors the registered client with richer business metadata:

```
oauth_clients
├── id                        UUID PK
├── client_id                 TEXT UNIQUE
├── client_secret             TEXT (BCrypt hash)
├── name, description         TEXT
├── redirect_uris             → oauth_client_redirect_uris (collection table)
├── scopes                    → oauth_client_scopes
├── grant_types               → oauth_client_grant_types
├── defined_roles             → oauth_client_defined_roles (max 15 roles per client)
├── device_verification       BOOLEAN DEFAULT false
├── refresh_token_rotation    BOOLEAN DEFAULT true   ← added by V2
├── reuse_expiry_on_rotation  BOOLEAN DEFAULT false  ← added by V2
├── token_expiry_seconds      INT DEFAULT 3600
├── refresh_token_expiry_secs INT DEFAULT 86400
├── enable_base_role          BOOLEAN DEFAULT true
├── presigned_url_enabled     BOOLEAN DEFAULT false
├── role_source               TEXT (RoleSource: AUTH_DB / OWN_DB)
├── external_role_api_url     TEXT (used when role_source = OWN_DB)
├── external_role_api_key     TEXT
└── created_by_mau_id         UUID NOT NULL (FK to the MAU user who created this client)
```

#### `user_client_roles` (single-table role model)
A flat join table: one row = one user has one role on one client. No role hierarchy table — roles are plain strings defined per client in `oauth_client_defined_roles`.

```
user_client_roles
├── id        UUID PK
├── user_id   UUID NOT NULL
├── client_id TEXT NOT NULL
└── role      TEXT NOT NULL
    UNIQUE (user_id, client_id, role)
```

This design means one user can hold multiple roles on one client, and different roles on different clients — all in a single flat table with no joins to a roles master table.

#### `refresh_token` (per-device token store)
The core of the refresh token strategy:

```
refresh_token
├── id           UUID PK
├── current_jti  TEXT UNIQUE NOT NULL  ← the live token value
├── device_id    TEXT NOT NULL
├── user_id      UUID FK → users(id) ON DELETE CASCADE
├── client_id    TEXT NOT NULL
├── scopes       TEXT
├── created_at   TIMESTAMP NOT NULL
├── expires_at   TIMESTAMP NOT NULL
├── revoked      BOOLEAN DEFAULT false
├── v1           TEXT   ← previous JTI (1 rotation ago)
├── v2           TEXT   ← JTI 2 rotations ago
├── v3           TEXT   ← JTI 3 rotations ago
└── version      BIGINT (optimistic locking via @Version)
    UNIQUE INDEX (user_id, device_id)
```

**One row per user+device.** When a token is rotated, the old JTI is shifted into `v1`, `v1` into `v2`, `v2` into `v3`. This gives a 3-deep replay detection window.

#### `presigned_registration_urls`
```
presigned_registration_urls
├── id               UUID PK
├── token            TEXT UNIQUE NOT NULL  (UUID string)
├── client_id        TEXT NOT NULL
├── role             TEXT NOT NULL
├── created_by_mau_id UUID NOT NULL
├── active           BOOLEAN DEFAULT true
└── created_at       TIMESTAMP NOT NULL
```

---

## Hybrid Token Storage: Redis + PostgreSQL

The `HybridOAuth2AuthorizationService` implements Spring's `OAuth2AuthorizationService` interface with a split-brain storage strategy based on token lifecycle:

```
OAuth2Authorization lifecycle:
                                    ┌─────────────────────────────┐
                                    │ Short-lived (no refresh token)│
  save() called with:               │  auth code, state, PKCE data │
  → no refresh token present   ────▶│  Stored in Redis             │
                                    │  TTL = 10 minutes            │
                                    │  Key: oauth2:auth:{id}       │
                                    │  Lookup: oauth2:token:code:X │
                                    │          oauth2:token:state:X│
                                    └─────────────────────────────┘

                                    ┌─────────────────────────────┐
                                    │ Long-lived (has refresh token)│
  save() called with:               │  Stored in PostgreSQL        │
  → refresh token present      ────▶│  Table: refresh_token        │
                                    │  Includes: JTI rotation,     │
                                    │  device_id, expiry, v1/v2/v3 │
                                    │  Redis keys cleaned up       │
                                    └─────────────────────────────┘
```

**Why this split?**

- Auth codes and PKCE state live for seconds/minutes — putting them in PostgreSQL would create high-churn writes that get cleaned up immediately. Redis with a 10-minute TTL auto-expires them with zero application code.
- Refresh tokens need durable, auditable storage with cross-restart availability, optimistic locking for rotation, and queryability (e.g., find all active tokens for a MAU's clients). These belong in PostgreSQL.

**`findByToken()` lookup order:**
1. If looking up by `code` or `state` → check Redis first (`oauth2:token:code:{value}` → auth ID → Redis hash)
2. If looking up by `refresh_token` → check PostgreSQL by `current_jti`; also check `v1/v2/v3` for replay detection
3. Device ID validation happens during refresh token lookup — if the token's `device_id` doesn't match the current request's `X-Device-Id` header, the lookup returns null (treated as if the token doesn't exist)

**Redis serialization (`RedisConfig`):**
Uses `GenericJackson2JsonRedisSerializer` with a specially configured `ObjectMapper` that registers:
- `SecurityJackson2Modules` (Spring Security mix-ins for `Authentication`, `GrantedAuthority`, etc.)
- `OAuth2AuthorizationServerJackson2Module` (Authorization Server-specific types)
- `activateDefaultTyping(NON_FINAL, AS_PROPERTY)` — type metadata embedded in JSON for safe deserialization of polymorphic Spring Security types

This is critical because Spring Security's `OAuth2Authorization` object graph contains interfaces and abstract types that require explicit type metadata to round-trip through Redis.

**Spring Session** is also stored in Redis (`authservice:session` namespace, 30-minute timeout) to support the server-side Thymeleaf login flow.

---

## Refresh Token Rotation & Replay Detection

Every token refresh operation goes through a versioned rotation in `HybridOAuth2AuthorizationService.saveToDb()` and `LoginService.authenticate()`:

```
Before rotation:
  current_jti = "TOKEN-A"
  v1 = "TOKEN-PREV1"
  v2 = "TOKEN-PREV2"
  v3 = "TOKEN-PREV3"

After rotation (new token "TOKEN-B" issued):
  current_jti = "TOKEN-B"
  v1 = "TOKEN-A"        ← old current
  v2 = "TOKEN-PREV1"    ← shifted
  v3 = "TOKEN-PREV2"    ← shifted (PREV3 is dropped)
```

**Replay detection** in `findByToken()`:

```java
// Step 1: Try current JTI
Optional<RefreshToken> rtOpt = refreshTokenRepository.findByCurrentJti(token);

// Step 2: If not found as current, check past JTIs (v1, v2, v3)
Optional<RefreshToken> pastRtOpt = refreshTokenRepository.findByPastJti(token);
if (pastRtOpt.isPresent()) {
    // A past token was used — this is a replay attack
    // Immediately revoke the current live token
    refreshTokenRepository.revokeById(pastRt.getId());
    return null;  // Deny the request
}
```

If an attacker steals a refresh token after it has been rotated and tries to use it, the system detects it was a past JTI, revokes the victim's current active token, and logs a warning. The victim's next request will fail, alerting them to re-authenticate.

**Optimistic locking** (`@Version` on `RefreshToken`) prevents concurrent rotation race conditions — two simultaneous refresh requests for the same device cannot both succeed.

**`reuseExpiryOnRotation`** (per-client flag, V2 migration): When `true`, the refresh token keeps its original `expires_at` on each rotation rather than getting a fresh window. Useful for clients that want strict session length caps regardless of activity.

---

## Role System

Roles are resolved at **token issuance time** by `OAuth2TokenCustomizerImpl`, not at authentication time. This means the same user can have different roles in tokens issued for different clients.

### RoleSource Strategy

Each `OAuthClient` has a `roleSource` field:

```
RoleSource.AUTH_DB  →  LocalRoleProvider
                        Queries: user_client_roles WHERE user_id = ? AND client_id = ?
                        Fast, no external dependency

RoleSource.OWN_DB   →  ExternalRoleProvider
                        HTTP GET {client.externalRoleApiUrl}?userId={username}
                        Header: X-Api-Key: {client.externalRoleApiKey}
                        Wrapped in @CircuitBreaker("externalRoleProvider")
                        Fallback: returns empty list
                        Timeout: 3 seconds (Resilience4j TimeLimiter)
                        CB config: 10-request window, 50% failure threshold, 30s open state
```

### Role Resolution Logic in `OAuth2TokenCustomizerImpl`

```
1. Load User from DB (by username from principal)
2. Load OAuthClient from DB (by client_id from registered client)
3. Check TYPE_CLIENT_ONLY restriction:
     if user.allowedClientId ≠ current client_id → throw access_denied
4. If user.forcePasswordChange → add "force_password_change: true" claim
5. Resolve roles via RoleProviderFactory.getProvider(client):
     AUTH_DB → LocalRoleProvider.getRoles()
     OWN_DB  → ExternalRoleProvider.getRoles() [circuit-broken]
6. If roles empty AND client.enableBaseRole → roles = ["OAUTH_USER"]
7. If roles still empty → throw no_role_assigned error
8. Add to JWT claims:
     "roles"                → List<String>
     "client_id"            → String
     "user_type"            → String (UserType name)
     "device_id"            → String (from authorization attributes)
     "force_password_change"→ boolean (if applicable)
```

---

## Token Customization

JWT structure for access tokens issued by this server:

```json
{
  "iss": "http://localhost:9000",
  "sub": "user@example.com",
  "aud": ["client-id"],
  "iat": 1718000000,
  "exp": 1718003600,
  "roles": ["ADMIN", "VIEWER"],
  "client_id": "my-app-client-id",
  "user_type": "TYPE_STANDARD",
  "device_id": "device-uuid-abc123",
  "force_password_change": false
}
```

Tokens are **RSA 2048-bit signed** (`JwkConfig` generates a new key pair on every startup — for production, inject a persisted keystore via `authservice.jwk.key-store-path`). The JWKS endpoint at `/.well-known/jwks.json` exposes the public key for resource servers to verify tokens without contacting the auth server.

---

## Security Filters

Two custom filters are inserted into the Spring Security filter chain:

### `DeviceValidationFilter` (Order: before AuthorizationFilter)
Runs on every authenticated request. If the JWT contains a `device_id` claim, the filter extracts it and compares it to the `X-Device-Id` request header (or `device_id` query parameter). A mismatch returns `401 unauthorized_device` before the request reaches any controller. This prevents token theft across devices — even a valid, non-expired token is rejected if used from the wrong device.

```
Request with JWT:
  → Extract token from Authorization header OR access_token cookie
  → Decode JWT
  → if claims.device_id != null:
       requestDeviceId = X-Device-Id header || device_id param
       if requestDeviceId != claims.device_id → 401 unauthorized_device
  → continue filter chain
```

### `ClientOnlyAuthorizationFilter` (Order: before AuthorizationFilter, on auth server chain)
Guards `/oauth2/authorize`. If the authenticated principal is `TYPE_CLIENT_ONLY`, it checks that the requested `client_id` query parameter matches the user's `allowedClientId`. A mismatch returns `403 access_denied` immediately.

### `CookieBearerTokenResolver` (inline in SecurityConfig)
The default Spring Security bearer token resolver only checks the `Authorization: Bearer` header. This custom resolver also checks for an `access_token` cookie, enabling browser-based flows where the frontend doesn't have JavaScript access to the token (HttpOnly cookie).

---

## Cookie Strategy

All tokens are delivered as **HttpOnly, Secure cookies** — never in response bodies:

| Cookie | Path | MaxAge | Purpose |
|---|---|---|---|
| `access_token` | `/` | 3600s (1h) | JWT access token — read by auth server on all requests |
| `refresh_token` | `/auth/refresh` | 86400s (24h) or 7 days | Refresh token — only sent to the refresh endpoint |

Setting `Path=/auth/refresh` on the refresh token cookie means browsers will only include it on requests to that specific path. This prevents the refresh token from being accidentally sent to other endpoints.

The `access_token` is also accepted via `Authorization: Bearer` header for API/non-browser clients.

---

## Client Management

Only `TYPE_MAU` users can access `/auth/clients/**` endpoints. All operations validate MAU ownership of the target client via `ClientService.validateMauOwnsClient(mauId, clientId)`.

### Creating a Client

`POST /auth/clients` does two things atomically:
1. Saves an `OAuthClient` entity with business metadata (role source, token expiry, device verification, defined roles, etc.)
2. Registers the client with Spring Authorization Server's `JdbcRegisteredClientRepository` with PKCE required (`requireProofKey=true`) and consent required

A raw `clientSecret` is returned once in the creation response. It is BCrypt-hashed in both stores immediately — the plaintext is never persisted.

### Dashboard Endpoints

| Endpoint | Description |
|---|---|
| `GET /auth/clients/me` | Current MAU user info |
| `GET /auth/clients` | All OAuth2 clients created by this MAU |
| `GET /auth/clients/tokens` | All active (non-revoked) refresh tokens across all this MAU's clients |
| `POST /auth/clients/tokens/revoke` | Revoke a specific refresh token by ID (MAU must own the client) |

---

## Registration Flows

### MAU Registration — `POST /auth/register/mau`
Self-registration for the operator identity. Creates a `TYPE_MAU` user. Only MAU users can subsequently create clients and manage users.

### Standard Registration — `POST /auth/register`
Public self-registration. Creates a `TYPE_STANDARD` user with universal identity — no client association at registration time. Role assignment happens separately via client management.

### Presigned URL Flow

```
MAU → POST /auth/clients/{clientId}/presigned-urls
        { role: "VIEWER" }
      Response: { url: "/auth/register/presigned?token=UUID", role, clientId }

Invitee → GET /auth/register/presigned?token=UUID[&username=...]
         Response: { clientName, clientId, role, hasAccount }

Invitee → POST /auth/register/presigned
           { token, username, password }
         → if new user:  create TYPE_PRESIGNED, assign role
         → if existing:  verify password, assign role (if not already assigned)
         Response: { message, loginUrl }

MAU → DELETE /auth/clients/{clientId}/presigned-urls/{token}
      Deactivates the token (active = false), preventing further use
```

### Bulk Registration — Excel Upload
`POST /auth/clients/{clientId}/users/bulk/excel`

Accepts a `.xlsx` file with columns: `username | password | role`. Apache POI parses the sheet row by row. Each user is created as `TYPE_CLIENT_ONLY` with `forcePasswordChange = true`. Existing users who already have a role for this client are skipped (not errored). Returns a `BulkRegistrationResponse` with `success` count, `skipped` count, and a list of row-level errors.

### Bulk Registration — External API Pull
`POST /auth/clients/{clientId}/users/bulk/external`

```json
{
  "externalApiUrl": "https://your-service.com/users",
  "externalApiKey": "secret",
  "defaultRole": "VIEWER"
}
```

Uses `WebClient` to `GET` the external URL and deserializes a list of `ExternalUserRecord { username, password, role? }`. The `role` field is optional per record — if absent, `defaultRole` is used. Same upsert/skip logic as Excel import. Protected by Resilience4j circuit breaker (`externalUserApi`, 10s timeout).

### Single Client User Registration
`POST /auth/clients/{clientId}/users`

Registers one `TYPE_CLIENT_ONLY` user for a specific client with a specific role. If the user already exists, just adds the role. Always sets `forcePasswordChange = true` on creation.

---

## API Reference

### Authentication

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/login` | No | Thymeleaf login page |
| `POST` | `/auth/login` | No | Direct login — returns cookies + `{ roles, userType, forcePasswordChange }` |
| `POST` | `/auth/callback` | No | Exchange auth code for tokens (sets cookies) |
| `POST` | `/auth/refresh` | Cookie: refresh_token | Rotate refresh token — issues new access_token cookie |

### Registration

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/auth/register/mau` | No | Register a MAU (operator) user |
| `POST` | `/auth/register` | No | Register a Standard user |
| `GET` | `/auth/register/presigned?token=` | No | Get info about a presigned invite |
| `POST` | `/auth/register/presigned` | No | Register via presigned invite token |

### Password

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/auth/password/change` | Bearer/Cookie | Change password; clears `forcePasswordChange` flag |

### Client Management (MAU only)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/auth/clients/me` | Bearer/Cookie | Current user info |
| `GET` | `/auth/clients` | Bearer/Cookie | List all clients created by this MAU |
| `POST` | `/auth/clients` | Bearer/Cookie | Create a new OAuth2 client |
| `GET` | `/auth/clients/tokens` | Bearer/Cookie | List active refresh tokens across MAU's clients |
| `POST` | `/auth/clients/tokens/revoke` | Bearer/Cookie | Revoke a refresh token by ID |
| `POST` | `/auth/clients/{id}/users` | Bearer/Cookie | Register one client-only user |
| `POST` | `/auth/clients/{id}/users/bulk/excel` | Bearer/Cookie | Bulk register from Excel file |
| `POST` | `/auth/clients/{id}/users/bulk/external` | Bearer/Cookie | Bulk register from external API |
| `POST` | `/auth/clients/{id}/presigned-urls` | Bearer/Cookie | Create a presigned invite URL |
| `DELETE` | `/auth/clients/{id}/presigned-urls/{token}` | Bearer/Cookie | Deactivate a presigned URL |

### OAuth2 Standard Endpoints (Spring Authorization Server)

| Endpoint | Description |
|---|---|
| `GET /oauth2/authorize` | Authorization endpoint (redirects to login) |
| `POST /oauth2/token` | Token endpoint (auth code exchange, refresh) |
| `GET /.well-known/openid-configuration` | OIDC discovery document |
| `GET /.well-known/jwks.json` | Public JWK Set for token verification |
| `POST /oauth2/introspect` | Token introspection |
| `POST /oauth2/revoke` | Token revocation |

---

## Project Structure

```
auth/
├── pom.xml
└── src/main/
    ├── java/com/authservice/
    │   ├── AuthServiceApplication.java
    │   │
    │   ├── config/
    │   │   ├── AuthorizationServerConfig.java     # Spring Auth Server setup, @Order(1) chain
    │   │   ├── HybridOAuth2AuthorizationService.java  # Redis+PG split storage, replay detection
    │   │   ├── JwkConfig.java                     # RSA 2048 keypair, JwtEncoder/Decoder beans
    │   │   ├── RedisConfig.java                   # Redis template + Jackson modules for OAuth2 types
    │   │   ├── SecurityConfig.java                # @Order(2) chain, CORS, cookie bearer resolver
    │   │   └── WebClientConfig.java               # WebClient bean for external calls
    │   │
    │   ├── controller/
    │   │   ├── LoginController.java               # GET /login, GET /dashboard, POST /auth/login
    │   │   ├── CallbackController.java            # POST /auth/callback, POST /auth/refresh
    │   │   ├── RegistrationController.java        # MAU, Standard, Presigned registration
    │   │   ├── ClientController.java              # Client CRUD + bulk user + token management
    │   │   └── PasswordController.java            # POST /auth/password/change
    │   │
    │   ├── domain/
    │   │   ├── entity/
    │   │   │   ├── User.java                      # UUID PK, UserType, allowedClientId, forcePasswordChange
    │   │   │   ├── OAuthClient.java               # Full client metadata: roles, token settings, roleSource
    │   │   │   ├── RefreshToken.java              # Per-device: current_jti + v1/v2/v3 + @Version
    │   │   │   ├── UserClientRole.java            # Flat: userId + clientId + role (unique triple)
    │   │   │   └── PresignedRegistrationUrl.java  # token + clientId + role + active flag
    │   │   ├── enums/
    │   │   │   ├── UserType.java                  # TYPE_MAU, TYPE_STANDARD, TYPE_PRESIGNED, TYPE_CLIENT_ONLY
    │   │   │   └── RoleSource.java                # AUTH_DB, OWN_DB
    │   │   └── repository/
    │   │       ├── UserRepository.java
    │   │       ├── OAuthClientRepository.java
    │   │       ├── RefreshTokenRepository.java    # findByCurrentJti, findByPastJti, revokeById
    │   │       ├── UserClientRoleRepository.java  # findRolesByUserIdAndClientId
    │   │       └── PresignedRegistrationUrlRepository.java
    │   │
    │   ├── dto/
    │   │   ├── request/                           # LoginRequest, MauRegistrationRequest,
    │   │   │                                      # StandardRegistrationRequest, PresignedRegistrationRequest
    │   │   │                                      # CreateClientRequest, BulkExternalApiRequest, CallbackRequest
    │   │   ├── response/                          # LoginResponse, TokenResponse, RegistrationResponse,
    │   │   │                                      # CreateClientResponse, BulkRegistrationResponse, ErrorResponse
    │   │   ├── external/
    │   │   │   ├── ExternalRoleResponse.java      # { roles: List<String> }
    │   │   │   └── ExternalUserRecord.java        # { username, password, role? }
    │   │   └── mapper/
    │   │       ├── UserMapper.java                # MapStruct: requests → User entity
    │   │       └── ClientMapper.java              # MapStruct: requests → OAuthClient entity
    │   │
    │   ├── exception/
    │   │   ├── GlobalExceptionHandler.java        # @RestControllerAdvice
    │   │   ├── ClientNotFoundException.java
    │   │   ├── UsernameAlreadyExistsException.java
    │   │   ├── InvalidPresignedTokenException.java
    │   │   ├── UnauthorizedClientAccessException.java
    │   │   ├── RoleNotFoundException.java
    │   │   └── ForcePasswordChangeException.java
    │   │
    │   ├── security/
    │   │   ├── CustomUserDetails.java             # Wraps User for Spring Security context
    │   │   ├── CustomUserDetailsService.java      # Loads user by username from DB
    │   │   ├── DeviceValidationFilter.java        # Validates X-Device-Id against JWT device_id claim
    │   │   ├── ClientOnlyAuthorizationFilter.java # Guards /oauth2/authorize for TYPE_CLIENT_ONLY
    │   │   └── tokencustomizer/
    │   │       ├── OAuth2TokenCustomizerImpl.java # Injects roles, user_type, device_id into JWT
    │   │       ├── RoleProviderFactory.java       # Selects LOCAL or EXTERNAL provider per client
    │   │       ├── RoleProvider.java              # Interface: getRoles(username, userId, client)
    │   │       ├── LocalRoleProvider.java         # Queries user_client_roles table
    │   │       └── ExternalRoleProvider.java      # WebClient call + @CircuitBreaker fallback
    │   │
    │   └── service/
    │       ├── LoginService.java                  # Direct login: BCrypt verify, JWT issue, refresh token rotation
    │       ├── TokenService.java                  # OAuth2 callback handler, refresh token exchange, cookie setting
    │       ├── RegistrationService.java           # MAU, Standard, Presigned URL registration flows
    │       ├── ClientService.java                 # Create client, validate MAU ownership
    │       ├── BulkUserService.java               # Single, Excel, External API bulk registration
    │       ├── PresignedUrlService.java           # Create/deactivate presigned invite URLs
    │       ├── PasswordService.java               # Change password, clear forcePasswordChange
    │       └── LoginResult.java                   # Record: accessToken, refreshToken, responseDto
    │
    ├── resources/
    │   ├── application.yml
    │   ├── db/migration/
    │   │   ├── V1__init_schema.sql                # oauth2_registered_client, refresh_token, consent table
    │   │   └── V2__add_refresh_token_rotation.sql # Adds rotation + reuseExpiry flags to oauth_clients
    │   └── templates/
    │       ├── login.html                         # Thymeleaf login page
    │       └── dashboard.html                     # Thymeleaf MAU dashboard
    │
    └── test/
        └── DeviceValidationIntegrationTest.java
```

---

## Configuration

All sensitive values are environment-variable-backed with local defaults:

```yaml
# application.yml (key settings)

server:
  port: 9000

spring:
  threads:
    virtual:
      enabled: true              # Java 21 virtual threads for all request handling

  datasource:
    url: jdbc:postgresql://localhost:5432/authser
    username: ${DB_USERNAME:authser}
    password: ${DB_PASSWORD:authser}
    hikari:
      maximum-pool-size: 20
      minimum-idle: 5

  data:
    redis:
      host: ${REDIS_HOST:localhost}
      port: ${REDIS_PORT:6379}
      password: ${REDIS_PASSWORD:}
      lettuce:
        pool:
          max-active: 16
          max-idle: 8
          min-idle: 4

  session:
    store-type: redis
    redis:
      namespace: authservice:session
    timeout: 30m

  security:
    oauth2:
      authorizationserver:
        issuer: ${ISSUER_URI:http://localhost:9000}

resilience4j:
  circuitbreaker:
    instances:
      externalRoleProvider:
        sliding-window-size: 10
        failure-rate-threshold: 50      # Open CB after 50% failures
        wait-duration-in-open-state: 30s
        permitted-number-of-calls-in-half-open-state: 3
      externalUserApi:
        sliding-window-size: 10
        failure-rate-threshold: 50
        wait-duration-in-open-state: 30s
  timelimiter:
    instances:
      externalRoleProvider:
        timeout-duration: 3s
      externalUserApi:
        timeout-duration: 10s

authservice:
  cors:
    allowed-origins: ${CORS_ORIGINS:http://localhost:3000,http://localhost:5173}
  jwk:
    key-store-path: ${JWK_KEYSTORE_PATH:}    # Empty = generate ephemeral key on startup
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `DB_USERNAME` | `authser` | PostgreSQL username |
| `DB_PASSWORD` | `authser` | PostgreSQL password |
| `REDIS_HOST` | `localhost` | Redis host |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_PASSWORD` | _(empty)_ | Redis password |
| `ISSUER_URI` | `http://localhost:9000` | OAuth2 token issuer URI |
| `CORS_ORIGINS` | `http://localhost:3000,http://localhost:5173` | Allowed CORS origins |
| `JWK_KEYSTORE_PATH` | _(empty)_ | Path to persisted RSA keystore (empty = ephemeral) |

---

## Getting Started

### Prerequisites
- Java 21+
- PostgreSQL 14+
- Redis 6+
- Maven 3.8+

### 1. Create the Database

```sql
CREATE DATABASE authser;
CREATE USER authser WITH PASSWORD 'authser';
GRANT ALL PRIVILEGES ON DATABASE authser TO authser;
```

### 2. Configure Environment

Create a `.env` file or export variables:

```bash
export DB_USERNAME=authser
export DB_PASSWORD=authser
export REDIS_HOST=localhost
export REDIS_PORT=6379
export ISSUER_URI=http://localhost:9000
export CORS_ORIGINS=http://localhost:3000,http://localhost:5173
```

### 3. Run

```bash
./mvnw spring-boot:run
```

Flyway will automatically apply `V1` and `V2` migrations on startup.

### 4. Register a MAU User

```bash
curl -X POST http://localhost:9000/auth/register/mau \
  -H "Content-Type: application/json" \
  -d '{"username": "admin@example.com", "password": "SecurePass123!"}'
```

### 5. Log In

```bash
curl -X POST http://localhost:9000/auth/login \
  -H "Content-Type: application/json" \
  -H "X-Device-Id: my-device-001" \
  -d '{
    "username": "admin@example.com",
    "password": "SecurePass123!",
    "clientId": "main-app",
    "deviceId": "my-device-001"
  }'
```

Response sets `access_token` and `refresh_token` as HttpOnly cookies.

### 6. Create an OAuth2 Client (as MAU)

```bash
curl -X POST http://localhost:9000/auth/clients \
  -H "Content-Type: application/json" \
  -b "access_token=<your_token>" \
  -d '{
    "name": "My App",
    "redirectUris": ["http://localhost:3000/callback"],
    "scopes": ["openid", "profile"],
    "grantTypes": ["authorization_code", "refresh_token"],
    "roleSource": "AUTH_DB",
    "definedRoles": ["ADMIN", "USER", "VIEWER"],
    "tokenExpirySeconds": 3600,
    "refreshTokenExpirySeconds": 86400,
    "refreshTokenRotation": true,
    "deviceVerification": true,
    "presignedUrlEnabled": true
  }'
```

Response includes the `clientId` and `clientSecret` (shown once).
