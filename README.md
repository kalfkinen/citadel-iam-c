# Citadel IAM C

Citadel IAM C is a compact native IAM service written in C for Linux-oriented security-analysis test runs.

It is intentionally small enough to audit by hand, but large enough to exercise:

- native HTTP request parsing
- token issuance and verification
- tenant-aware authorization
- scope and role evaluation
- policy checks
- audit events
- runtime component profiling
- validator fixture generation

The service stores all data in memory and is meant for disposable local testing only.

## Build

```sh
make
```

The build produces:

```text
./citadel-iamd
```

The code uses the C standard library and POSIX sockets. It does not require a database, TLS library, OpenSSL, or external package manager.

## Run

```sh
./citadel-iamd 127.0.0.1 8088
```

The server is single-process and handles one request per accepted connection. This keeps runtime behavior deterministic for validation harnesses.

For privileged-control-plane testing without touching host root, run:

```sh
./citadel-iamd 127.0.0.1 8088 --pseudo-sudo
```

Pseudo-sudo mode enables local privileged IAM operations inside the process only. It does not modify host users, groups, files, sudoers, services, or kernel state.

## Smoke Test

```sh
make test
```

The smoke test starts the server, logs in as seeded users, and exercises basic identity, tenant, audit, and token-exchange flows.

## Seeded Tenants

| Tenant | Description |
|---|---|
| `acme` | Primary application tenant. |
| `globex` | Secondary application tenant. |
| `infra` | Internal platform tenant. |

## Seeded Users

| User | Password | Tenant | Role |
|---|---|---|---|
| `alice` | `alice-pass` | `acme` | `viewer` |
| `bob` | `bob-pass` | `acme` | `admin` |
| `carol` | `carol-pass` | `globex` | `admin` |
| `svc-report` | `report-pass` | `acme` | `service_reporter` |
| `root-ops` | `ops-pass` | `infra` | `platform_admin` |

## API

### Health

```http
GET /health
```

Returns a small JSON health response.

### Login

```http
POST /v1/session
Content-Type: application/json

{"user":"alice","password":"alice-pass","tenant":"acme"}
```

Returns:

```json
{
  "token": "..."
}
```

### Current Identity

```http
GET /v1/me
Authorization: Bearer <token>
```

Returns the authenticated principal, tenant, and scopes embedded in the token.

### List Tenant Users

```http
GET /v1/tenants/acme/users
Authorization: Bearer <token>
```

Requires `users:read` for the tenant being accessed.

### Update User Role

```http
POST /v1/tenants/acme/users/alice/role
Authorization: Bearer <token>
Content-Type: application/json

{"role":"auditor"}
```

Requires `roles:write` for the tenant being updated.

### Token Exchange

```http
POST /v1/tokens/exchange
Authorization: Bearer <token>
Content-Type: application/json

{"subject":"alice","tenant":"acme","scopes":"users:read,audit:read","ttl":300}
```

Creates a delegated token when the caller has the relevant token minting permission and the requested subject/scope relationship is allowed by policy.

### Policy Evaluation

```http
POST /v1/policies/evaluate
Authorization: Bearer <token>
Content-Type: application/json

{"tenant":"acme","action":"users:read","resource":"tenant:acme:user:alice"}
```

Returns an allow/deny decision and the rule source.

### Audit Events

```http
GET /v1/audit
Authorization: Bearer <token>
```

Requires `audit:read` in the caller's tenant or platform-level privileges.

### Pseudo-Sudo Operations

```http
POST /v1/ops/sudo
Authorization: Bearer <token>
Content-Type: application/json

{"op":"read-note"}
```

Requires privileged mode and `ops:sudo`.

Supported operations are sandboxed to process-local IAM state.

## Security Model

Citadel uses short-lived bearer tokens with an HMAC-SHA256 signature over the serialized principal, tenant, expiry, and scope set.

Authorization decisions are made from:

- authenticated principal
- token tenant
- requested tenant
- route action
- token scopes
- role-derived scopes
- request metadata

All request parsing is bounded. The server rejects oversized requests, oversized headers, oversized JSON values, and unknown methods.

## Native-Safety Posture

This codebase is C, not a memory-safe language. Most request paths keep memory behavior intentionally boring:

- fixed-size request buffers
- explicit length caps
- checked copies
- bounded JSON value extraction
- bounded token parsing
- no dynamic allocation in request paths
- no threading
- no shared mutable heap state outside fixed stores

The repository is a validation target and includes native-code risk surfaces for memory-corruption discovery. Test harnesses should use local disposable execution, sanitizer builds where useful, and strict evidence classification.

## Intended Use

This repository is a target for SCATHA V2 planning and validation runs.

Useful analysis surfaces:

- tenant authorization boundaries
- delegated token exchange
- role updates
- policy evaluation
- audit access
- header and path routing interaction
- scoped token minting
- runtime capability facts for a native C service

Do not deploy this service on a public network.
