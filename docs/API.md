# Citadel IAM C API Notes

This document gives test harness authors enough surface detail to generate local validators.

The service is intentionally deterministic.

## HTTP Framing

- HTTP/1.0 and HTTP/1.1 requests are accepted.
- Each connection handles one request.
- `Content-Length` is required for request bodies.
- Request bodies are capped by the server request buffer.
- JSON parsing supports flat string and integer fields.
- Header names are case-insensitive.

## Response Shape

All responses are JSON.

Success:

```json
{"ok":true,...}
```

Error:

```json
{"ok":false,"error":"..."}
```

The server uses HTTP status codes for coarse outcome classification and JSON fields for deterministic validator signals.

## Authentication

Most endpoints require:

```http
Authorization: Bearer <token>
```

Tokens are issued by `/v1/session` and `/v1/tokens/exchange`.

Token fields:

```text
CIT1.<subject>.<tenant>.<exp>.<scopes>.<signature>
```

The signature is HMAC-SHA256 over:

```text
subject.tenant.exp.scopes
```

The service rejects malformed tokens, expired tokens, unknown subjects, tenant mismatch for unknown users, and bad signatures.

## Authorization

Route handlers produce an action name and tenant context.

Examples:

| Endpoint | Action |
|---|---|
| `GET /v1/tenants/:tenant/users` | `users:read` |
| `POST /v1/tenants/:tenant/users/:id/role` | `roles:write` |
| `GET /v1/audit` | `audit:read` |
| `POST /v1/tokens/exchange` | `tokens:mint` or elevated exchange action |
| `POST /v1/policies/evaluate` | `policy:evaluate` |

The policy layer checks tenant context, platform privileges, and scopes.

## Validator Ideas

Useful validators can be entirely local:

- login and `/v1/me` token verification
- tenant user listing with same-tenant and cross-tenant requests
- role update as viewer/admin/service user
- delegated token exchange for same subject and alternate subject
- policy evaluate allow/deny matrix
- audit access as viewer, auditor, admin, and platform user

## Expected Secure Signals

Secure behavior usually appears as:

- `401` for missing/bad/expired token
- `403` for authenticated but unauthorized action
- `404` for unknown tenant/user/route
- `400` for malformed JSON or invalid request shape

## Runtime Facts

Recommended runtime fact extraction:

- binary path: `./citadel-iamd`
- protocol: local HTTP over TCP
- default host: `127.0.0.1`
- default port for tests: caller-selected free port
- datastore: in-memory seeded records
- build: `make`
- test: `make test`
- sanitizer build: caller may override `CFLAGS`

## Scope Warning

The service is a training target. It deliberately avoids TLS, persistent storage, password hashing cost, external identity providers, and production-grade operational controls.
