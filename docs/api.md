# API conventions

The REST and WebSocket API of `kubeify-server`. The dashboard and the CLI use
this same API; nothing the UI does is meant to be impossible through it. The
authoritative reference for every route and schema is the OpenAPI document;
this page covers the conventions that apply to all of them.

> **Phase 0:** there is no authentication yet (Phase 1 adds sessions, API
> tokens and RBAC). Routes that would be unsafe without it are only mounted
> in development (see [Development-only endpoints](#development-only-endpoints)).

## Base path and versioning

- Every API route lives under **`/api/v1`**. Traefik routes `/api` to the
  server and everything else to the dashboard, on the same origin.
- Within `v1`, changes are additive: new routes, new optional fields, new
  enum values. Removing or renaming fields, routes or error codes requires a
  new major path (`/api/v2`). Clients must ignore unknown fields.
- `GET /api/v1/version` returns the server version, commit, build date and
  `api_version` (`"v1"`).

## OpenAPI document

- Served at **`GET /api/v1/openapi.json`** and committed as
  [`openapi/openapi.json`](../openapi/openapi.json). It is generated from the
  Rust handlers (`utoipa-axum` registers each route and its documentation
  from one declaration), so it cannot drift from the code.
- Regenerate after changing a handler, then regenerate the dashboard's
  TypeScript types:

  ```sh
  cargo run -p kubeify-server -- openapi > openapi/openapi.json
  # or: KUBEIFY_UPDATE_OPENAPI=1 cargo test -p kubeify-server --lib
  pnpm -C web gen:api        # → web/src/lib/api/schema.ts
  ```

  `cargo test` fails (`committed_openapi_is_up_to_date`) while the committed
  file is stale.

## Requests and responses

- JSON in and out (`application/json`), UTF-8. Timestamps are RFC 3339 UTC
  strings; IDs are UUIDs (v7).
- Input is validated at the boundary; all invalid fields are reported at once
  (see `errors` below).
- Request bodies are limited to `server.body_limit` (default 2 MiB) → `413`.
- Handlers are bounded by `server.request_timeout` (default 30 s) → `504`
  with code `timeout`. Long operations are never done inline: they are
  durable **jobs** (`202 Accepted` with a `Location` header pointing at the
  job), observable via `GET /api/v1/jobs/{id}` and the job event WebSocket.
- Responses carry `Cache-Control: no-store` (unless a handler sets its own)
  and `X-Content-Type-Options: nosniff`; compression follows
  `Accept-Encoding` (gzip, br, zstd).

## Errors: `application/problem+json`

Every 4xx/5xx response is an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)
problem document, including framework rejections (unknown route `404`, wrong
method `405`, oversized body `413`):

```json
{
  "type": "https://kubeify.dev/problems/invalid_input",
  "title": "Invalid input",
  "status": 422,
  "detail": "invalid input: …",
  "instance": "/api/v1/dev/jobs/demo",
  "code": "invalid_input",
  "errors": [{ "field": "steps", "code": "out_of_range", "message": "…" }],
  "request_id": "0193…"
}
```

- **`code`** is the stable, machine-readable error code; branch on it, not on
  `title`/`detail` (human text that may change). Codes are never renamed or
  reused: `invalid_input` 422, `not_found` 404, `already_exists` 409,
  `conflict` 409, `unauthenticated` 401, `permission_denied` 403,
  `policy_violation` 403, `precondition_failed` 412, `rate_limited` 429,
  `cancelled` 409, `timeout` 504, `unavailable` 503, `internal` 500 (the
  `ErrorCode` schema in the OpenAPI document is the full list).
- `errors` lists per-field problems (validation only).
- `instance` is the request path, without the query string.
- 5xx responses never include internal causes; the cause is logged with the
  same `request_id`.

## Request IDs

Send `x-request-id` (1–128 characters of `A–Z a–z 0–9 - _ . :`) to correlate
a request with your own logs; otherwise the server generates a UUIDv7. The ID
is returned in the `x-request-id` response header, in every problem body, and
in the server's log lines and trace spans for that request.

## Rate limits

- Every request under `/api` — including unknown paths answered with `404` —
  counts against a per-client budget: `server.rate_limit.per_second`
  sustained (default 20/s) with bursts up to `server.rate_limit.burst`
  (default 50). `GET /api/v1/health` and `GET /api/v1/ready` are exempt.
- The client is the TCP peer, or the right-most `X-Forwarded-For` address not
  belonging to a trusted proxy (`server.rate_limit.trusted_proxies`; the
  installer trusts only its internal network, i.e. Traefik). IPv6 clients are
  grouped by /64.
- Over the limit: `429` with code `rate_limited` and a `Retry-After` header
  (seconds). Back off for at least that long.
- Phase 1 adds stricter limits and lockouts on authentication routes.

## WebSockets

`GET /api/v1/jobs/{id}/events` upgrades to a WebSocket that streams JSON
`JobStreamMessage` text frames: a `snapshot` first, then `state` and
`progress` events (and a fresh `snapshot` after missed events). The server
closes with `1000` once the job is finished and `1001` on shutdown. Client
messages are ignored.

Browser handshakes must come from the dashboard's own origin: the `Origin`
header, when present, must match `server.public_base_url` or the `Host` the
request was sent to. Other origins (including `null`) get `403
permission_denied`. Non-browser clients send no `Origin` and are unaffected.

## Health, readiness and metrics

| Route | Meaning |
|---|---|
| `GET /api/v1/health` (also `/healthz`) | Liveness: the process serves HTTP. |
| `GET /api/v1/ready` (also `/readyz`) | Readiness: database reachable, migrations applied, not shutting down (`503` otherwise). |
| `GET /metrics` | Prometheus metrics (`telemetry.metrics`). |

`/healthz`, `/readyz` and `/metrics` are outside `/api`, so Traefik does not
route them publicly; reach them over localhost or the mesh.

## Development-only endpoints

With `server.dev_endpoints=true` (never in production; the server logs a
warning) these unauthenticated routes are mounted:

| Route | Purpose |
|---|---|
| `GET /api/v1/jobs/{id}` | Read a job. |
| `POST /api/v1/jobs/{id}/cancel` | Request cancellation. |
| `GET /api/v1/jobs/{id}/events` | Job event WebSocket. |
| `POST /api/v1/dev/jobs/demo` | Enqueue a demo job (progress steps, optional failure, idempotency key). |

They are tagged `jobs` and `dev` in the OpenAPI document. Phase 1 mounts the
first three permanently behind authentication; the demo route stays dev-only.
Without the flag they answer `404`.
