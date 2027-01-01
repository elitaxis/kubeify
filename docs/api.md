# API conventions

The REST and WebSocket API of `kubeify-server`. The dashboard and the CLI use
this same API; nothing the UI does is meant to be impossible through it. The
authoritative reference for every route and schema is the OpenAPI document;
this page covers the conventions that apply to all of them.

The sections below follow the order the API was built in (the phase is in
each title). Job routes other than `GET /jobs/{id}` are only mounted in
development (see [Development-only endpoints](#development-only-endpoints)).
The dashboard's step-by-step contract is in
[Frontend integration](#frontend-integration).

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
method `405`, oversized body `413`). The exceptions are errors defined by
another protocol: OAuth errors of the endpoints for connected apps, and
JSON-RPC errors of the MCP endpoint (below). Their `401`, `405`, `413` and
`429` are problem documents too.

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

## Authentication and authorization

- Two credentials (see `docs/security.md`, "Authentication"):
  - **Browser session**: the `__Host-kubeify_session` cookie
    (`HttpOnly; Secure; SameSite=Lax`), set by the sign-in routes. Every
    `POST`/`PUT`/`PATCH`/`DELETE` must also send `X-CSRF-Token: <value of the
    __Host-kubeify_csrf cookie>` (`403`, `reason: csrf`, otherwise).
  - **API token**: `Authorization: Bearer kbt_...` (no CSRF token). An
    invalid, expired or revoked token is `401` (`reason: invalid_token`).
    Tokens cannot use the account routes except `GET /me`.
- Unsafe requests carrying an `Origin` other than the dashboard's are
  refused (`403`, `reason: cross_origin`).
- Authenticated routes (tags `me`, `account`, `orgs`, `projects`, `members`,
  `audit`, `instance`) answer `401 unauthenticated` without a valid
  credential, or for disabled or deleted accounts.
- Every permission check goes through one policy function (see
  `docs/security.md` for the permission list and role matrix):
  - no role anywhere in the org: `404 not_found` for the org and everything
    in it (other tenants' IDs can't be probed);
  - **visibility** is separate from permissions: a member may see (and
    open) every object their grants apply to *or lie inside*, so someone
    granted one environment sees its org and project (name, and only the
    environments they hold) and can navigate to it; objects outside that
    are `404`. Seeing an object never permits acting on it: every action is
    still checked (`403` naming the permission);
  - member without the permission: `403 permission_denied`, `detail`
    names it (e.g. `requires 'project:create'`); when only the token lacks it
    and its user has it, `reason` is `token_scope` and `permission` names it
    (not for role changes and approvals, which have their own rules);
  - granting more than you hold, or touching owners without
    `owner:manage`: `403` (also for revoking an invite: you must hold every
    permission of the invited role);
  - removing or demoting the last *active* owner: `409 conflict` (a
    disabled owner's grant can be removed while an active owner remains).
- `GET /api/v1/me/permissions?org_id=&project_id=&environment_id=` returns
  the caller's effective permissions at that scope (inheritance and API
  token scopes applied), the instance permissions, and whether secrets are
  `masked` or `revealed`. UIs use it to hide what the API would reject;
  the API enforces regardless. `GET /api/v1/permissions` is the catalogue.

- AI assistants use the same API through [`POST /api/mcp`](#mcp-endpoint),
  with an API token or an OAuth access token issued for it.

## Destructive requests

Deleting an org, project or environment takes the object's slug in the
body: `{"confirm": "<slug>"}` (`422`, code `confirmation_mismatch`,
otherwise). Projects and environments are soft-deleted: the response
carries `deleted_at` and `purge_after`; `POST .../restore` brings them back
until then (`?deleted=true` on the list routes shows them). An org can only
be deleted once it has no live projects, and never if it is the last one.

## Auditing

Every successful mutation is recorded in the audit log with the actor,
client IP, user agent, request ID (your `x-request-id`, if sent), action,
target and a field-level diff with secrets redacted. Read it with
`GET /api/v1/orgs/{org_id}/audit` (`audit:read`) or
`GET /api/v1/instance/audit` (`instance:audit`):

- filters: `actor_id`, `action` (exact, or a prefix with a trailing `*`,
  e.g. `member.*`), `target_type`, `target_id`, `project_id`, `since`,
  `until` (RFC 3339);
- pagination: `limit` (1–200, default 50) and the opaque `next_cursor` of
  the previous page as `cursor`; results are newest first;
- export: `.../audit/export?format=ndjson|csv` (same filters) streams every
  matching entry; the export itself is audited.

Deployment outcomes are audited too: besides the request
(`deployment.deploy`, `.redeploy`, `.rollback`, ...), Kubeify records
`deployment.succeeded` and `deployment.failed` (actor `system`; metadata
`deployment_id`, `number`, `trigger`, `error_code`, `error_message`,
`kept_previous`).

**Project activity** — `GET /api/v1/projects/{project_id}/activity`
(`project:read`, *not* `audit:read`) reads the same log for one project.
Each item has a `kind`:

| `kind` | Action families |
|---|---|
| `deploys` | `deployment.*` (deploy, redeploy, rollback, restart, stop, start, scale, cancel, succeeded, failed — Docker and Kubernetes), `pod.restart` |
| `approvals` | `deployment_request.*`, `deployment_approval.*`, `approval.*` |
| `config` | `resource.*` (including Kubernetes overrides and drift corrections), `variable.*` (never `variable.reveal`), `variable_group.*`, `database.*`, `cron_job.*`, `cron_run.*`, `environment.*` (protection, allowed sources, previews, routing, runtime; preview environments opened and closed), `project.*`, `freeze_window.*`, `quota.*`, `runtime_policy.*`, `notification_rules.*`, `github.preview.secrets_withdrawn` |
| `domains` | `domain.*`, `certificate.*` (see below) |
| `backups` | `backup.*`, `backup_policy.*`, `restore.*` |

Reads of secrets (`variable.reveal`, `secret.read`) and terminals are never
activity. Certificates belong to the org, not a project: events on an org
certificate appear in a project's feed when **every** name the certificate
covers is a domain of that project (so no other project's hostnames show
up); they carry no environment, so only callers who can read the whole
project see them. Items (`ActivityItem`) carry `id`, `occurred_at`,
`action`, `kind`, `actor {type, label}`, `target {type, id, label}`,
`environment_id` and a `metadata` object limited to non-secret keys
(`deployment_id`, `number`, `trigger`, `error_code`, `kept_previous`,
`replicas`, `source_deployment_id`, `name`, `kind`, `count`, backup keys
(`backup_id`, `restore_id`, `policy_id`, `missed`, `reason`,
`mode`, `stored_size`, `pruned`), and for links and context `resource_id`,
`hostname`, `preview`, `pull_request`, `freeze_window_id`, `run_id` and
`variable` — a variable's name, never its value) — no IP, user agent,
request ID or diff. A failed or cancelled backup or restore carries only a
stable `error_code` category — `cancelled`, `timeout`, `interrupted`,
`resource_deleted`, `destination_refused` (the SSRF guard), `destination_auth`
(credentials or SFTP host key), `destination_unreachable`,
`destination_failed`, `integrity_failed` (checksum or decryption: a
damaged or tampered artifact), `source_failed` or `failed` — never the raw error
text, which can name destination hosts, buckets and paths; that text stays
in the audit log (`audit:read`) and on the backup or restore
(`backup:read`). Events in environments the caller cannot read are left
out (an environment-scoped member sees only theirs, and asking for another
environment returns an empty page).

Filters: `kind`, `environment_id` (project-wide events are left out),
`actor` (`user`, `api_token`, `system`) and `actor_id` (what one user did,
directly or with their API tokens). Paging: `limit` (1–100, default 40),
opaque `cursor` (`next_cursor`). The dashboard's feed is
`/projects/{id}/activity` (filters in the query string: `kind`,
`environment` slug, `actor` = `me` | `user` | `api_token` | `system`); the
project overview shows the latest eight events with a link to it.

## Route overview (Phase 1–2)

| Area | Routes |
|---|---|
| Me | `GET /me/permissions`, `GET /permissions` |
| Orgs | `GET/POST /orgs` (create: instance admins), `GET/PATCH/DELETE /orgs/{org_id}` |
| Projects | `GET/POST /orgs/{org_id}/projects`, `GET/PATCH/DELETE /projects/{id}`, `POST /projects/{id}/restore` |
| Environments | `GET/POST /projects/{id}/environments`, `GET/PATCH/DELETE /environments/{id}`, `POST /environments/{id}/restore` |

**Project status in the list.** Each item of `GET /orgs/{org_id}/projects`
(live list only, not `?deleted=true`) carries `summary`, computed in one
query over the org's live resources in live projects and environments and
filtered per resource by `resource:read` (exactly as the resource lists),
so a member granted one environment sees only that environment's
resources: `{resources, running, degraded, failed, deploying, stopped,
not_deployed, unknown, last_deployed_at, attention}`. Each app, service and
database counts in one state: `deploying` (a deployment is queued or
running) wins, then `not_deployed` (no release yet; `failed` when its first
deploy failed), `stopped` (stopped on purpose), then the reported status
(`running`, `degraded`, `failed`, `stopped`; `unknown` before the first
report). Volumes and cron jobs count only in `resources`.
`last_deployed_at` is when the newest current release finished deploying.
`attention` names the resource that needs it most (`{state, resource_id,
resource_name, environment_id, environment_name}`: the first `failed`, else
`degraded`, else `deploying` one, by environment age then name; `null`
otherwise), so the list can say "1 degraded in production" or "Deploying
web to staging" without another request. `GET /projects/{id}` and writes
return the project without `summary`.
| Members | `GET/POST /orgs/{org_id}/members` (POST invites an existing user: `202` with the invite), `PATCH/DELETE /memberships/{id}` |
| Roles | `GET/POST /orgs/{org_id}/roles`, `GET/PUT/DELETE /roles/{id}` (custom roles only for writes) |
| Invites | `GET/POST /orgs/{org_id}/invites`, `DELETE /invites/{id}`; acceptance is part of authentication |
| Audit | `GET /orgs/{org_id}/audit[/export]`, `GET /instance/audit[/export]` |
| Instance | `GET/PATCH /instance/settings`, `GET/PUT/DELETE /instance/mail`, `POST /instance/mail/test`, `POST /instance/keys/rotate` |
| Setup | `GET/POST /setup` |
| Sign-in (public) | `GET /auth/session`, `GET /auth/providers`, `POST /auth/login`, `POST /auth/login/mfa`, `POST /auth/login/mfa/passkey`, `POST /auth/passkey/options`, `POST /auth/passkey/verify`, `POST /auth/logout` |
| Sign-up and recovery (public) | `POST /auth/signup`, `POST /auth/email/verify`, `POST /auth/email/resend`, `POST /auth/password/forgot`, `POST /auth/password/reset` |
| OAuth/OIDC (public) | `POST /auth/oauth/{slug}/start`, `GET /auth/oauth/{slug}/callback` |
| Account | `GET/PATCH /me`, `POST /me/email/verification`, `POST /me/password`, `POST/DELETE /me/totp`, `POST /me/totp/confirm`, `POST /me/recovery-codes`, `GET/POST /me/passkeys`, `POST /me/passkeys/options`, `PATCH/DELETE /me/passkeys/{id}`, `GET /me/identities`, `DELETE /me/identities/{id}`, `GET /me/sessions`, `DELETE /me/sessions/{id}`, `POST /me/sessions/revoke-all`, `GET/POST /me/tokens`, `DELETE /me/tokens/{id}`, `POST /me/invites/accept`, `GET /me/invites`, `POST /me/invites/{id}/accept`, `POST /me/invites/{id}/decline` |
| Sign-in administration | `GET/PATCH /instance/auth`, `GET/POST /instance/auth/providers`, `GET/PATCH/DELETE /instance/auth/providers/{id}` |
| Servers (Phase 2) | `GET /servers[?include_removed=true]`, `GET/PATCH/DELETE /servers/{id}`, `GET /servers/{id}/metrics[?since=&limit=]`, `GET /servers/{id}/events[?limit=]`, `POST /servers/{id}/ping` |
| Join tokens (Phase 2) | `GET/POST /join-tokens`, `DELETE /join-tokens/{id}` |
| Mesh and firewall (Phase 2b) | `GET/PATCH /mesh`, `GET /servers/{id}/mesh`, `POST /servers/{id}/mesh/rotate`, `GET /servers/{id}/firewall` |

All under `/api/v1`; the OpenAPI document has the schemas. Notes:

- Environment views carry `preview` (`true` for a pull request preview
  Kubeify created). Environment slugs starting with `pr-` are reserved for
  previews: creating or renaming one to such a slug is `422`
  `name_reserved`.

- Creating an invite returns the single-use `token` and an `accept_url`
  (`{server.public_base_url}/invite#token=kbi_...`; the token is in the URL
  fragment so it never reaches server or proxy logs) exactly once; the
  server keeps only its SHA-256. With a mail provider and
  `server.public_base_url` configured the invite is also emailed.
- **Adding an existing user** (`POST /orgs/{org}/members` with `user_id`
  or `email`, `role_id`, optional `project_id`/`environment_id`) never
  creates a membership by itself (Phase 10): it creates an invite like
  `POST /invites` (`202`, the same `CreatedInvite` body, emailed when
  possible; the same answer whether or not an account exists for an
  email). The person sees it at `GET /me/invites`
  (`{items: [{id, org {id, name, slug}, scope, project_name,
  environment_name, role {id, key, name}, invited_by, created_at,
  expires_at}], email_verified}`) and accepts with `POST
  /me/invites/{id}/accept` (`200 {status, membership_id, org_id}`) or
  declines with `POST /me/invites/{id}/decline` (`204`). Both need a
  browser session (`403 reason: session_required` for API tokens).
  Acceptance errors: `412 reason: email_not_verified` (verify the address
  first; the emailed link works too), `invite_invalid` (expired, revoked,
  declined or used), `inviter_lacks_rights` (whoever sent it can no longer
  grant that role there), `409` (already a role at that scope), `404`
  (not an invite to you). Removing or downgrading a member revokes the
  pending invites they could no longer grant.
- Mail settings never return secrets (`password_set`, `resend_api_key_set`
  instead); omit the password/API key on update to keep the stored one.
  `POST /instance/mail/test` sends synchronously and reports provider
  errors as `503 unavailable`.
- Routes that store secrets answer `503` when no master key is configured
  (`secrets.master_key_file`).
- **Servers** (Phase 2): reads need `instance:servers` or an org-level
  `server:read` (every built-in org role has it; servers are a pool shared
  by all orgs unless dedicated to one, see
  [Dedication](#clusters-phase-6-routes)); changes need `instance:servers`. `POST /join-tokens`
  returns the token (`secret`, `kbj1_...`) and the one-line `command` once
  (`201`); the list never contains secrets. Removing a server takes
  `{"confirm": "<server name>"}` and revokes its certificate immediately.
  `POST /servers/{id}/ping` is a round trip through the command framework
  (`503` when the agent does not answer; `429` past 30 per minute per
  caller, burst 10; not audited). Join-token routes
  answer `503` when the agent subsystem is disabled (no master key).

## Frontend integration

How the dashboard (same origin, behind Traefik) talks to the auth API. All
paths are under `/api/v1`; bodies are JSON; errors are problem+json with a
stable `code` and, for auth flows, a machine-readable `reason`.

### Cookies and CSRF

- The server sets `__Host-kubeify_session` (HttpOnly, JavaScript never
  sees it) and `__Host-kubeify_csrf` (readable). Use `fetch(...,
  { credentials: "same-origin" })` (the default for same-origin requests).
- On **every** `POST`/`PUT`/`PATCH`/`DELETE`, send
  `X-CSRF-Token: <current value of the __Host-kubeify_csrf cookie>` when the
  cookie exists (also on public routes like `/auth/login`: a stale signed-in
  session would otherwise reject them). Read the cookie right before each
  request: it changes on sign-in and whenever the session rotates
  (responses that rotate also return the new `csrf_token`).
- `GET /auth/session` → `{authenticated, user, csrf_token, session_id,
  expires_at, two_factor_setup_required}`; never `401`. Call it at start-up.
- A `401` on any route means "signed out" → go to `/login`. A `403` with
  `reason: two_factor_setup_required` → go to the 2FA enrollment screen.

### AI chat

These routes require a signed-in browser session. Each person chooses their
own provider and model in **AI chat → Model settings**.

- `GET /account/ai` returns `provider`, `model`, `base_url`, `has_api_key`
  and `thinking` (`off`, `low`, `medium`, `high` or `max`).
  `PUT /account/ai` accepts `openrouter` or `openai_compatible`, a model ID,
  the compatible service's base URL, an optional write-only `api_key` and an
  optional `thinking` (omitted: unchanged). `PUT /account/ai/thinking`
  takes only `{"thinking": ...}` and changes nothing else (`422` before any
  provider is saved).
  Omit the key to keep it for the same provider and URL. Switching providers
  or URLs clears it. To remove it directly, send `clear_api_key: true`.
- `GET /orgs/{org_id}/chats` returns recent summaries with `mine` marking
  the author's own threads. `GET /orgs/{org_id}/chats/{id}` returns the
  transcript. Reading other members' threads requires org-wide `member:read`.
  Every reader must still have access to everything the assistant's tools
  read for the conversation (resources, logs, backups, certificates, the
  server pool). Assistant messages carry Markdown `content`, an optional
  `thinking` (the model's reasoning text) and `tools`: each tool call's
  `name`, `arguments` (JSON text), `status` (`ok`, `refused`, `error`),
  `result` (JSON text, possibly shortened, then `truncated`) and
  `duration_ms`.
- `POST /orgs/{org_id}/chats` takes `content` (1–8000 characters) and
  optional `chat_id`. Omit the ID to start a chat. Only the author can
  continue one. The reply includes the full updated transcript. After 50
  turns (or about 1.5 MB), start a new chat. Concurrent replies to the same
  version return `409` for the second writer, and so does a second message
  while the same person's previous reply is still running. Too many sends
  return `429` with `Retry-After`. Allow up to 180 seconds for a reply.
- The assistant can propose a deploy, start, stop or restart. Show the
  actual resource and environment to the author for confirmation and call
  the normal [deployment endpoints](../openapi/openapi.json) only after
  confirmation. A proposal alone never starts a job.

### First visit: setup

1. `GET /setup` → `{available, status}`. `status: available` → show the
   setup screen; `completed` → normal sign-in; `no_token` → explain that the
   installer's setup token is missing (`kubeify install --new-setup-token`).
   `GET /auth/providers` also has `setup_available`.
2. `POST /setup {token, email, password, display_name, org_name}` →
   `201 {status: "signed_in", user, csrf_token, expires_at}` with cookies.
   Errors: `401 reason: invalid_setup_token`, `422` (field `errors`, e.g.
   `password_too_short`), `409 reason: setup_completed`, `429`.
3. Then offer TOTP or a passkey (below).

### Sign-in page

`GET /auth/providers` → `{password, passkeys, registration_mode,
providers: [{slug, kind, name}], setup_available}` decides what to show.

**Email + password**

1. `POST /auth/login {email, password}` →
   - `200 {status: "signed_in", user, csrf_token, expires_at}`: done;
   - `200 {status: "mfa_required", mfa_token, methods, expires_at}`:
     `methods` ⊆ `totp`, `passkey`, `recovery_code`;
   - `401 reason: invalid_credentials` (always this, whatever was wrong);
   - `412 reason: email_not_verified` (offer `POST /auth/email/resend`);
   - `403 reason: password_sign_in_disabled`;
   - `429 reason: locked` (`Retry-After` seconds; also `retry_after`).
2. Second factor:
   - TOTP / recovery code: `POST /auth/login/mfa {mfa_token, method:
     "totp" | "recovery_code", code}`;
   - passkey: `POST /auth/login/mfa/passkey {mfa_token}` → `{options}`;
     call `navigator.credentials.get(PublicKeyCredential.
     parseRequestOptionsFromJSON(options.publicKey))` (or decode the
     base64url fields yourself), then `POST /auth/login/mfa {mfa_token,
     method: "passkey", credential: <credential.toJSON()>}`.
   → `200 signed_in`; wrong code `401 reason: invalid_code` (the same
   `mfa_token` can be retried up to 5 times); expired/used token
   `401 reason: challenge_invalid` → restart at step 1; `429 reason:
   locked` once wrong second factors reach the lockout (a correct password
   does not reset it).

**Passkey only** (no email typed)

1. `POST /auth/passkey/options` → `{challenge_token, options}`. The options
   ask for conditional mediation (`mediation: "conditional"`, for autofill
   UI); for a "Sign in with a passkey" button drop `mediation`.
2. `navigator.credentials.get(...)` → `POST /auth/passkey/verify
   {challenge_token, credential}` → `200 signed_in`, or `401 reason:
   invalid_passkey`. `403 reason: passkeys_disabled` / `412 reason:
   passkeys_unavailable` (no domain name: passkeys need one).

**OAuth / OIDC providers**

1. `POST /auth/oauth/{slug}/start {mode: "login", return_to: "/projects",
   invite_token?}` → `{authorize_url}` (also sets a 10-minute binding
   cookie). Navigate: `window.location.assign(authorize_url)`.
2. The provider returns to `/api/v1/auth/oauth/{slug}/callback`, which
   redirects (`303`) into the dashboard:
   - `return_to` (default `/`): signed in;
   - `/login/mfa#mfa_token=...&methods=totp,passkey`: read the fragment
     and continue with the second factor as above;
   - `/login?error=<reason>`: `oauth_denied` (the provider sent an
     `error`, e.g. `access_denied` when it refused the user or the user
     cancelled; the server logs `error` and `error_description` at `warn`
     and never shows them), `oauth_invalid_state`,
     `oauth_failed`, `provider_unavailable`, `email_missing`,
     `email_not_verified`, `account_exists` (an account with this email
     exists and cannot be linked automatically — its email isn't verified,
     or the provider only *assumes* verified emails: sign in another way
     and link from account settings),
     `account_disabled`, `registration_closed`.
3. Linking from account settings: same start call with `mode: "link"` (needs
   the session and re-authentication: add `current_password`,
   `totp_code` or `passkey`, or `{}` within 10 minutes of signing in; `403 reason:
   reauthentication_required` → prompt and retry) and `return_to:
   "/account/security"`; only the same session can complete it. The
   callback returns to `return_to?linked=<slug>` (the session was rotated:
   new cookies) or `return_to?error=identity_in_use|identity_belongs_to_other_account|oauth_invalid_state|...`
   (`identity_belongs_to_other_account`: the provider's verified email is
   another Kubeify account's; sign in to that account to link it).

**Sign out**: `POST /auth/logout` → `204`, cookies cleared.

### Sign-up, verification, reset

- `POST /auth/signup {email, password, display_name, invite_token?}` →
  always `202`, never signed in, and the same answer whether or not the
  email is already registered: `{status: "verification_required"}` (a link
  was mailed: show "check your email") or `{status: "sign_in"}` (the
  account is ready: continue with `POST /auth/login`). Which one depends
  only on the instance (mail configured or not) and on the invite. A valid
  invite addressed to the email allows sign-up in every registration mode,
  including `disabled`. Without an invite the address is always verified
  first, so every mode (`open` too) needs mail. Errors: `403 reason:
  registration_closed`; `412 reason: mail_not_configured`. New and existing
  addresses also take the same time to answer.
- Email links: `/verify-email#token=kbv_...` → `POST /auth/email/verify
  {token}` → `200 {status: "verified"}` or `412 reason: token_invalid`.
  `/reset-password#token=kbr_...` → `POST /auth/password/reset {token,
  password}` → `200 {status: "password_reset"}`, then sign in. Tokens are
  in the URL fragment: read `location.hash`, never send it in a query.
- `POST /auth/password/forgot {email}` and `POST /auth/email/resend
  {email}` → always `202` (mail is throttled per address and per network;
  the answer never changes). The mail is prepared by a queued job
  (`auth.account_mail`), so it may arrive a moment after the answer, and
  the answer takes as long for unknown addresses. A reset revokes the
  user's API tokens.
- Invites: `/invite#token=kbi_...` → signed in: `POST /me/invites/accept
  {token}`; signed out: sign up with `invite_token` (or sign in, then
  accept).

### Account security screen

- `GET /me` → profile, `has_password`, `two_factor {enabled, totp,
  passkeys, recovery_codes_remaining, required}`, `identities`.
- Password: `POST /me/password {new_password, current_password | totp_code
  | passkey | {}}` → `200 {status, csrf_token}` (other sessions signed out;
  this one rotated). With a password set, `current_password` is required;
  an account without one proves itself with a TOTP code, a passkey
  assertion (`passkey: {challenge_token, credential}`, started with `POST
  /me/reauth/passkey`) or, within 10 minutes of signing in, nothing (`{}`).
- TOTP: `POST /me/totp {current_password | totp_code | {}}` (re-authentication:
  `{}` only within 10 minutes of signing in) → `{secret, otpauth_uri}`
  (render the URI as a QR code; show `secret` for manual entry) →
  `POST /me/totp/confirm {code}` → `{recovery_codes, csrf_token}` (show
  once, offer download); a security notice is mailed. Disable:
  `DELETE /me/totp {current_password | totp_code}`; new codes:
  `POST /me/recovery-codes {current_password | totp_code}`. Within 10
  minutes of signing in, `{}` is enough.
- Passkeys: `POST /me/passkeys/options {current_password | totp_code | {}}`
  (re-authentication as for TOTP) → `{challenge_token, options}` →
  `navigator.credentials.create(PublicKeyCredential.
  parseCreationOptionsFromJSON(options.publicKey))` → `POST /me/passkeys
  {challenge_token, name, credential: credential.toJSON()}` → `201
  {passkey, csrf_token}` (a security notice is mailed). `GET /me/passkeys`, `PATCH /me/passkeys/{id}
  {name}`, `DELETE /me/passkeys/{id} {current_password | totp_code | {}}`.
- Passkey step-up (re-authentication with a passkey, e.g. for accounts
  without a password): `POST /me/reauth/passkey` → `{challenge_token,
  options}` → `navigator.credentials.get()` → send `passkey:
  {challenge_token, credential: credential.toJSON()}` instead of
  `current_password` / `totp_code` (single use, this session only, 10
  minutes). Accounts with no password, TOTP or passkey (provider sign-in
  only) prove it by signing in again (a fresh session needs no proof).
- Re-authentication errors: `403 reason: reauthentication_required` (ask
  for the password, a code or a passkey) / `reauthentication_failed`. Removal
  refusals: `409 reason: last_sign_in_method` / `two_factor_required`.
- Linked identities: `GET /me/identities`, `DELETE /me/identities/{id}`.
- Sessions: `GET /me/sessions` (`current` marks this browser),
  `DELETE /me/sessions/{id}`, `POST /me/sessions/revoke-all
  {keep_current: true, revoke_tokens?: false}` → `{revoked,
  tokens_revoked}` (the dashboard's "sign out everywhere" offers
  `revoke_tokens`, checked).
- API tokens: `GET /me/tokens`; `POST /me/tokens {name, permissions: [...],
  instance_permissions?: [...], expires_in_days, current_password? |
  totp_code?}` → `201 {token, ...}` (show `token` once; re-authentication
  as for TOTP; offer only `GET /me/permissions` → `held_anywhere`, others
  get `422` with code `permission_not_held`; the dashboard shows permissions
  as phrases, their names are in `GET /permissions` and `docs/security.md`; `resource_id` limits the token
  to one resource, see "Customer domains" below); `DELETE /me/tokens/{id}`. While the instance requires
  2FA, the tokens of a user without TOTP or a passkey are refused with
  `403 reason: two_factor_setup_required` until they enroll.
- Leaving an org (`DELETE /memberships/{own id}`) needs the browser session
  (`403 reason: session_required` with an API token). `GET
  /orgs/{id}/members` always includes the caller's own memberships, so
  "Leave" is offered to everyone; the last owner gets `409`.

### Organizations

- `GET /orgs` lists the orgs the caller is a member of (instance admins
  included: D4). Instance admins list every org with `GET /instance/orgs`
  (metadata only) and choose the default org (where group mappings apply)
  with `PUT /instance/default-org {org_id}`.
- `DELETE /orgs/{id} {confirm, new_default_org_id?, leave_at_cloudflare?}`: the default org is
  refused with `409 reason: default_org` unless `new_default_org_id` names
  its successor (instance admins).
  While Kubeify still keeps objects at Cloudflare for the org (DNS
  records, SSL rules, client or Origin CA certificates for its names; the
  customer domains of its deleted projects; its connections' zones'
  customer domains setup and SSL Full rules; removed within a minute of
  its projects) it is `409`, with one list of all of it in the detail and
  in the problem's `left_at_cloudflare` (which customer domains are stuck
  and why): the org's connections and their tokens go with it
  ([n78](decisions.md#n78), [n79](decisions.md#n79)). `reason:
  customer_domains_remain` while customer domains are still being removed
  (Cloudflare bills them: never left while Kubeify can remove them);
  `reason: cloudflare_cleanup_stuck` when customer domains whose removal
  can no longer succeed (the token refused, the zone gone, or failing for
  more than a day) are among them; `reason: cloudflare_cleanup` otherwise.
  For the last two, `leave_at_cloudflare: true` deletes the org anyway and
  leaves all of it at Cloudflare as it is (forgotten; the `org.delete`
  audit entry lists every object with its Cloudflare ID under
  `left_at_cloudflare`).
- Custom roles: `PUT /roles/{id}` never changes the key (omit it or repeat
  it; a different one is `422 key_immutable`).
- `GET /orgs/{id}/attention` lists what needs a look in the org and, for
  callers with instance permissions, the instance (the sidebar's dots and
  the Overview, [n66](decisions.md#n66)): `{items: [{kind, severity
  (problem|warning), section (projects|servers|backups|settings),
  instance, subject?: {id, name}, project?, environment?, count?, total?,
  detail?, at?}]}`, problems first. Each item is filtered by the
  permission of the page that shows it (`resource:read` / `backup:read` per
  resource, also for image vulnerabilities and image update checks, who
  may decide a request, `instance:servers` or an org-wide `server:read`
  for the pool, `org:read` for org certificates, `instance:mail`,
  `instance:settings` for instance certificates and Kubeify's own backup,
  `instance:update` for releases). Database reads only, so the dashboard
  polls it once a minute. Kinds: `resource_failed`, `resource_degraded`,
  `deploy_failed`, `image_vulnerabilities` (`count`: fixable critical +
  high; `detail`: `critical` or `high`, the worst; [n73](decisions.md#n73)),
  `image_update_failed`, `approvals_waiting`, `server_offline`,
  `cluster_unhealthy`, `security_updates`, `reboot_required`,
  `host_update_failed`, `auto_security_update_failed`, `backup_failed`,
  `backup_partial`, `self_backup_failed`, `mail_not_configured`,
  `certificate_expired`, `certificate_failed`, `certificate_expiring`,
  `certificate_renewal_failing`, `kubeify_update`; clients should skip
  kinds they don't know.

### Instance settings (instance admins)

- `GET/PATCH /instance/auth {password_enabled?, passkeys_enabled?,
  require_two_factor?}`; `409 reason: would_lock_out` when turning off
  password sign-in would lock the caller out. The view also tells whether
  passkeys can work here (`passkeys_available`, `webauthn_rp_id`,
  `passkeys_unavailable_reason`).
- Providers: `GET/POST /instance/auth/providers`, `GET/PATCH/DELETE
  /instance/auth/providers/{id}`. Create with `{kind, slug?, name?,
  enabled?, client_id, client_secret, settings}`; `settings` per kind:
  `oidc` needs `issuer_url` (issuer or discovery URL), `gitlab` optional
  `issuer_url`, `github` optional `base_url` (Enterprise), `microsoft`
  needs `tenant`; OIDC kinds accept `scopes`, `claims {email,
  email_verified, name, groups}`, `assume_email_verified`, `group_roles
  [{group, role}]` (`role` up to `admin`; `owner` is refused with `422`).
  A provider with `assume_email_verified` creates new accounts but never
  links to an existing one automatically. The response shows `redirect_uri` to register at the
  provider (`https://<panel domain>/api/v1/auth/oauth/<slug>/callback` once
  a panel domain is set, else on `server.public_base_url`; a flow keeps the
  redirect URI it started with) and `client_secret_set` (the secret is never returned; omit it
  on `PATCH` to keep it). Delete with `{"confirm": "<slug>"}`. A provider
  whose stored settings (or kind) cannot be read by this release is still
  listed (and returned by `GET`) with `settings_unreadable: true`; its
  `settings` are then the defaults, not the stored values (which are never
  returned), and `kind` is `null` if the stored kind is unknown. It is not
  offered on the sign-in page, cannot be used, and `PATCH` answers `409`
  with reason `settings_unreadable`; only delete it.

### Servers screen (Phase 2)

- List: `GET /servers` → `status` (`pending` = enrolled, never connected;
  `online`; `offline`), `is_control_plane`, `labels`, `purpose` (`apps`, or
  `builds`: a dedicated build server that runs builds only), `facts` (OS, kernel,
  CPU, memory, disk, Docker state/version, containerd, time sync, uptime),
  `metrics` (latest sample: CPU %, load, memory, disk, Docker disk usage
  when measured), `cert_not_after`, `last_seen_at`, `connected_since`,
  `connected_to` (control-plane instance). Poll it (e.g. every 10 s);
  heartbeats are not pushed over WebSocket yet.
- Add server: `POST /join-tokens {server_name?, labels?, purpose?, ttl_seconds?,
  join_address?, shared?}` → show `command` once with a copy button, the expiry
  (`expires_at`) and the CA fingerprint (`ca_fingerprint`) the agent will
  pin. Then poll the list until a server with that name appears. The
  command passes the token as `KUBEIFY_JOIN_TOKEN` (never as an argument):
  `curl -fsSL '<install.sh>' | KUBEIFY_JOIN_TOKEN='kbj1_…' sh -s --
  --version X join --server '<address>' --shared[=false]`. `shared`
  (default: `true` when the instance has more than one org, echoed in the
  answer) says whether other orgs' work may run on the server: `--shared`
  makes the agent write `allow_host_shell = false` and
  `allow_privileged_workloads = false` to its `agent.toml`. A server that enrolls but never
  connects is removed after `agent.pending_expiry` (24 h) with a
  `pending_expired` event.
- Server page: `GET /servers/{id}`, history `GET /servers/{id}/metrics`
  (oldest first, default last 24 h), timeline `GET /servers/{id}/events`
  (newest first: `enrolled`, `online`, `offline`, `cert_renewed`,
  `cert_expiring`, `removed`, `pending_expired`, and security/mesh events
  `cert_renew_refused`, `cert_superseded` (a copied, superseded identity
  tried to connect), `agent_warning`, `mesh_error`, `mesh_key_rotated`,
  `mesh_key_rejected`, `mesh_endpoint_rejected`, `mesh_address_rejected`,
  `mesh_auth_key_sent`, and `decommissioned` (a removed server's connected
  agent was told to stop); label each in plain language, security ones
  with a warning tone; a node flapping between a few mesh errors records
  each `mesh_error` once a day), "Test connection" `POST /servers/{id}/ping`
  (`round_trip_ms`, `relayed_by`), rename/labels/purpose/build settings
  `PATCH /servers/{id} {name?, labels?, purpose?, build?}` (`409` when the
  name is taken, also when two renames race; `build {concurrency?, cpus?,
  memory_mb?}` replaces all three build settings, an omitted or `null` one
  going back to its default: concurrency 1–64 (default automatic, half the
  CPU cores, 1–8), `cpus` 0.1–1024 and `memory_mb` 512–4194304 per BuildKit
  daemon (default no limit), `422` with `build/<field>` `out_of_range`
  otherwise ([n86](decisions.md#n86)); every server carries `build
  {concurrency, effective_concurrency, running, cpus, memory_mb, platform,
  emulated_platforms}` and `facts.build_emulation` (platforms its kernel
  emulates); `purpose: builds` is refused with `409` and `reason`
  `workloads_present` while live resources are placed there or deploying
  there, `server_in_cluster` for a cluster node), remove `DELETE /servers/{id} {"confirm": name}` (explain: the
  agent stops, workloads are not touched, run `kubeify uninstall` on the
  server to remove the agent files; joining it again needs a new token). A
  control-plane host cannot be removed: `409` with `reason:
  control_plane_server` — do not offer Remove for it. One that is gone for good:
  `POST /servers/{id}/declare-gone` `{confirm, reason}` (`instance:update`,
  audited `server.declare_gone`; `412` unless it is an offline main server).
  Updates and Tailscale-only domains stop waiting for it, and `ServerView.gone`
  is `{declared_at, reason}` until its agent reports in again.
- Tokens: `GET /join-tokens` (`state`: `active`, `used`, `expired`,
  `revoked`), revoke `DELETE /join-tokens/{id}` (`409` once used/revoked).

### Mesh and firewall (Phase 2b)

All need `instance:servers`; changes are audited.

| Route | Purpose |
|---|---|
| `GET /mesh` | Instance mesh settings: `provider` (fixed), `overlay_cidr`, `cidr_locked` (a server has an address), `listen_port` (every node uses it), `rotation_interval_secs`, `revision`, `control_endpoints`, `control_endpoint_public` (the agent control endpoint is routed on the public entrypoints: the route `kubeify install` last put in place and reported — `control_route` `public`/`mesh` with `control_route_reported_at`; the installer keeps the public route until it verified this host's agent connected through the mesh endpoint and restores it on any failure. Never reported (older installs, dev): no control-plane host's agent has reported its mesh working — an allocated address alone does not count. `false` while the mesh is down means the mesh-only route is unreachable: re-run `kubeify install`. A bootstrap fallback, see `decisions.md`), `control_route_healthy` / `control_route_problem` (`false` with a reason when the route is `mesh` but no control-plane host's latest mesh report shows its mesh working, or that report is older than five metrics intervals — at least 5 minutes; `true` otherwise. `control_route` is instance-wide: with several control-plane instances it is the route `kubeify install` last reported on any of them), `relay_endpoint`, `tailscale` (`login_server`, `tags`, `auth_key_set` — the key itself is never returned). |
| `PATCH /mesh` | Change `rotation_interval_secs` (0 or 3600–31622400), `overlay_cidr` (only while `cidr_locked` is false; `409` after), Tailscale `tailscale_login_server`/`tailscale_tags`/`tailscale_auth_key` (write-only; `""` clears). A different `provider` is `409`. Audited as `mesh.update` (the key only as `auth_key_changed`). |
| `GET /servers/{id}/mesh` | One server: `overlay_ip`, `public_key`, `rotation_stage` (`prepared`/`committed`/`null`), `last_rotated_at`, `endpoints`, `observed_ips`, `revision` vs `applied_revision` (`in_sync`), `relay_in_use`, `reported_at`, `peers[]` (`name`, `endpoint`, `last_handshake`, `handshake_age_secs`, `relayed`, `allowed_ips`, bytes), `control_endpoint_public`, `control_route_healthy` / `control_route_problem` (as in `GET /mesh`) and the raw `report` (its `error` says why the node's mesh is down). Agents report every metrics interval. |
| `POST /servers/{id}/mesh/rotate` | `202`. WireGuard: rotate the server's key at the next leader tick (staged, no dropped tunnels). Tailscale: no key is rotated (Tailscale manages node keys); the node's recorded tailnet address is released so it may report a new one, and for an hour it may receive the stored auth key again (e.g. to re-join after a logout). `409` for a server outside the mesh. Audited as `server.mesh_rotate`. |
| `GET /servers/{id}/firewall` | `report`: `managed`, `backend` (`nftables`/`ufw`/`firewalld`), `ruleset` (text), `applied_at`, `drift` + `drift_detail`, `error`, `pending` + `pending_deadline` (an apply not confirmed yet: it reverts at the deadline unless `kubeify-agent firewall confirm` runs on the host); `last_error` (why the last apply failed — the agent kept the previous rules and retries every 30 s; `null` when fine); `control_endpoint_public`; `reported_at`. Reported every five metrics intervals. |

UI notes: show per server the overlay IP, a peer table with handshake age
(stale > 3 minutes is a problem) and a "relay" badge, `in_sync`, and the
firewall state with a drift warning; instance settings get a Mesh section
(CIDR read-only once locked, rotation interval, Tailscale key as a
write-only field).

### Deployments (Phase 3): routes

All need an authenticated caller; permissions are checked on the resource
(or environment/group) through the central policy; every mutation is
audited.

For an app or service with an image source, resource creation and PATCH
accept an optional top-level `"image_updates": {"enabled": true}` with
the same interval and permissions as PUT below. The source and watch
are saved together. Omit the field to leave the watch unchanged (off for
new resources). Use a tag such as `ghcr.io/acme/web:latest` or
`nginx:stable`. A name without a tag follows `latest`. Enabling a watch
on a digest pin returns 422. Deploy the selected tag once to start
tracking it. The watch then deploys changes to that tag’s digest through
the normal deployment controls, using the running release’s settings.

| Route | Permission | Notes |
|---|---|---|
| `GET/POST /environments/{id}/resources` | `resource:read` / `resource:create` | create: `kind`, `name`, `slug?`, `placement {server_id? , labels}`, `spec`, `registry?`, `image_updates?`, `files [{path, content}]` |
| `GET/PATCH/DELETE /resources/{id}`, `POST …/restore` | `resource:read` / `resource:update` / `resource:delete` | PATCH replaces `spec` as a whole; a file mount whose `secret` changes from true to false needs new content in `files` (`file_content_required` at `spec/files/{i}/secret`, 422); false to true seals the stored content. `spec.limits` takes `cpu_millicores`, `memory_mb` and, Docker mode only, `pids` (16–4194304; default 4096 processes per container). A database's spec may change only in `limits`, `storage_mb` and `kubernetes`, and takes no `files`: anything else is `422 database_managed` at `spec/<field>`; publish it with `PUT /databases/{id}/exposure`. DELETE needs `{"confirm": "<slug>"}` |
| `GET /resources/{id}/image-updates` | `resource:read` | Watch settings, eligibility, running and latest digests, last result and next check |
| `PUT /resources/{id}/image-updates` | `resource:update` and `deploy:create` | `{enabled, interval_minutes?}` with a 5–10080 minute interval. Omit the interval to keep the current value (initially 60). Supports image tags and eligible deployed Compose services. |
| `POST /resources/{id}/image-updates/check` | `deploy:create` | Check now. Only an enabled watch starts a deployment. |
| `PUT/DELETE /resources/{id}/registry-credentials` | `resource:update` | password write-only |
| `POST /resources/{id}/files/reveal` | `env:read_secret` | audited |
| `GET /resources/{id}/containers` | `resource:read` | live status (asks the server) |
| `POST /resources/{id}/deploy` · `/redeploy` | `deploy:create` | body optional: `{"idempotency_key"}`; `202` + deployment |
| `POST /resources/{id}/rollback` | `deploy:rollback` | `{"deployment_id"}` of a successful release whose images are kept (`rollback_available` on deployments; `409` otherwise). A database rolls back with its current exposure: the target's command, ports and TLS files are replaced by what the database has now (the host port allocated now, the certificate stored now), so a rollback never publishes a private database again; the same holds for its redeploy, restart, start, stop and scale. Exposure changes only through `PUT /databases/{id}/exposure` |
| `POST /resources/{id}/restart` · `/stop` · `/start` · `/scale` | `resource:operate` | scale: `{"replicas"}` |
| `GET /resources/{id}/deploy/preview` | `resource:read` | dry-run diff vs the current release; inline compose files add `diff.compose`: per service `{name, change: added/removed/changed, fields: {image, ports, env, volumes, command, entrypoint}}` |
| `GET /resources/{id}/deployments` | `resource:read` | newest first; `?before=&limit=` |
| `GET /deployments/{id}`, `…/diff?against=` | `resource:read` | variable values need `env:read`; a variable made secret later shows `value: null` in every earlier snapshot too (as does any variable that embedded its value) |
| `GET /deployments/{id}/logs?after=` | `log:read` | |
| `POST /deployments/{id}/cancel` | `deploy:cancel` | |
| `GET /deployments/{id}/events` (WebSocket) | `resource:read` | `snapshot`, `progress`, `logs` messages |
| `GET/POST /{environments,resources,variable-groups}/{id}/variables` | `env:read` / `env:write` | secrets always masked |
| `…/variables/import` · `…/export?reveal=` · `…/history` | `env:write` / `env:read` (+`env:read_secret`) | |
| `PATCH/DELETE /variables/{id}`, `POST …/reveal` | `env:write` / `env:read_secret` | reveal audited |
| `GET /resources/{id}/variables/resolved` | `env:read` | effective set with sources + errors |
| `GET/POST /orgs/{id}/variable-groups`, `GET/PATCH/DELETE /variable-groups/{id}` | `env:read` / `env:write` at the group's level | DELETE needs `confirm` |
| `GET/PUT /resources/{id}/variable-groups` | `env:read` / `env:write` | ordered `group_ids`; each newly attached group needs `env:read` on it, and `env:read_secret` too when it holds a secret variable (`group_forbidden`, 422); groups already attached stay |
| `GET /servers/{id}/ports`, `PUT …/port-range` | pool read / `instance:servers` | owners named only when visible |

### Builds (Phase 3): routes

| Route | Permission | Notes |
|---|---|---|
| `GET /resources/{id}/git` | `resource:read` | `repository {url, ref, transport, host, port}`, `credentials {kind, public_key, fingerprint, https_user, created_at}` (never the secret), `host_key_state` (`not_applicable`, `not_recorded`, `recorded`), `host_keys[]`, `hint` |
| `POST /resources/{id}/git/deploy-key` | `resource:update` | generates or rotates the ed25519 deploy key; `201 {public_key, fingerprint, replaced}`; audited `resource.git.deploy_key.generate`/`.rotate` |
| `PUT /resources/{id}/git/token` | `resource:update` | `{token, username?}` for HTTPS repositories (write-only; default user `x-access-token`) |
| `DELETE /resources/{id}/git/credentials` | `resource:update` | |
| `POST /resources/{id}/git/check` | `resource:update` | resolves the ref on a build server now: `{ok, code?, message?, commit?, host_key_fingerprints[], host_keys_recorded, server_id?}`; records host keys on first use; audited |
| `GET /resources/{id}/build-plan` | `resource:read` | where a deploy would build now ([n86](decisions.md#n86)), nothing reserved: `{platforms[], source: build_platforms\|deploy_servers\|build_server, groups[{platforms[], native, server_id?, server_name?, busy, error_code?, message?}]}` — `busy`: that server runs its build concurrency, the build would wait; `error_code`: `no_builder_for_platform`, `railpack_single_platform`, `no_build_server`, `build_server_unavailable`, `build_server_required` |
| `GET /resources/{id}/build-cache` | `resource:read` | [n87](decisions.md#n87): `{setting (auto\|local\|registry), backend (local\|registry\|none, what builds use now), cache_mb, used_bytes, items[{id, component, branch, arch, backend, server_id?, server_name?, reference? (registry: repository:tag), untrusted, size_bytes (0 = unknown), builds, hits, hit_rate? (0–1: cached steps among build steps), created_at, last_used_at}]}`, most recently used first |
| `POST /resources/{id}/build-cache/clear[?branch=]` | `resource:update` | `202 {local_entries, registry_entries, servers[]}`; without `branch`: every cache (the cache volume on every server that built it, and the shared registry caches); with `branch` (as listed, `refs/heads/` optional): that branch only; no cache for it: `404 not_found`. Registry caches are never imported again at once and their tags are deleted at the next registry garbage collection. Audited `resource.build_cache.clear` |
| `GET /deployments/{id}/build-insights` | `resource:read` | `{deployment_id, state (running\|succeeded\|failed\|cancelled), error_code?, server_id?, git_ref, commit?, arch, cache_backend (none\|local\|registry), started_at, finished_at?, duration_ms?, total_steps, cached_steps, cache_hit_rate?, time_saved_ms, steps[{component, platform, name, duration_ms, cached, state (done\|cached\|error\|canceled\|incomplete), index, internal, saved_ms?}], steps_truncated}`; `404` when the deployment built nothing. Failed builds have no steps |
| `GET /orgs/{id}/builds` | any org member; rows filtered to `resource:read` | history, newest first: `?resource_id&server_id&state&branch&days (1–90)&before (RFC 3339, the previous page's next_before)&limit (1–200, 50)` → `{items[{deployment_id, deployment_number, resource_id, resource_name, project_id, environment_id, server_id?, server_name?, git_ref, commit?, arch, cache_backend, state, error_code?, started_at, finished_at?, duration_ms?, total_steps, cached_steps, cache_hit_rate?, time_saved_ms}], next_before?}`; `422` `invalid_state`, `out_of_range`, `invalid_time` |
| `GET /orgs/{id}/builds/analytics?days=7\|30` | any org member; filtered to `resource:read` | `{days, summary, daily[{date, stats}]}`, `stats`: `{total, running, succeeded, failed, cancelled, success_rate?, p50_seconds?, p95_seconds?, cache_hit_rate?, cached_steps, total_steps, time_saved_seconds}` (durations of finished builds; `null` without data); other windows `422 invalid_window` |
| `GET/PUT /environments/{id}/build-settings` | `project:read` on the environment / `settings:manage` | `{builds_on_app_servers}` (default `true`): builds may run on the resources' own servers when no dedicated build server is online; `false` = "Require a build server" ([n54](decisions.md#n54)) |
| `POST /environments/{id}/compose/validate` | `resource:create` | dry run: `{compose, path?, repository?}` → `{valid, services[], volumes[], errors[], unknown_variables[]}` (always `200`) |
| `POST /environments/{id}/source/detect` | `resource:create` (+ `resource:update` on `resource_id`) | runs where a build would (a dedicated build server, else any ready server unless the environment requires a build server), nothing saved: `{source (git or dockerfile, as for create), resource_id?, build_server_id?, app_server_id?}` → `{builder: dockerfile\|railpack\|null, requested_builder, commit?, dockerfile_path?, railpack?: {providers[], framework?, language_version?, package_manager?, build_command?, start_command?, version}, port?, problems[{code, message, hint}], warnings[{code, message, hint}], server_id?}` (always `200`; `problems` covers nothing to build, no access, unknown ref, missing root directory, a `railpack.json` leading outside the repository, no eligible/capable/free build server, a checkout too large for the 512 MiB workspace (`workspace_full`), a plan over 512 KiB; `warnings`: `commands_ignored`, `build_variables_not_applied`). Build variables are not applied. An explicit `build_server_id` must qualify like an automatic choice; `app_server_id` (where the resource will run, the create flow's Server fold) is only a hint, as for the build: build servers first, then that server, and ignored when the environment requires a build server. Credential reuse (`resource_id`) and first-use host keys are audited. Own 6-minute request timeout; an identical request while one runs waits for it |
| `GET /orgs/{id}/git-host-keys`, `POST …/forget` | `provider:manage` | forget: `{host, port?, confirm: host}`; the next fetch records the host's keys again |
| `GET/PUT /orgs/{id}/registry` | `provider:manage` | `{mode: managed\|external, external_url?, external_username?, external_password? (write-only)}` |
| `GET/PUT /instance/registry`, `POST …/ensure` | `instance:servers` | managed registry: `enabled`, `server_id` (null = control-plane host), `port` (8447), `address`, `running_on`, `tls_not_after`, `last_error`, `gc_*` |
| `GET/POST /instance/registry/gc` | `instance:servers` | GET: dry run (`delete[]` as `repository:tag`); POST: run now (`202 {job_id}`) |
| `POST /resources/{id}/build-contexts` | `deploy:create` | `kubeify build` ([n88](decisions.md#n88)): the body is a tar, tar.gz or tar.zst build context (detected; any `Content-Type`), streamed and checked against the extraction policy while it arrives; `201 {id, resource_id, size_bytes, sha256, compression, files, unpacked_bytes, expires_at}`. Not limited by `server.body_limit` or `server.request_timeout`; `413` (reason `context_too_large`) beyond `deploy.build_context_max_mb` (declared or streamed) or the unpacked caps; `422` with `errors[].code` `context_malformed` (also: a metadata entry, GNU long name/link or PAX header, over 64 KiB), `context_path_invalid`, `context_link_invalid`, `context_entry_type`, `context_too_many_files`; `400 context_incomplete` when the body stops early, sends nothing for `deploy.build_context_idle_timeout` (60 s) or takes longer than `deploy.build_context_upload_timeout` (30 min) (nothing is kept; neither is anything of a cancelled request); `409 upload_needs_upgrade` while a control-plane instance of an earlier release is live; `413 context_paths_too_large` beyond the 64 MiB path budget of the check; `429 context_uploads_busy` with `deploy.build_context_max_uploads` (4) uploads of the org in progress; `413 context_quota_exceeded` beyond `deploy.build_context_org_max_mb` (2048) of the org's stored contexts; `409 source_not_buildable` for image and compose sources. Audited `build_context.upload` |
| `POST /resources/{id}/builds` | `deploy:create` (+ `deploy:override_freeze` with `override_freeze`) | `{context_id, deploy?, dockerfile?, target?, build_args?, secrets? (write-only, by id), platforms?, no_cache?, idempotency_key?, reason?, override_freeze?}` → `202` deployment: trigger `build` (build only, ends after the push, never a release; stored as `restart` with `config.build_only`, so releases before n88 read the row) or, with `deploy`, `deploy` (a release, deploy controls apply). Its job is `deploy.upload` (older control planes leave it alone). `platforms` follows the resource setting's rules (`422 platform_unknown`, `duplicate`, `too_many`; `too_few` for an empty list). Without `env:read_secret` the resource's secret build variables are left out of the build (named in `config.upload.withheld_secrets` and the build log); `secrets` always apply. With `deploy`, a resource with secret runtime variables or secret files needs `env:read_secret` (`403 upload_deploy_needs_secret_read`). `409 upload_needs_upgrade` while an older control plane is live. Each upload builds on a BuildKit daemon of its own, removed after (agents need `build_context_ephemeral_builder`). A context builds once (`409 context_unavailable` after, or when expired or of another resource); `409 source_not_buildable`, `409 approval_required` (protected environment with `deploy`), `403 source_not_allowed` (environment restricted to allowed repositories). The snapshot's `upload` names the overrides and secret ids (never values) |

Source and build settings are part of the resource spec (`PATCH
/resources/{id}`):

```json
{"source": {"type": "dockerfile",
            "repository": {"type": "git", "url": "git@git.example.com:acme/api.git", "ref": "main"},
            "dockerfile": "docker/Dockerfile", "context": ".",
            "build_args": {"NODE_ENV": "production"}, "target": "prod"},
 "build": {"server_id": null, "allow_app_server": false, "cache_mb": 4096,
           "timeout_seconds": 1800, "platforms": ["linux/amd64"],
           "cache_backend": "registry"}}
```

`build.cache_backend` ([n87](decisions.md#n87)): omitted = `auto` (shared
in the registry on the managed registry, local on an external one),
`local` or `registry`; `cache_mb` caps either (0 = no cache).

`{"type": "git", "url": …, "ref": …, "dockerfile": …, …}` is the same
build with the repository inline. Compose: `{"type": "compose",
"repository": {…}, "path": "deploy/compose.yaml"}` or `{"type": "compose",
"inline": "services: …"}`, plus `"services": {"web": {"domains": [...]}}`
(stored but not routed: compose domains are set in the Domains model, see
[Routing](#routing-phase-5-routes)). A compose resource takes its
command, ports, volumes, health checks and replicas from the file (setting
them on the resource is `422 compose_spec_fields`); scale it in the file
(`POST …/scale` is `409`). `{"type": "github"}` repositories come from a
GitHub App installation ([GitHub](#github-phase-4-routes)). Errors: `git_url_*`,
`git_ref_invalid`, `repo_path_invalid`, `build_arg_invalid`,
`build_target_invalid`, `platform_unknown`, `compose_*`,
`policy_violation:<rule>`.

**Variable references.** A value can embed other variables:

| Syntax | Resolves to |
|---|---|
| `${{ NAME }}` | `NAME` in the effective set of the resource being deployed (falls back to the defining group/environment) |
| `${{ environment.NAME }}` | the environment-level `NAME` |
| `${{ shared.GROUP.NAME }}` | `NAME` in the shared group `GROUP` (project group first, then org group); the group must be attached to the resource being resolved (`reference_group_not_attached` otherwise), and writing a reference to a group you cannot read, or to a secret variable of a group without `env:read_secret` on it, is refused (`reference_group_forbidden`) |
| `${{ RESOURCE.NAME }}` (access) | needs `env:read` on that resource, plus `env:read_secret` when the value is secret: refused when written (`reference_resource_forbidden`), and at deploy time unless the variable's last writer or the deploy initiator still has that access; built-ins need none |
| `${{ RESOURCE.NAME }}` | `NAME` of another resource in the environment, e.g. `${{ api.PORT }}`, `${{ api.KUBEIFY_HOSTNAME }}` |
| `$${{` | a literal `${{` |

Layering (later wins): built-ins (`KUBEIFY_RESOURCE`, `KUBEIFY_HOSTNAME`,
`KUBEIFY_ENVIRONMENT`, `KUBEIFY_PROJECT`) < environment < attached groups
in order < the resource's own. Values that use a secret are secret. Writes
that create a cycle are refused (`422 reference_cycle`, naming the chain);
references to names that do not exist yet are accepted with `warnings` and
block deploys (`422 reference_unknown`) until fixed. `shared`,
`environment` and `self` cannot be resource slugs.

**Deployment state.** `state`: `queued → deploying → succeeded` (image
sources) or `queued → building → pushing → deploying → succeeded`
(builds), or `failed` / `cancelled`. Deployments carry `commit`,
`source_type`, `builder` (`dockerfile` or `railpack`, what the build
used: `null` for image and compose sources and before the build; redeploys
and rollbacks show their release's), `build_server_id` and `built_images`
(pinned references; only on deploys and build-only `build`s that built);
trigger `build` (`kubeify build` without `--deploy`) ends `succeeded`
after the push with `roll_out`/`healthy` `skipped` and is never current
or a rollback target; rollbacks and redeploys reuse the stored
digest (their `build`/`push` stages are `skipped`). The deploy preview
resolves the ref now and shows `diff.commit {before, after}` (or
`commit_error` when no build server could check). `stages[]` lists `queued, build, push, roll_out, healthy`
with `state` (`pending`, `running`, `succeeded`, `failed`, `skipped`,
`cancelled`), timestamps and the last message (`roll_out` messages read
like `health: waiting for the new replicas to become healthy`).
`error_code` on failure: `health_check_failed`, `pre_deploy_failed`,
`post_deploy_failed`, `image_pull_failed`, `policy_violation:<rule>`,
`edge_failed`, `agent_unavailable`, `cancelled`, builds:
`no_build_server`, `build_server_unavailable`,
`build_on_app_server_not_allowed`, `git_auth_failed`,
`git_host_key_changed`, `git_ref_not_found`, `git_unreachable`,
`git_repository_not_found`, `git_fetch_failed`, `build_context_missing`,
`build_failed`, `push_failed`, `platform_unsupported`,
`registry_unavailable`, `compose_invalid`, `compose_file_missing`,
`port_conflict`, multi-arch and capacity ([n86](decisions.md#n86)):
`no_builder_for_platform` (no server runs a target platform natively or
emulates it), `build_queue_timeout` (every server that may build it stayed
at its build concurrency for `deploy.build_queue_timeout`, 30 min by
default; only earlier builds that may use one of the same servers are
ahead), `agent_outdated` (a build server's agent lacks
`multiarch_builds` for a build that targets several native groups),
`image_index_conflict` (two groups produced the same platform),
`railpack_single_platform` (Railpack with platforms that cannot each build
natively on a server of their own), CLI uploads ([n88](decisions.md#n88)):
`context_unavailable` (the context expired or was deleted),
`agent_outdated` (a build server's agent cannot fetch uploads),
`context_malformed`, `context_path_invalid`, `context_link_invalid`,
`context_entry_type`, `context_too_many_files`, `context_too_large` (the
agent's own check), `source_not_buildable`, `agent_outdated` (an agent
without `build_context_ephemeral_builder`: each upload builds on a daemon
of its own), `context_paths_too_large`,
…; `kept_previous: true` means
the previous release kept serving. While a build waits for capacity its
`build` stage reads `waiting for a build server (N ahead)` (per platform
group when it fans out: `linux/arm64: waiting for a build server (1 ahead);
linux/amd64: building …`); cancel works while it waits. A build that fans
out logs each group's lines prefixed with its platforms (`[linux/arm64] #5
[2/4] RUN …`), and its snapshot records `config.build.servers[{platforms,
server_id, emulated}]`.

### Resource screens (Phase 3)

Guide for the dashboard (spec §12: Project > Environment > Resource, tabs
Overview, Deployments, Logs, Terminal, Environment, Domains, Settings).

- **Environment page / resource list**: `GET
  /environments/{id}/resources`. Each row: name, kind, status dot from
  `status.state` (`running` green, `degraded` amber, `failed` red,
  `stopped` grey) and `status.summary` ("Running, 2 of 2 healthy"; during
  a rolling update only the serving release's replicas count, and
  `status.draining` / `status.starting` name the others: "Running, 1 of 1
  healthy, 1 draining"),
  current release from `release.current` (`number`, `commit`, `image`,
  `deployed_at`), the latest deployment from `release.latest` (`number`,
  `trigger`, `state` — e.g. a failed or running deploy), published ports
  (`ports[]`) — no extra calls. Deleted rows (`?deleted=true`) carry
  `deleted_at` and `purge_after` (restorable until then). Empty state: one
  "New app" action. "Show deleted" uses `?deleted=true` (needs
  `resource:delete`; restore inline).
- **New resource**: kind (`app`, `service`, `volume`); image; ports
  (publish toggle; host port blank = assigned); placement (auto, or a
  server from `GET /servers`, or labels); replicas; then create and offer
  "Deploy now". Field errors arrive as `errors[].field` paths such as
  `spec/ports/0/container_port`; map them to the inputs. `409` for host
  port conflicts and "no server available".
- **Overview tab**: `GET /resources/{id}` + `GET /resources/{id}/containers`
  (replica table: name, state, health, restarts, CPU %, memory / limit,
  started). Primary actions: Deploy (`deploy:create`), Restart / Stop /
  Start / Scale (`resource:operate`) — show only what
  `GET /me/permissions` allows. Use `GET /resources/{id}/deploy/preview`
  to show "N changes not deployed" (`changed`) with the diff before
  deploying (spec §10 dry run).
- **Deployments tab**: `GET /resources/{id}/deployments` (number,
  trigger, state, who, when, duration, image digest short, `current`
  badge). Detail: stages as a horizontal step list with timings, logs
  (`GET /deployments/{id}/logs`, or live via the `events` WebSocket),
  config diff (`GET /deployments/{id}/diff`), failure reason
  (`error_code`, `error_message`, "the previous release kept serving"
  when `kept_previous`). "Roll back to this" on successful releases
  (`deploy:rollback`), "Cancel" while in flight (`deploy:cancel`).
- **Environment tab**: three sections in one place: the resource's own
  variables (`/resources/{id}/variables`), attached groups (ordered,
  `PUT /resources/{id}/variable-groups`) and inherited environment
  variables (read-only here, link to the environment). Show the effective
  view from `/variables/resolved` (source per variable, errors
  highlighted). Secrets show as masked; "Reveal" (`env:read_secret`) calls
  `POST /variables/{id}/reveal` (audited — say so in the tooltip).
  Import/export `.env` and the history (`…/variables/history`) live in a
  menu, not separate pages. Show `warnings` after writes.
- **Settings tab**: placement, limits, restart policy, health check,
  volumes, file mounts (secret toggle; contents of secrets are write-only
  in forms, reveal on demand; unticking "Secret" on a stored secret file
  requires typing new contents), labels, hooks, drain/stop grace, rollback
  window, registry credentials (write-only password), and the type-the-
  slug delete. The policy-gated fields (privileged, host network, host
  mounts) belong in an "Advanced" disclosure and fail the deploy with
  `403 policy_violation` naming the rule.
- **Servers → Ports**: `GET /servers/{id}/ports` lists every assigned
  host port and its owner; instance admins edit the range.

### Source & build screens (Phase 3)

- **New resource → source step**: four choices in one segmented control:
  *Image*, *Dockerfile* (repository + Dockerfile path + context + build
  args + target), *Compose* (repository + file path, or paste a file), and
  *GitHub* (Phase 4; see GitHub screens). `git` sources are the
  Dockerfile choice with a plain Git URL — offer one form. While typing a
  compose file, call `POST /environments/{id}/compose/validate` (debounced)
  and show `errors[]` next to the editor (`field` like
  `compose/services/web/privileged`) and the parsed `services[]` as a small
  table (name, image or "built", replicas, ports, depends on).
- **Repository access** (Settings tab, Source section): `GET
  /resources/{id}/git`. SSH URL without credentials → one primary action
  "Generate deploy key"; show the public key once in a copy box with
  "Add this key to the repository's deploy keys (read access)" and keep it
  visible under "Deploy key" afterwards (fingerprint, created, "Rotate").
  HTTPS URL → a write-only token field. Then "Check connection" (`POST
  …/git/check`): success shows the commit and, on first use, the recorded
  host key fingerprints ("Compare with your Git host's published
  fingerprints"); failures show `message` with a fix for the `code`
  (`git_auth_failed`: add the key; `git_host_key_changed`: link to Git host
  keys in org settings).
- **Build settings** (same tab, Build section): build server (select from
  `GET /servers` filtered to online, dedicated build servers first; default
  "Automatic (a build server if you have one, else this app's server)"),
  cache size, timeout, platforms (token input), "Clear build cache".
  `build.allow_app_server` is accepted and kept but no longer read
  ([n54](decisions.md#n54)).
- **Deployments tab**: builds add `build` and `push` steps before
  `roll_out` (live via the events WebSocket; logs stream as the build
  runs). Show `commit` (short SHA) and `source_type` per row; the deploy
  dialog shows the preview's `diff.commit` ("a1b2c3 → d4e5f6") or
  `commit_error` as a quiet warning. Rollbacks never rebuild — say "uses
  the image of #N".
- **Org settings → Registry & Git**: registry mode (managed / external with
  URL, user, write-only password) and the Git host keys table (host, type,
  fingerprint, recorded, last used) with "Forget" (type the host).
  **Instance settings → Registry**: status (address, running on, TLS
  expiry, last error, last garbage collection), placement (server select,
  port), "Run garbage collection" with the dry-run list first.

### Operations (Phase 3): routes

All authenticated, authorized through the central policy, validated and
(for changes) audited. Permissions in brackets.

| Route | What |
|---|---|
| `GET /resources/{id}/logs` | search stored container logs, newest first [`log:read`] — filters `q` (substring; `regex=true`: linear-time regex, ≤ 256 chars, ≤ 50 000 rows scanned per request, continue with `next_before`), `stream` (`stdout`/`stderr`), `replica`, `container`, `level` (minimum: `debug`, `info`, `warn`, `error`), `deployment_id`, `since`/`until` (RFC 3339), `before` (cursor), `limit` (≤ 1000); 10 s statement timeout (`504 timeout` → narrow the range) |
| `GET /resources/{id}/logs/live` | live tail, WebSocket (below) [`log:read`] — same filters plus `tail` (history lines to start with, default 100) |
| `GET`/`PUT /resources/{id}/log-settings` | usage (bytes, lines, lines dropped by the agent) and the resource's own retention / size cap [`log:read` / `resource:update`] |
| `GET /resources/{id}/terminal` | container terminal, WebSocket (below) [`terminal:open`] — `container` (default: first running replica), `cols`, `rows`, `shell` (absolute path) |
| `POST /servers/{id}/host-shell/tickets` | single-use, 60 s ticket for a host shell — browser session only, instance admin with `host_shell:open`, re-authentication in the body (`current_password`, `totp_code` or `passkey`; a sign-in within 10 minutes also counts), host shells enabled |
| `GET /servers/{id}/host-shell?ticket=` | host shell, WebSocket (same protocol); the same browser session must open it |
| `GET /orgs/{id}/terminal-sessions` | container terminal sessions: who, when, target, client address, duration, bytes, exit status, recorded [`audit:read`] |
| `GET /instance/terminal-sessions` | host-shell sessions [`instance:audit`] |
| `GET /terminal-sessions/{id}/recording` | asciicast v2 (`application/x-asciicast`) when the session was recorded [`audit:read` / `instance:audit`; audited as `terminal.recording_read`] |
| `GET`/`PUT /instance/operations` | host shells on/off, terminal recording on/off (default off) and its retention, log retention and default size cap [`instance:settings`] |
| `GET /servers/{id}/containers` | every Kubeify-managed container on the server (role, resource, state, health, restarts, CPU, memory), asked from the agent now [pool read] |
| `POST /resources/{id}/containers/{name}/actions` | `{"action": "start"\|"stop"\|"restart"\|"remove"}`; `remove` needs `"confirm": "<container name>"`. `start`/`restart` run the checks a start of the resource makes: runtime policy against the current release (`403 policy_violation`), quotas (`403 quota_exceeded`), `409 resource_stopped` on a stopped resource (use Start on the resource), `409 not_deployed` without a release; `stop`/`remove` are raw [`resource:operate`] |
| `GET /resources/{id}/volumes` | volumes the file browser can open (+ `writable`) [`volume:read`] |
| `GET /resources/{id}/volumes/{volume}/files?path=` | list a directory (≤ 1000 entries; `kind` `file`/`dir`/`symlink`/`other`; symlink `target` shown, never followed) [`volume:read`] |
| `GET …/files/content?path=[&download=true]` | file bytes: preview ≤ 1 MiB (`x-kubeify-truncated`), download ≤ 4 MiB (`413` above) [`volume:read`] |
| `PUT …/files/content?path=` | write a file (raw body ≤ 1 MiB, parents created) [`volume:write`] |
| `DELETE …/files?path=`, `POST …/directories?path=` | delete (recursive) / create a directory [`volume:write`] |
| `GET /databases/catalogue` | engines and versions (images pinned by digest) |
| `GET`/`POST /environments/{id}/databases` | list / create (`engine`, `version`, `placement`, `limits` — without `memory_mb` the engine's default memory limit: 1024 MiB, Redis/Valkey 512 MiB —, `deploy` default `true`) [`resource:read` / `resource:create`, + `deploy:create` with `deploy`]. A deploy refused by a deploy control still creates the database: `201` with `deploy_refused: {code, message}`. PostgreSQL and MongoDB databases get an administrator for Kubeify (`POSTGRES_USER=postgres` / `MONGO_INITDB_ROOT_USERNAME=admin`) and an app user (`KUBEIFY_APP_USER=app`) that owns only the app database; the connection fields and `DATABASE_URL` are the app user's |
| `GET /databases/{id}` | engine, version, status, connection (password `****`), `reference` (`${{ slug.DATABASE_URL }}`), `backup` (`method`, and the `dump`/`restore` commands backups actually run in the container, `content_type`) [`resource:read`]. While public: `public_host`, `public_port`, `public_url` (verified TLS: `sslmode=verify-full`, `ssl-mode=VERIFY_IDENTITY`, `tls=true`, `rediss://`) and `tls`: `required` (`true` for Redis/Valkey, whose public listener is TLS-only; `false` for the others, which also accept unencrypted connections), `issuer` (`kubeify`: the internal CA; `public`: the linked domain's certificate), `roots` (`kubeify` / `system`: what clients verify against), `ca_certificate` (Kubeify's root CA, PEM, to verify the server certificate while `issuer` is `kubeify`), `expires_at`, `domain`, `public_pending` (why the domain's public certificate is not in use yet), `renewed_at`, `last_delivery` (`reload`, `redeploy`, `approval`) and `last_error`. With the public certificate, `public_host` is the domain and `public_url` verifies against the system's roots (`sslmode=verify-full&sslrootcert=system`) |
| `POST /databases/{id}/connection/reveal` | the same with password and URLs in clear [`env:read_secret`; audited `secret.read`] |
| `PUT /databases/{id}/exposure` | `{"public": true, "confirm": "<slug>", "host_port"?}` / `{"public": false}`; answers with the deployment applying it (`deployment_id`) or, in a protected environment, the deployment request (`deployment_request_id`) and, when public, a warning (saying whether the engine requires TLS on its public port); a refused deploy (`409` in flight, `412` frozen, policy, quota) leaves the exposure unchanged. Public turns on TLS with a certificate from Kubeify's CA (renewed 30 days ahead without a deploy, see below); private removes it and takes the database's domain out of the routing (the domain is kept). A database published before 1.2 (no TLS) is switched to TLS on the same host port by its next `POST /resources/{id}/deploy`, applied with that deployment (or its deployment request) like an exposure change, so a refused deploy leaves it unswitched; a database made private (or published on another port) before that deploy starts is not published again: the deploy is refused (`409`, or its request fails with `error_code` `exposure_changed`); audited `database.tls_enable` [`resource:update` + `deploy:create`] |
| `POST /databases/{id}/tls/renew` | renew the certificate now (`202 {queued: true}`); the background job installs the linked domain's public certificate when usable, else a new one from Kubeify's CA, and delivers it by a live reload (PostgreSQL, MariaDB, MongoDB, Redis, Valkey in Docker mode) or a redeploy of the running release with only the certificate files swapped (MySQL, Kubernetes, failed reload; freeze windows apply; changes saved but not deployed are not shipped). Automatic renewal: 30 days before expiry, on a new server address or domain, and after an intermediate CA rotation. `409` `database_private`, `renewed_recently` (a renewal reached it within a minute). Audited `database.tls_renew_request` (caller), `database.tls_renew` / `database.tls_deliver` / `database.tls_renew_failed` (system) [`resource:operate`] |
| `GET`/`POST /resources/{id}/cron-jobs` | scheduled jobs of an app/service [`resource:read` / `resource:update`] |
| `GET`/`PATCH`/`DELETE /cron-jobs/{id}` | one job [`resource:read` / `resource:update`] |
| `POST /cron-jobs/{id}/run` | run now (`202`, the run) [`resource:operate`] |
| `GET /cron-jobs/{id}/runs`, `GET /cron-runs/{id}` | history: trigger, state, exit code, duration, missed slots, message [`resource:read`] |
| `GET /cron-runs/{id}/logs` | the run's output (secret values masked, ≤ 1 MiB) [`log:read`] |
| `POST /cron-runs/{id}/cancel` | stop a queued/running run [`resource:operate`] |

Databases are resources of kind `database`: deploy, restart, stop/start,
logs, terminal, containers, volume files and delete use the resource
routes. `POST /environments/{id}/resources` refuses `kind: database`
(use the databases route). Database deploys replace the server
stop-then-start (two servers never share a data volume), so a redeploy is
a short outage.

### Operations screens (Phase 3)

Guide for the dashboard (the resource tabs Logs and Terminal, the Overview
container table, server Workloads and Terminal tabs).

- **Logs tab**: one virtualized list, newest at the bottom, following
  live by default (`/logs/live`, `tail=200`); scrolling up pauses
  following ("Jump to latest" chip). A filter bar: search field (toggle
  "Regex"), stream segmented control (All / stdout / stderr), level
  select, replica select (from the containers list), time range picker
  (switches to history: `GET /logs` with `since`/`until`, "Load older"
  with `next_before`). Each line: time (local, full on hover), replica
  badge only when there are several, stderr lines tinted, level dot,
  monospace text; `[redacted]` stays visible as-is. A `gap` message shows a
  quiet "some lines were skipped — search the history" row. Show
  `log-settings` usage and "lines dropped" (rate limits) in the tab's
  menu, with the retention/size controls for `resource:update`.
- **Terminal tab** (xterm.js): pick a container (default first running
  replica), open `GET /resources/{id}/terminal?cols=&rows=` with
  `binaryType = "arraybuffer"`. Write binary frames to the terminal; send
  `term.onData` as binary frames (UTF-8), `term.onResize` as
  `{"type":"resize","cols","rows"}` (debounced), and a "Disconnect" button
  sends `{"type":"close"}`. Show "Recorded" next to the title when
  `opened.recorded`; on `closed` print "[process exited with N]" and offer
  "Reconnect"; on `error` show the message. Say once, quietly, that
  sessions are audited and end after 15 minutes idle / 8 hours.
  `429 rate_limited` = too many open terminals (5 per user).
- **Server → Terminal tab** (instance admins with `host_shell:open`):
  hidden when `GET /instance/operations` says host shells are off (admins
  see a link to the setting). "Open host shell" asks for the password /
  authenticator code / passkey (same component as account security;
  `reason: reauthentication_required|failed`), posts the ticket request,
  then opens the WebSocket with the ticket within a minute. Make the
  danger explicit: "Root shell on <server>. Everything is audited."
- **Overview → containers** and **Server → Workloads**: tables from
  `GET /resources/{id}/containers` / `GET /servers/{id}/containers` (role,
  resource link, state dot, health, restarts, CPU %, memory/limit). Row
  menu: Restart / Stop / Start; Remove asks to type the container name.
- **Volumes** (resource Settings → Volumes, or the volume resource's page):
  a two-pane file browser: breadcrumb path, directory listing (name,
  size, modified, mode; symlinks show `→ target` and are not navigable),
  preview pane for text (≤ 1 MiB, "truncated" note) and a Download
  button; with `writable`: Upload (≤ 1 MiB), New folder, Delete (confirm
  listing the path). Paths with `..` are rejected server-side; don't
  build them.
- **Databases**: "New database" is its own action on the environment page
  (engine cards from the catalogue, version select defaulting to the
  `default` one, placement, limits). The database page reuses the resource
  tabs and adds a **Connection** card: host/port/user/database, masked
  password and URL with "Reveal" (`env:read_secret`, audited — say so) and
  copy buttons, and the reference `${{ slug.DATABASE_URL }}` with "Use in
  another resource" (adds the variable there). **Public access** is a
  switch, off by default; turning it on opens a dialog with
  `PUBLIC_WARNING`-style text that requires typing the slug, then shows
  the public host:port and the deployment progress; turning it off is one
  click. Backups: the database's backup schedules and restore points
  ([Backups](#backups-phase-7-workloads-routes)).
- **Scheduled jobs** (app page, its own section on the Overview or a
  "Jobs" panel): list (name, schedule in words + time zone, next run, last
  run state dot, enabled switch). Form: name, schedule (with the parsed
  next 3 runs computed client-side or from `next_run_at`), time zone
  (IANA select), command (token input of arguments), concurrency
  (segmented: Forbid / Allow / Replace with one-line explanations),
  timeout, starting deadline. "Run now" (`resource:operate`). Run history:
  state, trigger, started, duration, exit code; a run opens its output.

### GitHub (Phase 4): routes

| Route | Who | Notes |
|---|---|---|
| `POST /github/webhooks/{app_id}` | **public** (GitHub) | `X-Hub-Signature-256` HMAC required (`401`, reason `webhook_signature_invalid`); `202 {"result":"queued"}`, `200 {"result":"duplicate"}` for a known `X-GitHub-Delivery` or a signed body seen before (90 days), `200 {"result":"ignored"}` for unrelated workflow jobs, `200 {"result":"pong"}` for `ping`; `422 delivery_stale` for a `push`/`pull_request`/`workflow_job` older than 90 days; bodies up to 25 MB (`413` beyond), sent within 15 s (`408` after); `429` past 600/min per client address or per app, or when two deliveries from the same address are still being read after 10 s of waiting (a burst from one address waits its turn); `503` when no shared read slot frees within those 10 s |
| `GET /servers/{server_id}/github-runners` | `instance:servers` | Settings, `active` slots, visible repositories with `full_name` and `private`, count of `hidden_repositories`, `can_edit_repositories`, `cleanup_pending`, `docker_ready`, `services_ready` and nullable `last_error` |
| `POST /servers/{server_id}/github-runners/clear-caches` | `instance:servers` and `provider:manage` for all selected organizations | Clear shared snapshots across participating hosts when sharing is enabled, drain this server and remove its local caches. Returns `202` with updated settings. |
| `GET /orgs/{org_id}/github/runners/analytics?days=7` | `org:read` | Summary, daily UTC totals, top repositories and recent jobs for 7 (default) or 30 days. |
| `PUT /servers/{server_id}/github-runners` | `instance:servers` and `provider:manage` in each affected org | Replace settings with `{enabled, slots: 1–8, cache_enabled, shared_cache_enabled, docker_cache_enabled, services_enabled, allow_public, repositories: [{installation_id, repository_id}]}`. Use the Kubeify installation UUID and numeric GitHub repository ID. An instance admin can always send `{"enabled":false}` to disable and clear. |
| `GET /orgs/{org_id}/github/apps` · `GET /github/apps/{id}` | members | `state` `pending`/`active`, `webhook_url`, `install_url`, `webhook_sync` (last check of the webhook URL on GitHub: `outcome` `ok`/`updated`/`foreign`/`failed`, `github_url`, `expected_url`, `message`, `checked_at`; none yet); never credentials |
| `POST /orgs/{org_id}/github/apps/manifest` | `provider:manage` | `{name?, organization?, web_url?, api_url?, runners?}` → `201 {app, post_url, manifest, state, expires_at}`; `409` without `server.public_base_url` |
| `POST /github/apps/manifest/complete` | `provider:manage` | `{state, code}` from the redirect → the active app; `404` unknown/expired/used state; `503` GitHub refused the code |
| `POST /orgs/{org_id}/github/apps` | `provider:manage` | import an existing app `{app_id, private_key, webhook_secret, web_url?, api_url?}` (checked with `GET /app`) |
| `PUT /github/apps/{id}/credentials` | `provider:manage` | `{private_key?, webhook_secret?}` (write-only) |
| `DELETE /github/apps/{id}` | `provider:manage` | `{"confirm": "<slug>"}` (`204`); its active previews are torn down first |
| `GET /orgs/{org_id}/github/installations` | members | installation `id` is what resource sources use; `repository_count`, `account_url` (on the app's GitHub host) |
| `POST /github/apps/{id}/installations/sync` | `provider:manage` | re-list installations and repositories from GitHub |
| `POST /github/apps/{id}/webhook/sync` | `provider:manage` | point the app's webhook on GitHub at `webhook_url` (`PATCH /app/hook/config`), whatever it was → the app with `webhook_sync`; a GitHub failure is `outcome: failed`, not an error status; `409` for a pending app or without `server.public_base_url`; audited `github_app.webhook_url_update` (or `github_app.webhook_check` when nothing changed). The server does the same at start-up, only for the URL it gave GitHub itself ([n84](decisions.md#n84)) |
| `GET /github/installations/{id}/repositories` · `POST …/repositories/sync` | members · `provider:manage` | cached list; sync asks GitHub; each item has `pushed_at` (GitHub's last push, from syncs and push webhooks; `null` until known); `?sort=pushed` lists latest push first (default `name`) |
| `GET/PUT /github/installations/{id}/vulnerability-remediation` | members · `provider:manage` | `{default_enabled, included, excluded, revision}`. PUT replaces the [installation policy](install.md#automatic-pull-requests-for-image-vulnerabilities). Echo the `revision` from GET to reject stale edits with 409. Omitting it allows unconditional replacement. Both lists contain numeric repository IDs and must be disjoint. The default applies to unlisted and future repositories. |
| `GET /github/apps/{id}/deliveries[?before=&limit=]` · `GET /github/deliveries/{id}` · `POST /github/deliveries/{id}/redeliver` | `provider:manage` | state `queued`/`processed`/`ignored`/`failed` with a `result` line; the single-delivery read includes `payload`; redeliver → `202` |
| `GET/PUT /environments/{id}/github/preview-settings` | `project:read` · `settings:manage` (+ `env:read_secret` for `include_secrets`) | `{enabled, include_secrets, fork_previews, max_previews 1–50, ttl_hours 1–720}`; `409` on a preview environment. Saving closes the live previews the new settings no longer allow (previews off: all; fork previews off: the forks'); with `include_secrets` off, housekeeping blanks the copied secret variables and secret files (turning it back on does not refill live previews) |
| `GET /environments/{id}/github/previews` | `project:read` | previews of a template: `state` `active`/`closed`/`expired`/`skipped`, `note` (why a preview was skipped, e.g. quotas), `environment_id`, `pull_request_url` (on the app's GitHub host) |
| `GET /deployments/{id}/commit-statuses` | `resource:read` | the commit statuses Kubeify reports for the deployment: `state`, `description`, `reported_state`/`reported_at` (what GitHub last accepted), `last_error`, `commit_url` |

The server's `docker_cache_enabled` setting defaults to false. Set it to
true to accept [Docker builds](install.md#docker-builds-and-layer-caching)
from private repositories using the `kubeify-docker` label. This setting
is independent of `cache_enabled`, which controls local package caches.
Set `services_enabled` to accept private `kubeify-services` jobs after the
agent passes its service check (`services_ready`). Set `shared_cache_enabled`
to share private dependency snapshots between servers. Both settings
default to false. Sharing overrides local package caching.
For each visible shared repository, `snapshot_bytes` and `snapshot_saved_at`
describe the available compressed snapshot for this architecture.
`snapshot_outcome` and `snapshot_reported_at` describe the last transfer on
this server in the past seven days. Outcomes are `miss`, `restored`, `saved`,
`busy`, `too_large`, `restore_failed` or `save_failed`. Missing values are null.
The server's `allow_public` setting defaults to false. Public repositories
never use the local cache. When the server has reported its total RAM,
the API checks for at least 4 GiB per configured slot.

The manifest field `runners` defaults to false. Setting it requests the extra
GitHub permissions and `workflow_job` subscription for [self-hosted
runners](install.md#self-hosted-github-actions-runners). Server settings
are independent and audited as `server.github_runners.update`.

Resource sources: `spec.source` `dockerfile` (or `compose`) with
`"repository": {"type": "github", "installation_id": "<installation id>",
"repository": "owner/name", "ref": "main", "auto_deploy": true}`.
`repository_id` and `url` are filled by Kubeify on save. Field errors:
`github_installation_not_found`, `github_installation_suspended`,
`github_repository_not_found`, `github_repository_invalid`,
`github_clone_url_invalid`. Deploys triggered by GitHub appear in the
deployment history with `requested_label` `github:<login>`; their
snapshot carries `origin` (see `DeployOrigin`, with `web_url`: `github.com`
or the GitHub Enterprise Server) and `commit`, and deployments (list and
detail) carry `origin`. Preview environments are named
`pr-<number>-<repository hash>-<template>`.

### GitHub screens (Phase 4)

- **Org settings → Integrations → GitHub.** Empty state: one primary
  action "Connect GitHub" with a short form (GitHub organization login,
  optional; "GitHub Enterprise Server" disclosure with URL). On submit call
  `POST /orgs/{org}/github/apps/manifest`, then build a hidden `<form
  method="post" action={post_url}>` with one field `manifest` =
  `JSON.stringify(manifest)` and submit it (GitHub requires a top-level
  form POST; do not fetch). If the answer is `409`, explain that the panel
  needs a public URL (link to the install guide). A secondary link "Use an
  existing app" opens the import form (app ID, private key file upload,
  webhook secret; show the resulting `webhook_url` to paste on GitHub).
- **Callback page** `/settings/integrations/github/callback`: read `code`
  and `state` from the query, `POST /github/apps/manifest/complete`, then
  show the app with one primary action "Install on GitHub" (`install_url`,
  opens GitHub). Errors: `404` → "This link expired; start again".
- **App detail.** Header: name, slug, GitHub link (`html_url`), status dot.
  Sections: *Installations* (account, type, repositories count or "All",
  suspended badge, last sync; "Sync from GitHub"); *Webhook* (URL with
  copy, "Recent deliveries" table: time, event/action, repository, state
  dot, result; row click shows the payload in a code viewer; "Process
  again"); *Credentials* ("Replace private key", "Replace webhook
  secret" — write-only); *Danger zone* "Remove" (type the slug; say that
  resources built from its repositories stop deploying).
- **New resource → source step.** Enable the *GitHub* choice: installation
  select (account logins) → repository combobox (`GET
  /github/installations/{id}/repositories`, filter as you type, "Refresh"
  calls sync) → branch (default the repository's `default_branch`) →
  Dockerfile/context or compose path as for other sources → switch "Deploy
  on every push" (`auto_deploy`, on). One line under the switch: "Commits
  with [skip deploy] or [skip ci] in the message are not deployed."
- **Resource → Deployments tab.** Rows triggered by GitHub show the actor
  (`github:<login>`), the short commit and a small "push" or "PR #n" tag
  from the snapshot's `origin`. Rows awaiting approval come from the deploy
  controls screens.
- **Environment → Settings → Previews.** Switch "Preview pull requests",
  then: max concurrent previews, time to live (hours), "Include secrets"
  (switch; disabled without `env:read_secret`; helper text: "Only for pull
  requests from this repository. Forks never get secrets."), "Preview pull
  requests from forks" (switch, off; warn that fork code runs on your
  servers and that the environment's allowed sources must also allow
  forks). Below: the previews list (PR number linking to GitHub, head
  commit, state dot, note, link to the preview environment while active).
- **Project → environments list.** Preview environments are ordinary
  environments named `PR #n (<template>)` with slug `pr-<n>-<template>`;
  group them under their template ("Previews") rather than mixing them
  with long-lived environments.
- **Activity / audit.** GitHub actions appear as `github_app.*`,
  `github_installation.sync`, `github_installation.vulnerability_remediation`,
  `github_delivery.redeliver`,
  `environment.preview_settings`, and system-actor `environment.create` /
  `environment.delete` / `resource.create` with `preview: true`.

### Deploy controls (Phase 4): routes

All under `/api/v1`, tag `deploy-controls`. Reads need `project:read`
(org policy: `org:read`); writes need `settings:manage` at the object's
scope; all writes are audited.

| Route | Purpose |
|---|---|
| `GET/PUT /environments/{id}/protection` | `protected`, `required_approvals` (1–10), `approver_role_id` (`null` = anyone with `deploy:approve`; must include it, else `422 role_cannot_approve`), `request_ttl_seconds` (300–2592000, default 86400), `supersede_pending` (default true). PUT: omitted fields unchanged. View adds `approver_role` and `approver_role_missing`. |
| `GET/PUT /environments/{id}/allowed-sources` | `restrict_repositories` + `repositories: [{repository, branches}]`, `allow_fork_pull_requests`, `restrict_images` + `images: [...]` (globs; `managed` = the managed registry). PUT replaces. |
| `GET/POST /environments/{id}/freeze-windows`, `PATCH/DELETE /freeze-windows/{id}` | Windows `{name, reason, enabled, schedule}`; `schedule` is `{"kind": "one_off", "starts_at", "ends_at"}` or `{"kind": "recurring", "timezone", "weekdays": ["mon"…], "start_time": "HH:MM", "duration_minutes"}`. The list adds `frozen` (`{window_id, name, reason, frozen_until}` or `null`); each item has `active`, `next_starts_at`, `next_ends_at`. |
| `GET/PUT /orgs/{id}/runtime-policy` | The six toggles (`block_privileged`, `block_host_network`, `block_host_path_mounts`, `block_docker_socket_mounts`, `block_root_user`, `require_pinned_digest`). |
| `GET/PUT /projects/{id}/runtime-policy` | PUT: overrides (`null`/omitted = inherit; turning a rule off that the org has off too is not stored). View: `overrides`, `org`, `effective`, `loosened` (rules the project turns off although the org blocks them, and that apply; setting those needs `settings:manage` at the org, recorded in `approvals: [{rule, approved_by, approved_at}]`), `unapproved` (loosening overrides without an org-level approval: the org's toggle applies). |
| `GET/PUT /projects/{id}/quota`, `GET/PUT /environments/{id}/quota` | Limits `max_resources`, `max_replicas`, `max_cpu_millicores`, `max_memory_mb`, `max_storage_mb` (`null` = unlimited; all `null` removes the quota) plus current `usage`. |
| `GET /orgs/{id}/deployment-requests` | Filters `project_id`, `environment_id`, `resource_id`, `state` (comma list), `actionable=true` (only what the caller can decide now — the approvals inbox), `limit` (≤ 200). Only requests of resources the caller can read. |
| `GET /deployment-requests/{id}` | One request with `diff`, `decisions`, `actions`. |
| `POST /deployment-requests/{id}/approve` | Body optional `{comment}`. `403` reasons `self_approval`, `approval_permission_required`, `approver_role_required`; `409` reasons `request_not_pending`, `request_expired`, `already_decided`. With enough approvals the response's `state` is `dispatched` (with `deployment_id`) or `approved` (waiting: `blocked_code` `frozen` / `deployment_in_progress`). |
| `POST /deployment-requests/{id}/reject` | `{comment}` required (`422 reason_required`). |
| `POST /deployment-requests/{id}/cancel` | Requester or `deploy:cancel`; optional `{reason}`. |

Request states: `pending`, `approved`, `dispatched`, `rejected`,
`cancelled`, `expired`, `superseded` (a newer request, or an emergency
rollback), `failed` (a control refused it at dispatch, e.g.
`source_not_allowed`) and `stale` (`error_code` `base_changed`: the
running release changed after approval; request again).

**Deploy triggers.** `POST /resources/{id}/deploy` (and redeploy/restart/
start/stop) take `{idempotency_key?, reason?, override_freeze?}`;
`POST /resources/{id}/rollback` also takes `emergency`. Outcomes:
`202` + `Deployment` (queued), or — deploy and rollback into a protected
environment — `201` + `DeploymentRequestView` with
`Location: /api/v1/deployment-requests/{id}`. Refusals: `412 frozen`
(`freeze_window`, `frozen_until`); `403` with `reason`
`source_not_allowed` (`source: {kind: repository|branch|image|fork,
value}`), `policy_violation` (`rule`) or `quota_exceeded` (`quota: {scope,
dimension, limit, used, missing_limit}`). Scale and resource
create/update/restore can also answer `403 quota_exceeded`; restart too,
and `409 resource_stopped` on a stopped resource (start it instead).
Database exposure changes answer `deployment_id` (applied with that
deployment) or, in a protected environment, `deployment_request_id` (the
change waits with the request and is applied when it is dispatched).

### Deploy controls screens (Phase 4)

Guidance for the UI (design option 01; every action in one place):

- **Environment → Settings → Deploy controls** (one tab with four
  sections, `settings:manage` to edit, read-only otherwise):
  *Protection* (switch, approvals stepper 1–10, approver role listbox fed by
  `GET /orgs/{id}/roles` filtered to roles with `deploy:approve`, request
  lifetime, "newer requests replace older ones" switch; warn when
  `approver_role_missing`); *Freeze windows* (list with a quiet status dot
  for `active`, "next: Fri 18:00 → Mon 08:00"; editor with a one-off / weekly
  segmented control, weekday toggles, time, duration, time zone combobox);
  *Allowed sources* (two token inputs: repository rules with branch globs,
  image patterns; fork PR switch); *Quota* (number inputs with
  "used / limit" meters from `usage`).
- **Project → Settings → Runtime policy** and **Settings (org) → Runtime
  policy**: six switches with one-line explanations; project rows show
  "inherits: on/off" and a reset; mark loosened rules and explain they need
  org admins.
- **Deploy buttons**: on `201` show "Waiting for approval" (link to the
  request) instead of a deployment; on `412 frozen` show the window name,
  reason and `frozen_until` in local time, with "Deploy anyway…" only for
  callers holding `deploy:override_freeze` (`GET /me/permissions`), asking
  for a reason; on `403` show `detail` (it names the rule, source or
  limit). Rollback dialog: an "Emergency rollback" checkbox with a reason
  field for holders of `deploy:emergency_rollback`.
- **Approval card** (resource Deployments tab and the project Activity
  feed; also the approvals inbox `GET /orgs/{id}/deployment-requests?
  state=pending&actionable=true`): resource and environment, requester and
  note, trigger (deploy/rollback), commit or image, origin (GitHub push/PR
  with branch and PR number), "1 of 2 approvals" with approver names, time
  left until `expires_at`, the config `diff` collapsed by default; buttons
  Approve / Reject (reject asks for a reason) only when
  `actions.can_decide`, else a plain sentence for `cannot_decide_reason`
  ("You requested this deploy"); Cancel when `actions.can_cancel`. States
  `approved` + `blocked_code` read "Approved — waiting for the freeze to
  end". **Mobile**: the inbox is a single-column list of these cards; the
  diff opens in a sheet; Approve/Reject are full-width at the bottom of the
  card (44 px targets).
- **Activity feed**: `deployment_request.*` events (create, approve,
  approved, reject, cancel, supersede, expire, wait, fail) plus
  `deployment.deploy` with `request_id` and `approvers` in its metadata.

### Routing (Phase 5): routes

All under `/api/v1`, tag `routing`. Domain reads need `resource:read`;
domain writes need `domain:manage` on the resource (environment
auto-domains: on the environment); instance settings need an instance
admin (`instance:settings`), org settings `settings:manage` at the org,
server routing `instance:servers`. Every write is audited and pushed to the
affected servers in the background (the response does not wait for the
edge).

| Route | Purpose |
|---|---|
| `GET /resources/{id}/domains` | `{domains: [DomainView], ports, compose, routing, generated_available, generated_unavailable, auto_domains, route_from_any_server, ingress_hostname}` (the last two: decision [n60](decisions.md#n60), for setup instructions) and `tailscale` `{state, addresses, dns_name}` of its server (n94): the resource's domains, the container ports a domain may target (empty for compose: any port of the chosen service), the routing state of its server (`revision`, `applied_revision`, `in_sync`, `last_error`, `front_door`, `published`, `warnings`, `public_address`), whether `POST …/domains/generate` would succeed now (an app or service on a server, with a TCP port, not compose, and a base for its org and server) and, when not, the `reason` it would give (`generated_unavailable`), and whether its environment generates names automatically. An app without domains is private (n56): other resources of its environment reach it at `<slug>:<port>` (the resource's `slug` and `spec.ports`). |
| `POST /resources/{id}/domains/generate` | Decision [n55](decisions.md#n55): gives this app or service its generated name now (`<resource>-<environment>-<project>` under the org's or instance's wildcard base, else an sslip.io-style name when turned on), whatever the environment's setting, routing the first TCP port, and clears an earlier removal. `201` + `DomainView` (audited `domain.generate` by the caller); `200` with the existing one when it already has a generated or preview name. `409` with `reason`: `no_generated_base`, `no_port`, `not_placed`, `compose`, `kind_not_routed` (databases, volumes, cron jobs), `name_taken`. |
| `POST /resources/{id}/domains` on a database | Decision [n58](decisions.md#n58): a public database (Docker mode) may have one custom domain naming its public port: only `hostname` (no wildcard; path, headers, redirects, basic auth, rate limit, allow-list are `422 database_domain`). `409` with `reason`: `database_private`, `database_domain_exists`, `database_domain_unsupported` (Kubernetes environments); the first two are checked again under the database's resource row lock when the domain is written, so concurrent requests store at most one. Kubeify orders a Let's Encrypt certificate for it and installs it in the database (see `GET /databases/{id}` `connection.tls`). |
| `POST /resources/{id}/domains` | `DomainRequest`: `hostname` (exact or `*.base`), `path_prefix` (`/`), `strip_prefix`, `target_port` (default: the first port), `component` (compose service, required for compose), `https_redirect` (default `true`), `www_redirect` (`none`, `www_to_apex` on the apex, `apex_to_www` on the www name), `request_headers`/`response_headers` (`{name: value}`, empty value removes), `ip_allowlist` (IPs/CIDRs), `rate_limit` (`{average, burst}` or `null`), `basic_auth: [{username, password?}]` (replaces the list; omit a stored user's password to keep it), `upstream_scheme` (`http` default, `https`) and `upstream_insecure_skip_verify` (only with `https`: `422 requires_https`; Kubernetes environments `422 unsupported_in_kubernetes`; n62), `middlewares` (optional ordered list of the org's middleware IDs, replaces the list; omit to keep it; n61). `201` + `DomainView` (with `upstream_scheme`, `upstream_insecure_skip_verify` and `middlewares: [{id, name, kind}]`); `409` name/path taken (also by another org's domain, a www alias, the panel domain or the public base URL's host), a wildcard covering another org's name (or the panel domain, the public base URL's host or the instance's wildcard base), a name under another org's wildcard or wildcard base, a name directly under the instance's wildcard base, or a wildcard base itself (the instance's or another org's); header values may not contain `{`, `}` or backticks (`header_value_invalid`); `422` per-field codes (`domain_reserved`, `path_prefix_invalid`, `port_not_exposed`, `header_forbidden`, `header_value_invalid`, `cidr_invalid`, `rate_limit_invalid`, `www_redirect_invalid`, `username_invalid`, `password_length`, …; nested fields like `ip_allowlist/2`, `basic_auth/0/password`). |
| `GET/PUT/DELETE /domains/{id}` | One domain; PUT replaces it (same body as POST); a `generated` or `preview` domain keeps its host name (`422 generated_hostname` on `hostname`; its other options change). DELETE `204`; deleting a `generated` or `preview` name opts the resource out of automatic names until one is generated on request (n55). Views never contain password hashes (`basic_auth_users` only); `url` is the domain's URL, `www_alias` the name that redirects to it, `kind` `custom`/`generated`/`preview`. |
| `GET /domains/{id}/dns` | DNS hint (for a name whose record Kubeify manages at Cloudflare, n78, the managed record: `ok`, or `proxied`; no lookup): `{hostname, resolved, expected, status, message}` with `status` `ok` / `proxied` (only Cloudflare edge addresses, which hide the origin) / `mismatch` / `unresolved` / `unknown`. A hint only; nothing blocks on it. Wildcards are probed with `kubeify-dns-check.<base>`. With route from any server (n60), `ok` means it resolves to any forwarding Kubeify server (`expected` lists them) or to the ingress host name's addresses (a CNAME to it); `proxied` messages name the ingress host name as the target. |
| `GET/POST /orgs/{id}/middlewares` | Decision [n61](decisions.md#n61): the org's named middlewares `{middlewares: [MiddlewareView]}` (`id`, `name`, `kind`, typed `config`, `description`, `domains` = how many use it) [`org:read`]; POST `MiddlewareRequest` `{name, config, description?, basic_auth?}` [`domain:manage` at the org], `201`. `config` is tagged by `type`: `forward_auth` `{address, auth_response_headers, auth_request_headers}` (address: an `https://` URL with a public host name or address, no query or credentials: `422 forward_auth_address_invalid`; the service always gets the `X-Forwarded-*` headers the edge set, and `trust_forward_header` is accepted but ignored, stored as `true`), `basic_auth` (users in `basic_auth: [{username, password?}]`; hashed and sealed, views list names only), `ip_allow_list` `{source_range}`, `headers` `{request, response}`, `rate_limit` `{average, burst}`, `redirect_regex` `{regex, replacement, permanent}` (`regex_invalid`, `replacement_invalid`). Unknown types and fields are refused (`422`); `409 name_taken`; `409 too_many` past 200 per org. Audited `middleware.create`. |
| `GET/PUT/DELETE /middlewares/{id}` | One middleware with `used_by: [{domain_id, hostname, path_prefix, resource_id}]` (domains in the trash are not listed or counted); PUT replaces it (its type is fixed: `422 kind_immutable`; a basic-auth user without a password keeps it) and re-pushes the servers whose domains use it; DELETE `204`, or `409 middleware_in_use` while a domain outside the trash uses it (domains in the trash lose it and come back without it; the audit entry lists them as `detached_from_trash`). Audited `middleware.update` / `middleware.delete`. Non-members get `404`. |
| `GET/PUT/POST /domains/{id}/middlewares`, `DELETE /domains/{id}/middlewares/{middleware_id}` | A domain's ordered middlewares `[{id, name, kind}]`. PUT `{middlewares: [id…]}` replaces the list; POST `{middleware_id, position?}` attaches one (default last; attaching one already there moves it); DELETE detaches one. At most 10, no duplicates, only the domain's org's (`422 not_found` / `duplicate` / `too_many`), none on a database's domain. [`domain:manage` on the resource]; audited `domain.middlewares.update` (a request that changes nothing is not). They run after the domain's own allowlist, rate limit and basic auth, on the server that runs the app. |
| `POST /resources/{id}/domains/dns-check` | Same for a name not saved yet (`{hostname, access?}`; `access: "tailscale"` compares with the server's tailnet addresses; omitted: public, or Tailscale only when the project is). |
| `GET/PUT /instance/routing` | `panel_domain`, `panel_domain_pending`, `bootstrap_disabled`, `preview_base_domain`, `sslip_enabled`, `sslip_suffix`, `route_from_any_server` (n60, default `true`: every server's edge forwards every domain to its server over the mesh) `ingress_hostname` (the name app domains CNAME to; instructions and DNS hints only, `""` clears) and `behind_cloudflare` (n77, default `false`: edges trust `X-Forwarded-For` from Cloudflare's ranges and allowlists, rate limits and apps see the visitor; the panel reads `CF-Connecting-IP` from them; servers in `auto` admit only Cloudflare on 80/443 when every name they answer is proxied; changing it recreates every edge once). PUT: omitted fields unchanged, `""` clears a name (clearing the panel domain re-enables the bootstrap port). `bootstrap_disabled: true` needs `confirm` (the panel domain) and a passing panel check, else `422` / `412 precondition_failed`. While the bootstrap port is closed a new `panel_domain` must pass the same check: otherwise it is saved as `panel_domain_pending` (routed and certified next to the current name) and the PUT answers `412`; sending it again switches once it passes, sending the current name cancels it. `409` when an org routes the new panel domain, covers it with a wildcard or holds it under (or as) its wildcard base, or when an org owns the new `preview_base_domain`, has `*.<base>` or uses it as its base. The view carries `warnings`: after a new wildcard base, the custom names orgs already use one label under it (they keep working; generated names avoid them). |
| `GET/PUT /orgs/{id}/routing` | `{preview_base_domain}`: the org's wildcard base for generated names (`null`: the instance's). `409` when names under the base are used by another org or the instance, or the base (its apex or wildcard) is the instance's base, under it, another org's, or covers the panel domain or the public base URL's host (allowed while the instance has a single org, n63). |
| `POST /instance/routing/panel-check` | `{panel_domain, dns, certificate, https_ok, instance_ok, ready, message}`: DNS hint against the control-plane hosts, the certificate state (`valid` counts only when delivered to every control-plane Traefik) and `GET https://<panel>[:<deploy.edge_websecure_port>]/api/v1/ready?probe=<nonce>` from the control plane; `instance_ok` when the answer carries the probe's answer only this installation stores (another server reached through the name fails it). `ready` needs the certificate, HTTPS and `instance_ok`. With `instance_ok`, a `mismatch` DNS result becomes `proxied`: a proxy in front of the control plane, confirmed. |
| `GET/PUT /environments/{id}/routing` | `{auto_domains, base_available}`: with `auto_domains`, every app with a TCP port gets a generated name within seconds of being placed (services only on request; not resources whose generated name was removed). Off for every new environment, whatever base the org has: apps are private until someone generates or adds a domain (n56). Turning it off keeps existing names. `base_available` (read-only, readable by anyone who can read the environment): the org has a wildcard base (its own or the instance's) or sslip.io-style names are on. |
| `GET/PUT /servers/{id}/routing` | The server's routing state (as in the domain list); PUT `{public_address}` overrides the address used for DNS hints and sslip.io-style names (`null`: detected). |
| `GET/PUT /servers/{id}/origin` | Decision [n77](decisions.md#n77) [`instance:servers`]: `{server_id, server_name, cloudflare_only, trusts_cloudflare, cloudflare_only_active, blockers, on_refused, exposures, in_sync}`. `cloudflare_only`: `auto` (default; active when the instance is behind Cloudflare, every name the server's edge answers — its domains, the names it forwards, the panel's — is proxied, and its agent applies it), `on`, `off`. `blockers` say why it is not active, `exposures` what reveals the server's address; both are `[{kind, subject, message}]` (kinds: `unproxied_name`, `sslip_name`, `raw_port`, `database_domain`, `web_ports_open`, `join_endpoint`, `firewall_unmanaged`, `not_behind_cloudflare`, `turned_off`, `no_names`, `kubernetes_node`, `agent_too_old`, `no_ranges`, `edge_unknown`, `installer_host` — the installer's `--host` name on a control-plane host while Cloudflare does not proxy it; it blocks `auto` only when the public base URL is on 443/80, otherwise it serves only the dashboard port and the join endpoint). PUT `{cloudflare_only}` (audited `server.origin.update`, pushed to the server); `409` with `reason` `join_endpoint` (a control-plane host whose installer Traefik owns 443: the join endpoint and mesh relay share it; re-run `kubeify install --join-port 0` or another join port), `edge_unknown` (not reported yet) or `kubernetes_node` for `on`. |
| `GET /instance/origin` | [`instance:settings` and `instance:servers`] `{behind_cloudflare, setting_behind_cloudflare, managed_proxied, cloudflare_ranges, ranges_source, exposures, servers: [ServerOriginView]}` (`behind_cloudflare`: the switch, or a record Kubeify manages is proxied, n78): instance exposures are `panel_unproxied`, `ingress_unproxied`, `sslip_enabled`; `ranges_source` is `fetched` (Cloudflare's `/ips`, refreshed daily, see `GET /instance/cloudflare/ip-ranges`) or `built_in` (Kubeify's list, until a fetch succeeded). |

### Domains and projects behind Tailscale (n94)

Decision [n94](decisions.md#n94). A domain is reached by everyone or only by
devices on the tailnet of the server that runs the app.

**Domain writes** take `access`: `"public"` (default) or `"tailscale"`.
Omitted on `PUT`, it stays as it is. Every path of one host name has the same
access: a `PUT` that changes it on one path changes the others the caller may
manage (each audited as `domain.update` with `changed_with`), else it is
refused.

**`DomainView`** adds:

- `access`: the stored choice.
- `effective_access`: `tailscale` as well when the project is Tailscale only.
- `access_source`: `domain` or `project`, whose choice `effective_access` is.
- `access_problem`: `null`, or `{code, message}` when it is Tailscale only and
  something is wrong. `not_applied`: a server that answered the name on the
  internet has not confirmed yet that it stopped (it is offline, or the change
  failed there), so **the name may still be public**; also for the first
  seconds after a change. It comes before every other code. With those nobody
  can reach the name now: `tailscale_not_installed`, `tailscale_logged_out`,
  `tailscale_too_old`, `tailscale_conflict`, `agent_too_old`,
  `server_unknown` (not placed on a server yet, or the server has not
  reported).

`GET /resources/{id}/domains` has `tailscale: {state, addresses, dns_name,
message}` of the resource's server; `GET /servers` and `GET /servers/{id}` have
`tailscale: {state, version, addresses, dns_name, message}`. `state`:
`not_installed`, `logged_out`, `too_old`, `conflict`, `ready`, `unknown`.
`ResourceExposure.kind` is `tailscale-domain` (same shape as `public-domain`)
when a resource has Tailscale-only domains and nothing public; its
`domain.may_be_public` says that the shown one is `not_applied`. The DNS check
of such a domain expects the tailnet addresses.

Refusals of a domain write, `422` with the code in `errors`:

| `field` | `code` | When |
|---|---|---|
| `access` | `tailscale_kubernetes` | The app runs on Kubernetes. |
| `access` | `tailscale_database` | A public database's domain. |
| `access` | `tailscale_customer_domains` | Customer domains (n79) reach the app through it. |
| `access` | `tailscale_instant_address` | A generated sslip.io-style name. |
| `access` | `tailscale_mixed_access` | Another path of the host name has the other access. |
| `access` | `tailscale_split_servers` | Another path of the host name runs on another server. |
| `cloudflare_proxy` | `tailscale_only` | Cloudflare's proxy is on, in the request or stored. |

`409 reason: tailscale_needs_upgrade`: a main server (offline ones included) or
a recent control-plane instance is on another release, or the control plane is
being updated or rolled back. A main server declared gone does not count. `POST …/domains/generate` answers `409 reason:
tailscale_instant_address` in a Tailscale-only project without a wildcard
base. Ordering a certificate for such a name with `challenge: "http-01"` is
`422 tailscale_needs_dns01`.

**`PATCH /projects/{id}` `{tailscale_only}`** (`project:update` and
`domain:manage`; in every `ProjectView`). Turning it on is refused with `409`
(`code: conflict`) and extension members of the problem document:

```json
{
  "code": "conflict",
  "reason": "project_has_public_access",
  "blockers": [
    { "resource_id": "0193…", "resource_name": "api", "kind": "port",
      "detail": "It publishes port 8080/tcp on the server." }
  ]
}
```

`kind`: `port`, `host_network`, `database`, `customer_domain`, `kubernetes`.
A resource whose settings are fine but whose running release still publishes
something is listed until it is deployed again; one being stopped, deleted or
closed until its server has done it (`detail` says which). `reason:
project_shared_names` (with `hostnames`) in either direction: another project
has other paths of the same host name.

While it is on, whatever would open the project is `409 reason:
project_tailscale_only` with the same `kind`: creating or updating a resource
that publishes a port or uses the host network (inline compose files
included), deploying, starting or rolling back to such a configuration,
making a database public, customer domains, restoring a resource or an
environment. A deployment whose compose file came from the repository fails
with the error code `project_tailscale_only`.

### Domains screens (Phase 5)

Guidance for the UI (design option 01; every action in one place):

- **Resource → Domains** (`domain:manage` to change, read-only otherwise):
  one table — domain (linked URL, a quiet second line summarising the
  options: "HTTPS only · www.example.com redirects here · basic auth (2)"),
  target port (`service:port` for compose), certificate status (the
  certificate side's `<CertStatus>`), DNS ("Check" → a status dot with the
  hint), row menu Edit… / Remove…. A quiet "Edge up to date" / "Applying"
  status beside the Add button; a danger notice with `last_error` when the
  edge did not apply the latest routing. The add/edit dialog holds every
  option: host name with a "Check DNS" button, path prefix + "Remove the
  prefix", container port (select from `ports`, a number input for
  compose), compose service, HTTPS redirect switch, www redirect select,
  basic-auth users (rows; stored passwords show "Unchanged"), allowed
  addresses (textarea), rate limit (switch + two numbers), request and
  response headers (`Name: value` lines). Field errors land on their field
  (nested ones with their entry number).
- **Settings → Domains** (instance admins): *Panel domain* (field, Save,
  "Check panel domain" → DNS / certificate / HTTPS rows; "Disable bootstrap
  port" stays disabled until the check passes and then asks for the typed
  panel domain; "Enable bootstrap port" when closed); *Generated names*
  (wildcard base, the sslip.io switch with its privacy note).
- **Resource → Domains, no domains yet**: with `generated_available`, the
  primary is "Generate a domain" (`POST …/domains/generate`, synchronous;
  the name then shows in the panel header meta) and "Add domain" is
  secondary; without it, "Add domain" is the primary and a note says that
  generated names need a wildcard base set by an instance admin.
- **Environment → Settings → Domains**: the generated-domains switch.
- **Server → Settings → Domains and edge router** (instance admins): the
  edge's state (revision, published ports, front door) and the public
  address override.
- **Cloudflare origin protection** (n77, instance admins): *Settings →
  Domains* has the "Behind Cloudflare" switch and the instance's origin
  exposure list; *Server → Settings → Domains and edge router* has the
  Cloudflare-only firewall (Auto / On / Off; On disabled with the
  `on_refused` message), whether it is active and why not, and the
  server's exposure list.

### Certificates (Phase 5): routes

Tag `certificates`. Org objects: read with `org:read`; certificates change
with `domain:manage` at the org, DNS providers with `provider:manage`.
Instance-owned objects and the ACME settings need instance admin
(`instance:settings`). Objects of another org answer `404`. Private keys,
provider credentials and the EAB key are write-only: no response contains
them.

| Method and path | What |
|---|---|
| `GET`/`PUT /instance/acme` | ACME settings: `directory_url` (https), `contact_email`, `eab_kid`, `eab_hmac_key` (base64url; omitted keeps, `""` clears), `key_type` (`ecdsa_p256` default, `ecdsa_p384`, `rsa2048`, `rsa3072`, `rsa4096`), `renew_before_days` (1–60, default 30), `auto_issue` (default true). The view adds `saved`, `eab_hmac_key_set`, `account_url` and `presets` (Let's Encrypt, its staging, ZeroSSL). |
| `GET`/`POST /orgs/{org}/certificates`, `GET`/`POST /instance/certificates` | List; order an ACME certificate: `domains` (1–100, `*.` allowed), `challenge` (`http-01` default, `dns-01`; wildcards always DNS-01 → `422 wildcard_needs_dns01` if `http-01` is asked), `dns_provider_id`, `key_type`, `name`. `201` with `{certificate, warnings}`; issuance runs in the background. An org's order answers `409` for a name another organization routes or one of the instance's names (panel domain, public address, wildcard bases and names under them the org does not route itself; names nobody routes are allowed, decisions [n41](decisions.md#n41) (8) and [n45](decisions.md#n45)); every later order of that certificate checks its names again and fails the same way. |
| `POST /orgs/{org}/certificates/upload`, `POST /instance/certificates/upload` | Upload `{name, chain_pem, key_pem, domains}`; `422` codes on the field: `certificate_invalid` (`chain_pem`), `key_invalid`/`key_mismatch` (`key_pem`), `certificate_not_valid_now`, `domain_not_covered` (`domains`). Expiring within 30 days is accepted with a warning. |
| `GET`/`PATCH`/`DELETE /certificates/{id}` | Detail (adds `chain_pem`); rename or reassign an uploaded certificate's names; delete with `{"confirm": "<name>"}`. |
| `POST /certificates/{id}/renew` | Renew now / retry now (ACME). `202`; `409` for uploads or while an order runs; `429 rate_limited` within a minute of the last change or request (failed first orders included), or after three requests in 24 hours. A new order (first issuance, or forced) also takes a token from the organization's order budget (`certs.org_orders_*`); without one it waits and the status `reason` says so. |
| `POST /instance/acme/account/forget` | Instance admins: `{"confirm": "<directory host>"}` forgets the ACME account at the directory in force; the next order registers a new one (new key). `200` with the ACME settings view; `409` when none is registered; `422` wrong confirmation. Audited `acme_account.forget`. |
| `GET /orgs/{org}/certificates/status?hostnames=a,b`, `GET /instance/certificates/status?hostnames=…` | Per name: `state` (`valid`, `expiring`, `issuing`, `failed`, `pending`, `none`), `certificate` (`id`, `name`, `source`, `issuer`, `not_after`, `instance`), `reason` (also on `pending` when an order waits: "no HTTP-01 challenge path from server …", the organization's order budget), `next_attempt_at`, `deliveries` (`server_id`, `target`, `applied`, `error`). |
| `GET /dns-providers/kinds` | Provider kinds and their fields (`config` or write-only `credentials`). `cloudflare` is still listed: adding one creates a Cloudflare connection. |
| `GET`/`POST /orgs/{org}/dns-providers`, `GET`/`POST /instance/dns-providers` | List; add `{name, kind, zones, config, credentials}` (`409` for a duplicate name; `422 provider_invalid`, `address_not_allowed` for an org's RFC 2136 server on a refused address). Views carry `credentials_set` (field names only) and the last test result. **Since n76** the list also holds the owner's Cloudflare connections as `kind: "cloudflare"` entries with `cloudflare_connection_id` set (= `id`), `zones` the zones the token sees and `last_test_*` from the connection's check. Adding `kind: "cloudflare"` creates a connection (the token is verified: `422 token_refused` when Cloudflare refuses it; `zones` are used only while Cloudflare has listed none). |
| `GET`/`PATCH`/`DELETE /dns-providers/{id}` | Detail; change (`credentials` replaced only when given); delete with `{"confirm": "<name>"}`. On a `cloudflare` entry these act on the connection: `PATCH` changes `name` and `credentials.api_token` (verified) and ignores `zones`/`config`. |
| `POST /dns-providers/{id}/test` | Checks the credentials (Route 53 lists zones; RFC 2136 adds and removes a `_kubeify-test` TXT record in the first zone; a `cloudflare` entry runs the connection's check) → `{ok, message}`, also stored on the provider. |

Unauthenticated, outside `/api`: `GET /.well-known/acme-challenge/{token}`
(the HTTP-01 responder; `text/plain` key authorization or `404`).

A certificate's `dns_provider_id` names a DNS provider or a Cloudflare
connection (one ID space: a connection migrated from a Cloudflare DNS
provider keeps its ID). Without one, DNS-01 picks by zone among the owner's
DNS providers and connections (a connection's zones are the zones its token
sees).

### Cloudflare (n76): routes

Tag `cloudflare`. A connection holds one Cloudflare API token, owned by an
org (`provider:manage`) or the instance (instance admins). The token is
write-only: verified when given, sealed with the owner's data key, never
returned. Every change is audited (`cloudflare_connection.create`,
`.update`, `.delete`, `.check`; system entries `.failing`,
`.token_expiring`).

| Method and path | What |
|---|---|
| `GET /cloudflare/token-template` | Any signed-in user: `{user_token_url, account_token_url, permissions: [{label, capabilities, prefilled}]}`. The URLs open Cloudflare's "create API token" form with Zone Read, DNS Edit, SSL and Certificates Edit, Zone Settings Edit and Config Rules Edit filled in (Cloudflare's template parameters; Config Rules is the undocumented key `config_settings`). `prefilled: false` would mark a permission to add by hand; none is today. |
| `GET`/`POST /orgs/{org}/cloudflare-connections`, `GET`/`POST /instance/cloudflare-connections` | List; connect `{api_token, name?, account_id?, manage_dns?}` (`manage_dns` default `true`, n78). The token is checked before anything is stored: `422 token_refused` (field `api_token`) when Cloudflare refuses it, `409` when the same token (Cloudflare's token ID) is already connected for this owner or the name is taken. `name` defaults to the token's account name when it sees exactly one, else `Cloudflare`. `account_id` helps verify an account-owned token Kubeify cannot place through `/accounts`. When Cloudflare cannot be reached the connection is stored with status `error` and checked again later. `201` with the view. The list is `{items, org_names_unmanaged}`: `org_names_unmanaged` `[{org_id, org_name, hostnames (≤ 20), count, message}]` names organizations' domains in zones only instance connections hold while the instance has several organizations — Kubeify no longer manages them through the instance connection (it does while the instance has one org, n78), so that org should connect its own token (instance list: every org; an org's list: its own). |
| `GET`/`PATCH`/`DELETE /cloudflare-connections/{id}` | Detail; `PATCH {name?, api_token?, account_id?, manage_dns?}` (a new token is verified like on connect; turning `manage_dns` off keeps the records Kubeify made, it stops changing them and only watches whether Cloudflare proxies them: `released`); delete with `{"confirm": "<name>", "leave_at_cloudflare"?: false}` (certificates that named it fall back to the choice by zone): `409` while Kubeify still keeps objects at Cloudflare through it, one list of all of them in the detail and in `left_at_cloudflare` (DNS records, SSL rules, origin-pull client certificates, Origin CA certificates, a zone's customer domains setup — moved to another connection the zone's customer domains use when there is one — SSL Full rules for customer domains, custom hostnames with whether their removal is stuck and why): `reason: customer_domains_remain` while custom hostnames are still being removed (Cloudflare bills them and Kubeify's rows are their only record; never left then, a failing token is fixed by updating it), `reason: customer_domains_stuck` when custom hostnames whose removal can no longer succeed (the token refused, the zone gone, or failing for more than a day) are among them, `reason: cloudflare_objects` otherwise; for the last two `leave_at_cloudflare` disconnects anyway and leaves all of it there as it is (the audit entry lists every object with its Cloudflare ID). Members of another org get `404`. |
| `POST /cloudflare-connections/{id}/check` | Checks now; returns the view. Probing stops after ~15 s (the panel answers within 30 s); zones left show `unknown` ("not checked yet") and a background check finishes them. |
| `GET /instance/cloudflare/ip-ranges` | Instance admins: Cloudflare's edge ranges in force: `{source: "fetched" \| "built_in", ipv4, ipv6, fetched_at, last_attempt_at, last_error}`. |

The view (`CloudflareConnectionView`): `status` — `unchecked` (migrated,
not checked yet), `ok` (every capability except customer domains on every
zone), `limited` (the token works; something is missing, `status_message`
says what when it is not per zone), `failed` (Cloudflare refuses the token:
invalid, disabled or expired), `error` (the check could not complete) —;
`token_kind` (`user`/`account`), `token_status`, `token_expires_at`;
`accounts` `[{id, name}]`; `zones` `[{id, name, status, paused?, account_id,
account_name, plan, capabilities: {<capability>: {grant, detail}}}]` (`paused`
left out when not read yet) with
`grant` `granted` / `denied` / `unavailable` (the zone does not offer it,
e.g. Cloudflare for SaaS off) / `unknown`; `capabilities` — one summary per
capability (`dns_records`, `ssl_certificates`, `config_rules`,
`zone_settings`, `custom_hostnames`) with `label`, `permission` (as
Cloudflare's form names it), `unlocks`, `status` (`granted`, `partial`,
`denied`, `unavailable`, `unknown`), `granted_zones` and `missing_zones`;
`migrated_from_dns_provider`; `manage_dns` (n78: Kubeify manages DNS
records in its zones; `false` for connections migrated from or created
through the DNS provider API until turned on); `last_check_at`,
`last_ok_at`.

### Managed DNS records (n78): routes

| Method and path | What |
|---|---|
| `GET /orgs/{org}/cloudflare/dns` | `provider:manage`: `{names: [CloudflareDnsName], zones: [CloudflareZoneState], fallback_reviews: [CloudflareFallbackReview]}` of the org's names and connections. `fallback_reviews`: `[{connection_id, zone_id, zone_name, fallback_origin}]`, customer domains fallback origins kept for review — no app uses the zone any more, and the setting names Kubeify's record without Cloudflare's answer proving Kubeify set it (someone may have set the same one since); Kubeify never removes them by itself. |
| `GET`/`PUT /instance/cloudflare/dns` | Instance admins: `{panel, ingress, base, names, zones, fallback_reviews}`; `panel`, `ingress`, `base` are `auto` / `on` / `off` (the proxy of the panel domain, the ingress host name and the generated names' wildcard record; `ingress` under `auto` is DNS only). PUT changes the given ones (audited `instance.cloudflare_dns.update`). |
| `POST /instance/cloudflare/dns/take-over` | Instance admins, `{hostname, record_ids}`: lets Kubeify rewrite the records it did not create at an instance name in `conflict` — exactly `record_ids` (required: the `conflicts[].id` shown), once: records found at the name later are a conflict again (audited `instance.cloudflare_dns.take_over`); `404` for an unknown name, `409` when it is not in conflict, or `409 reason: records_changed` when `record_ids` are not exactly the records the conflict lists now (checked in the same statement that approves them; review them again). Returns the instance view. |
| `POST /domains/{id}/cloudflare/take-over` | `domain:manage`, `{hostname, record_ids}` (the domain's name or its www alias): the same for a domain's name (audited `domain.cloudflare.take_over`). Returns the domain. |
| `GET /cloudflare-connections/{id}/conflicts` | The connection's managers: `{names, adopted}` — the `CloudflareDnsName`s in `conflict` through it (what a bulk take-over would take), and the names whose DNS-only records Kubeify adopted and keeps DNS only (`adopted_dns_only`). |
| `POST /cloudflare-connections/{id}/take-over` | The connection's managers, `{zone, names: [{hostname, record_ids}]}`: takes over exactly the records shown for each of those names (as for one name), all or nothing (`409` when one is no longer in conflict or its records changed: nothing is approved); audited `cloudflare.dns.take_over_zone` with the names and records. Returns `{names, adopted}` as above. |
| `POST /cloudflare-connections/{id}/proxy-adopted` | The connection's managers, `{hostnames}`: names whose DNS-only records Kubeify adopted follow the automatic proxy from now on (they turn proxied once ready; audited `cloudflare.dns.proxy_adopted`). Returns `{names, adopted}`. |
| `POST /cloudflare-connections/{id}/zones/{zone_id}/ssl-strict` | The connection's managers, `{confirm: "<zone name>"}`: sets the zone's own SSL mode to Full (strict) — the fix for names `blocked` because the token cannot write Configuration Rules; it applies to every site in the zone. Needs the token's Zone Settings Edit (`409` otherwise, or when Cloudflare refuses); `422` when the confirmation does not match. Audited `cloudflare.zone.ssl_strict` (before and after). Returns `{zone, ssl_mode}`. |
| `POST /domains/{id}/cloudflare/wildcard-rule` | `domain:manage`, `{hostname, names}`: an explicit wildcard route's SSL Full (strict) rule (Cloudflare's wildcard operator matches every depth) is applied although `names` — exactly the `wildcard_overlap` shown — live under its base without being Kubeify's (`409 reason: records_changed` otherwise). Before the rule is first applied, names found there later need approval again; once it is live, Kubeify keeps it and only lists new names and notifies (`cloudflare.policy_conflict`). Audited `domain.cloudflare.wildcard_rule`. Returns the domain. |
| `POST /domains/{id}/cloudflare/origin-pull-take-over` | `domain:manage`, `{hostname, certificate_id}`: the name has someone else's per-hostname origin-pull association (`trust_conflict`; its servers require no client certificate meanwhile); Kubeify replaces exactly the association with `certificate_id` — the `foreign_origin_pull_certificate` shown — by its own (`409 reason: records_changed` when it is not that one any more; one-shot: one that changed before Kubeify gets to it is left and needs approval again). Audited `domain.cloudflare.origin_pull_take_over`. Returns the domain. |
| `POST /cloudflare-connections/{id}/zones/{zone_id}/fallback-origin` | The connection's managers, `{decision: "ours" \| "not_ours", fallback_origin}` for a fallback origin listed in `fallback_reviews` (the `fallback_origin` shown). `ours`: removed at Cloudflare while it still names that record, then Kubeify removes the record (audited `cloudflare.fallback_origin.remove`). `not_ours`: the setting and the record stay at Cloudflare and Kubeify forgets both (audited `cloudflare.fallback_origin.forget`, `left_at_cloudflare: true`). `204`; `409` when it is not (or no longer) kept for review, changed since it was shown, Cloudflare refused or cannot be read, or (`reason: operation_running`) a DNS pass is running; `422` for another decision. |
| `POST /instance/cloudflare/reset-ownership` | Instance admins, `{confirm: "reset cloudflare ownership"}`: for a database **cloned** from another installation — a new installation marker, and every stored Cloudflare ID forgotten (managed names, zones' rules and origin-pull certificates, Origin CA IDs, custom hostnames, fallback origins, `ssl: full` rule records), so nothing the original created is changed or deleted from here. Customer domains with a Cloudflare ID (or a create that may have reached Cloudflare) become conflicts their owner resolves (`POST /custom-hostnames/{id}/conflict`, the forgotten ID shown as `conflict.cloudflare_id`); ones being removed are dropped. Fenced against the Cloudflare writers: it waits up to 20 s for a running DNS or customer domains pass (and for the API requests that write to Cloudflare for customer domains: the setup check, creates, "Check now", "This is ours"), and none starts until it committed. `409 reason: operation_running` (nothing changed) while a pass is still running then, or a customer domain operation is talking to Cloudflare. Not for a restore of the same installation. Audited `instance.cloudflare.reset_ownership`; returns the counts `{names, zones, certificates, custom_hostnames, custom_hostnames_dropped, full_rules}`. Also `kubeify-server admin reset-cloudflare-ownership --yes`. |

`CloudflareDnsName`: `{hostname, kind, domain_id, zone, connection_id,
state, detail, proxied, proxied_live, certificate, ssl_strict_rule,
authenticated_origin_pulls, origin_pull_certificate, warning, records,
conflicts, synced_at, adopted_dns_only, wildcard_overlap,
wildcard_approved}`. `kind`: `domain`, `alias`, `database`, `base`,
`ingress`, `panel`, `panel_pending`, `fallback`. `state`: `pending`, `ok`,
`waiting` (an ordering step first — Kubeify's SSL rule, a certificate on
the servers, or the edges dropping the client-certificate check; `detail`
says which; a name meant to be proxied has no record at all until then),
`blocked` (meant to be proxied and only the owner can unblock it: the
zone is not active at Cloudflare yet, Cloudflare cannot be made to check
the origin's certificate — no Config Rules permission and a zone not in
Full (strict) — or an explicit wildcard's rule waits for *Apply anyway*;
`detail` names the fix; nothing is published DNS only instead),
`conflict` (A/AAAA/CNAME records Kubeify did not create: `conflicts`;
`proxied_live` is what Cloudflare does with the name anyway),
`missing_permission` (`detail` names the token permission), `error`,
`released` (Kubeify no longer has write authority — the connection stopped
managing DNS, is gone, or another owner's connection must manage it — and
only watches whether Cloudflare still proxies the name, keeping its
certificate in use). `proxied` is what Kubeify wants, `proxied_live` what
Cloudflare does now. `certificate`: `origin_ca` or `acme`.
`origin_pull_certificate`: `own` (the servers accept only Kubeify's own
client certificate for the name), `shared` (Cloudflare's shared one is
accepted — Kubeify's own is not possible there, someone else's
association is on the name, or the name carries customer domains;
`warning` says what that means for IP allowlists and rate limits),
`none` (also while Kubeify cannot read the name's association at all: the
`warning` then starts "Origin pull unverified" and names the missing
permission, SSL and Certificates Read or Edit; and while a token with
Read only has not read it within the last hour — Kubeify reads 50 per pass
in turns —: "Origin pull not verified yet"). `proxied_live` follows Cloudflare's semantics: one proxied record
proxies the name, and only in an active zone. `adopted_dns_only`:
Kubeify adopted DNS-only records there and keeps them so under `auto`.
`wildcard_overlap` / `wildcard_approved`: for an explicit wildcard route,
the names under its base with records Kubeify does not own (by the
records at Cloudflare, not by Kubeify's rows; per connection: a name of
this installation held through another connection counts), and the ones
accepted.
`trust_conflict` (text) and `foreign_origin_pull_certificate` (its ID):
someone else's per-hostname origin-pull certificate is associated with
the name, so its servers require no client certificate for it until that
association is removed in Cloudflare or taken over (`POST
…/cloudflare/origin-pull-take-over`). A `blocked` name's `detail` can
also say `zone paused` (Cloudflare paused for the zone: its records are
served DNS only). A proxied name whose records need rewriting waits
(`waiting`, records unchanged) until the zone reads as active again; a
fallback origin record whose connection may no longer provision it is
`blocked` when it is gone (not created again).
Records are `[{id, type, content, proxied}]`.
`CloudflareZoneState` (per zone and connection): `{zone, connection_id,
authenticated_origin_pulls (global AOP: on, off, denied, error, unknown),
origin_pull_certificate (own, shared, none),
authenticated_origin_pulls_detail, ssl_mode, ssl_rules (none, ok,
missing_permission, error), ssl_rules_detail, ssl_rule_hosts,
ssl_rules_verified_at (Kubeify's rules last read back in place and last
among the rules setting the SSL mode), ssl_overrides (other rules set the
SSL mode: some, none, unknown before the first read, unreadable when the
token can read no Configuration Rules; the zone's own Full (strict) counts
only with `none` read within 15 minutes), zone_status (as last read: active,
pending, paused, …), strict_blocked (names wait for a way to Full
(strict)), zone_id}`.

A domain (`DomainView`) carries `cloudflare_proxy` (`auto` / `on` /
`off`; settable on create and update, omitted keeps it, `on` refused for
a database's domain) and `cloudflare` (the managed names of the domain and
its www alias). `GET /instance/origin` adds `setting_behind_cloudflare`
(the switch) and `managed_proxied` (a managed record is proxied);
`behind_cloudflare` is now either. Certificates may have `source:
"origin_ca"` (Cloudflare Origin CA, issued and renewed automatically;
`POST /certificates/{id}/renew` reissues it). Deleting an Origin CA
certificate during issuance returns `409`. Otherwise deletion returns
`204` and queues revocation. After renewal or deletion the old serial
stays in the cleanup list until the affected agents have acknowledged
a later revision and Cloudflare has confirmed revocation. A removed
server no longer delays cleanup.

Notifications (group `cloudflare`): `cloudflare.connection_failing` once
when a check finds the token refused (again only after it worked in
between), `cloudflare.token_expiring` once per expiry date when the token
expires within 14 days, `cloudflare.ssl_strict_blocked` once per zone
when names meant to be proxied wait because the token cannot write
Configuration Rules and the zone is not Full (strict) (the detail gives
both fixes; again only after it was resolved in between),
`cloudflare.zone_not_active` once per zone when names meant to be proxied
wait for the zone to become active at Cloudflare, or when the zone is
paused (its proxied names are then `blocked` and no longer count as
protected), `cloudflare.policy_conflict` once per name when a name
Cloudflare proxies with Kubeify's SSL rule or origin-pull certificate
gets a conflict (records Kubeify did not create, new names under its
wildcard, or someone else's origin-pull certificate): Kubeify keeps what
it set up and says how to resolve it. `cloudflare.ssl_strict_blocked`
also covers a zone in Full (strict) whose rules the token cannot read.

### Cloudflare screens (n76)

- **Settings → Cloudflare** (`/settings/cloudflare`, `provider:manage`) and
  **Settings → Instance → Cloudflare** (`/settings/instance/cloudflare`):
  an empty state with *Connect Cloudflare*; the dialog's step 1 is *Create
  token in Cloudflare* (opens the pre-filled form in a new tab; a link for
  an account-owned token) with the permission list (any to add by hand
  marked; none today); step 2 the token (password field), an optional name and, behind
  a link, the account ID. Each connection is a section: status, last check,
  token owner and expiry, accounts and zone count; a table of capabilities
  (what each unlocks, allowed on all / some / no zones, the permission to
  add); a zones table with a dot per capability. *Check now*, and a menu
  with Replace token / Rename / Disconnect (typed name). A migrated
  connection says so; a failing one shows Cloudflare's message.
- The DNS providers table shows Cloudflare entries as "Cloudflare
  connection" with *Test connection* and *Manage in Cloudflare settings*;
  *Add DNS provider* no longer offers Cloudflare and links to the
  Cloudflare page.

### Customer domains (Cloudflare for SaaS, n79): routes

Tag `routing`. An app's customers bring their own domains: Kubeify creates
each as a Cloudflare custom hostname whose custom origin is one of the
app's own domains, so the customer adds `CNAME <their name> → <the app's
domain>` and Cloudflare issues their certificate. Writes are audited
(`custom_hostnames.enable`, `.disable`, `custom_hostname.create`,
`.delete`; system entries `custom_hostname.failed`,
`custom_hostnames.disable` when a resource was deleted,
`custom_hostnames.ssl_full_rule` when a 526 made Kubeify set SSL Full for a
zone's customer domains).

| Method and path | What |
|---|---|
| `GET /resources/{id}/custom-hostnames/settings` | `custom_hostname:manage` or `resource:read`. `{enabled, connection_id, connection_name, zone_id, zone_name, origin_hostname, cname_target, status, problems, checked_at, count, max_per_resource, org_count, max_per_org, candidates}`. `status`: `off`, `ready` (an HTTPS request to an active customer domain went through Cloudflare to the app), `unverified` (nothing blocks, but no such request succeeded yet), `action_required` (a blocking problem), `error` (Cloudflare unreachable). `problems`: `[{kind, message, blocking, action_url?}]`, kinds `saas_not_enabled` (enable it in Cloudflare's dashboard: needs a payment method), `token_permission`, `origin_record_missing`, `origin_not_proxied`, `origin_pending` (Kubeify manages the origin's record and is turning its proxy on; not blocking), `fallback_origin`, `fallback_pending`, `fallback_unconfirmed` (not blocking: the fallback origin names Kubeify's record, but Kubeify never got Cloudflare's answer setting it — someone may have set the same one since — kept and never removed by Kubeify; once no app uses the zone it is listed in `fallback_reviews` for the owner's choice), `fallback_record_missing` (blocking: the fallback origin names Kubeify's record, all or some of whose records are gone, and the connection may no longer create them), `ssl_mode`, `behind_cloudflare_off`, `connection`, `cloudflare`, `tls_unverified` (not blocking: no active customer domain yet, its CNAME not in place, or Cloudflare answered another 52x), `ssl_full_rule` (Cloudflare answered its own 526 under Full (strict) twice for the customer domains named: Kubeify set SSL Full for those only with its own rule — blocking only when it cannot write the rule), `tls_failed` (blocking: still Cloudflare's 526 with that rule), `connection_not_eligible` (blocking: new customer domains are refused through the connection — the instance's, no longer serving this organization), `origin_ip_restrictions` (not blocking: the origin domain's IP allowlist or rate limit also admits Cloudflare's shared origin-pull certificate). `candidates` also carry `ip_restricted` and `ip_restriction_warning`. `candidates` (callers with `domain:manage`): the resource's exact domains routed at `/` that lie in a zone of a usable connection, with the zone's last-checked `custom_hostnames` grant. |
| `PUT /resources/{id}/custom-hostnames/settings` | `domain:manage`. `{connection_id, origin_hostname}`: switch on (apps and services, Docker mode; the connection is the resource's org's, or the instance's for instance admins — and for the members of the only organization of a single-org instance, in zones the org's own connections lack). Checks the zone at once (≤ 20 s; the job finishes a slow one) and sets a fallback origin when the zone has none (`kubeify-saas-fallback-<installation marker>.<zone>`, a proxied record the managed DNS reconciler keeps, n78; `fallback_pending` until it is proxied and set; Kubeify's only after Cloudflare answered its own `PUT`, with the identity it returned, and removed later only while it still has it; one of someone else's — the owner's, another Kubeify instance's, or one Kubeify cannot prove it set — is used and never changed; a connection no longer eligible sets nothing up; a zone set up through another connection is only read through this one). An instance admin choosing an instance connection delegates it (`delegated`: it keeps serving the resource when the instance gets more organizations). `409` when customer domains exist under another zone or origin, for a database or Kubernetes environment, or when the origin domain's `cloudflare_proxy` is `off`; `422` (`not_found`, `not_a_domain`, `not_in_zone`, `zone_apex`). |
| `DELETE /resources/{id}/custom-hostnames/settings` | `domain:manage`. Switch off: every customer domain stops routing at once and is removed at Cloudflare in the background. `204`. |
| `POST /resources/{id}/custom-hostnames/settings/check` | `domain:manage`. Re-runs the zone check; returns the settings. |
| `GET /resources/{id}/custom-hostnames` | `custom_hostname:manage` or `resource:read`. `{items, cname_target}`. |
| `POST /resources/{id}/custom-hostnames` | `custom_hostname:manage`. `{hostname, certificate_validation?: "http" \| "txt"}` (default `http`: automatic once the CNAME is in place; `txt`: a TXT record so the certificate exists before the switch). Created at Cloudflare in the request; `201` with the view. `202` with the view (`pending`, `last_error` set, not routed yet) when Cloudflare's answer was unclear (unreachable, a server error) or Kubeify failed after it answered: Kubeify finds out in the background and adopts only a custom hostname it created (created between Kubeify's pre-check and 60 s after the request's answer, with exactly Kubeify's settings: custom origin, no custom SNI, validation method, `dv`, minimum TLS 1.2); one that is not becomes `conflict`, also `202`. `409`: the connection no longer serves this organization (`reason: connection_not_eligible`), customer domains off, the name taken (another customer domain, a domain or redirect of any org, the panel, the public base URL, an instance or org wildcard base, under another org's wildcard), a cap reached (`cloudflare.custom_hostnames_per_resource` / `_per_org`), Cloudflare refused it (message included), or Cloudflare already had a custom hostname of that name when Kubeify looked before asking (left alone; nothing sent, nothing kept). `422`: invalid name, wildcard (`wildcard`), in the app's own zone (`own_zone`). |
| `GET /custom-hostnames/{id}`, `DELETE /custom-hostnames/{id}` | Read (`custom_hostname:manage` or `resource:read`); remove (`custom_hostname:manage`, `204`: stops routing at once, removed at Cloudflare in the background). |
| `POST /custom-hostnames/{id}/check` | `custom_hostname:manage`. Asks Cloudflare now and restarts the polling backoff; returns the view (a conflict whose custom hostname is gone becomes `pending` again). Waits for nothing when another operation on it is running (it finishes on its own). |
| `POST /custom-hostnames/{id}/conflict` | A conflict's answer. `{decision: "ours", cloudflare_id}` (`domain:manage`): adopts exactly the custom hostname shown in `conflict.cloudflare_id` (`409` when it changed meanwhile; `422` without the ID); `200` with the view; audited `custom_hostname.adopt`. `{decision: "not_ours"}` (`custom_hostname:manage`): forgets the customer domain here, Cloudflare untouched; `204`; audited `custom_hostname.forget`. For a customer domain being removed (`conflict.removal`): `ours` removes exactly the one shown at Cloudflare next, `not_ours` forgets the row (both audited with `removal: true`). `409` when it is not a conflict. |
| `DELETE /custom-hostnames/{id}/ssl-exception` | `custom_hostname:manage`. Removes Kubeify's SSL Full exception for this customer domain (`ssl_exception: declined`): Cloudflare checks it under Full (strict) again, and Kubeify does not add the exception again by itself. Audited. |
| `POST /custom-hostnames/{id}/ssl-exception` | `domain:manage`. Allows the exception again (`on`): Kubeify's `ssl: full` rule covers this customer domain only. Audited. |

The view (`CustomHostnameView`): `id`, `resource_id`, `hostname`, `state`
(`pending`, `active`, `failed`, `deleting`, `conflict`: Cloudflare has a
custom hostname of that name Kubeify did not create — never adopted,
changed or removed; remove it in Cloudflare, then *Check now*),
Cloudflare's `status` and
`ssl_status`, `certificate_validation`, `records` — `[{type, name, value,
purpose, required}]`: `CNAME <hostname> → <origin>` (`routing`, required),
`TXT _cf-custom-hostname.<hostname>` (`ownership`, optional: validates the
name before the CNAME switch), certificate `TXT` records (`certificate`,
required with `txt`) —, `errors` (Cloudflare's), `last_error` (the last
failed call), `certificate_expires_at`, `created_at`, `activated_at`,
`last_checked_at`, `next_check_at`, `conflict` (state `conflict`, or a
removal waiting for the owner: `{reason: existing | unproven,
cloudflare_id, candidate: {id, custom_origin_server, custom_origin_sni,
certificate_validation, min_tls_version, created_at, status}, removal}` —
Kubeify owns a custom hostname only by the ID Cloudflare returned to its
own create, so one found after an unclear create is the owner's call), `ssl_exception` (`none`,
`on`, `declined`), `check` (`{result, detail, checked_at, verified_at}`:
the end-to-end check through Cloudflare — `reached` only when Kubeify's
route answered its proof, `cloudflare_526`, `edge_error`, `not_through`),
`cleanup` (state `deleting` with failing removals: `{failing_since,
blocked: auth | zone_gone | unproven | null}`; `unproven`: Cloudflare has
a custom hostname of the name Kubeify cannot tell is its own, left alone
and shown in `conflict` with `removal: true`).

**End-to-end check route.** `GET /.well-known/kubeify-origin-check/{nonce}`
(outside `/api`, unauthenticated, like the ACME challenges): the edges
route this path of customer domains to the control plane, which answers
HMAC-SHA256 over the `Host` and the nonce with the installation's key for
a customer domain it has (`Cache-Control: no-store`), `404` for anything
else.

**The app's own token.** `POST /me/tokens` takes `resource_id`: the token
then acts on that resource only (any other target: `403`/`404`), takes only
resource-level permissions the caller holds there, and no instance
permissions (`422` `not_a_resource_permission`, `permission_not_held`,
`not_allowed`). With `permissions: ["custom_hostname:manage"]` the app can
list, add, check and remove its customer domains and nothing else. Tokens
show `resource_id` in `GET /me/tokens`.

Notifications (group `cloudflare`): `cloudflare.custom_hostname_failed`
(Cloudflare stopped validating it: `moved`, `blocked`, `deleted`) and
`cloudflare.custom_hostname_certificate` (certificate timed out, expired,
deleted), once per state; `cloudflare.custom_hostnames_ssl_full` (warning)
once per customer domain when Cloudflare's own 526 on two checks made
Kubeify set SSL Full for it.

Removal at Cloudflare keeps its records: `DELETE
/cloudflare-connections/{id}` and `DELETE /orgs/{id}` answer `409` with one
list of everything Kubeify still keeps at Cloudflare through the
connection / for the org (DNS side and customer domains side, in the
detail and in `left_at_cloudflare`, each stuck customer domain with why):
`reason: customer_domains_remain` while customer domains are still being
removed (it clears by itself once the sync job removed them, seconds;
never left while Kubeify can remove them); `customer_domains_stuck` /
`cloudflare_cleanup_stuck` when customer domains whose removal can no
longer succeed (the token refused, the zone gone, failing for more than a
day) are among them; `cloudflare_objects` / `cloudflare_cleanup` when only
the zones' setup (fallback origin), SSL Full rules and the DNS side are
left (a zone's setup first moves to another connection its customer
domains use, when there is one). A stuck removal is never dropped on its
own: only `leave_at_cloudflare` (typed name, one audit entry listing every
object left with its Cloudflare ID) ends it.

### Customer domains screen (n79)

On a resource's **Domains** tab (apps and services), a *Customer domains*
section: off, it explains the feature and offers the app's domains in
connected zones ("Customers point their CNAME at …", marked when the zone
has no Cloudflare for SaaS yet) and *Turn on*; on, the CNAME target
(copyable), the setup status, each problem as a notice with *Open in
Cloudflare*, the table of customer domains (status with Cloudflare's
hostname and certificate status, polled while validating), *Add customer
domain* (name, certificate validation), per row *Instructions for the
customer…* (each record copyable, plus all of it as text to send), *Check
now*, *Remove…*, and when they apply *This is ours…* / *Not ours…* (a
conflict), *Remove SSL Full exception…* / *Allow SSL Full again…*; under
each name its notes (Cloudflare's errors, the exception, an end-to-end
check that did not reach the app, a removal that cannot succeed); the menu
has *Check setup again*, *Create a token for the app…* (re-authentication,
then the token once with an example request) and *Turn off…*. Turning on
warns when the chosen domain has an IP allowlist or a rate limit.
Disconnecting a connection, and deleting an organization, offer *…anyway*
(leaving them at Cloudflare) when stuck customer domains are all that
remain.

### Certificates screens (Phase 5)

- **Settings → Organization → Certificates** (`/settings/certificates`):
  the certificate table (name with its names on a quieter line, status dot
  and sentence, source — Uploaded / ACME with the validation, a tag for
  automatic ones —, issuer, expiry; rows open the certificate page), with
  *Upload* and *Order certificate* in the page head (`domain:manage`); the
  empty state carries the order action and a link to upload. Below, *DNS
  providers* (`provider:manage` only): table with the zones, type and last
  test; row menu Test connection / Edit / Delete; *Add DNS provider* opens a
  dialog whose fields come from `/dns-providers/kinds`, credentials masked
  and, when editing, shown as "Set" with Replace.
- **Order dialog**: names (one per line), validation segmented control
  (HTTP-01 disabled for wildcards), DNS provider select ("By zone"
  default). **Upload dialog**: name, chain and key textareas (or a file),
  names to serve. Field errors land on their field.
- **Certificate page** (`/settings/certificates/{id}`): status and source
  in the head, *Renew now* / *Retry now* (ACME); a danger notice with the
  CA's message and the next attempt after a failure, a warning notice for
  an uploaded certificate expiring soon; details (names, SANs, validity,
  renewal due, validation, key, serial, SHA-256 to copy), the chain to copy
  (never the key), and Delete with the typed name.
- **Settings → Instance → Certificates** (instance admins): *ACME* (CA
  preset select, directory URL, contact, EAB fields when the CA needs them
  with the HMAC key write-only, key type, renew-before days, the automatic
  issuance switch, Save; under it the registered account with *Forget
  account*, typed confirmation of the directory's host), *Instance certificates* (panel domain,
  instance-wide wildcards) and instance *DNS providers*, same components.
- **Domains tab**: `<CertStatus hostname orgId />`
  (`web/src/components/certs/cert-status.tsx`) shows one name's status;
  `CertStatusView` renders an already loaded status.

### Kubernetes (Phase 6, workloads): routes

A resource whose environment is bound to a cluster (clusters half:
`PUT /environments/{id}/runtime`) deploys through the same endpoints as in
Docker mode (`/resources/{id}/deploy`, `redeploy`, `rollback`, `restart`,
`stop`, `start`, `scale`; approvals, freeze windows, allowed sources,
runtime policies and quotas unchanged). It has no server (`server_id:
null`); its deployments record the server that pinned the image (and built
it). Kubernetes settings live in `spec.kubernetes` (omitted when default):

```json
{"kubernetes": {
  "rollout": {"type": "rolling", "max_surge_percent": 25, "max_unavailable_percent": 0}
           | {"type": "blue_green"}
           | {"type": "canary", "steps": [{"weight_percent": 10, "pause_seconds": 60}],
              "max_error_rate_percent": 5, "min_requests": 20},
  "autoscaling": {"min_replicas": 2, "max_replicas": 6, "cpu_percent": 70,
                  "memory_percent": null, "custom_metrics": [{"name": "rps", "target_average_value": "100"}]},
  "disruption_budget": true,
  "scheduling": {"node_selector": {"disktype": "ssd"}, "preferred_node_labels": {},
                 "tolerations": [{"key": "dedicated", "operator": "equal", "value": "web", "effect": "no_schedule"}],
                 "spread": "preferred", "zone_spread": false},
  "storage_class": "longhorn", "volume_access_mode": "read_write_once",
  "session_affinity": false, "read_only_root_filesystem": false, "service_account_token": false
}}
```

Validation codes: `strategy_not_supported` (blue-green/canary on databases),
`weights_not_increasing`, `steps_count`, `canary_needs_port`,
`autoscaling_not_supported`, `no_metric`, `limit_required` (a utilization
target needs the matching limit), `quantity_invalid`, `label_key_invalid`,
`label_value_invalid`, `value_with_exists`, `needs_no_execute`,
`storage_class_invalid`, `rollout_stuck`.

| Method and path | Permission | What |
|---|---|---|
| `GET /resources/{id}/kubernetes` | `resource:read` | mode (`kubernetes`/`docker`), cluster, namespace, strategy, serving color, release, replicas, drift corrections, last apply and error, observed status (`summary`, `level`, `ready`, `pods`, `restarts`, `node_pressure`, `warnings`) |
| `GET /resources/{id}/kubernetes/manifests` | `resource:read` | every object as YAML (`scope`: `environment`/`resource`, `target` = `Kind/name`), Secret values redacted; without `env:read` also the values of the ConfigMaps that become environment variables (`<redacted: needs env:read>`; the override validation's YAML likewise) |
| `GET`, `PUT /resources/{id}/kubernetes/overrides` | read / `resource:update` | override patches `[{target, type: json|merge, patch}]` limited to an allow-list of fields per kind (annotations and labels without reserved prefixes; workloads: container `resources`, probe timing, `terminationGracePeriodSeconds`, `affinity`, `topologySpreadConstraints`, `tolerations`, rollout and history settings; HPA `metrics`/`behavior`; claim storage increases — the table in `security.md`); `PUT` validates (422 with `patches/<i>/…` errors: `target_unknown`, `target_secret`, `target_namespace`, `target_not_patchable`, `field_not_patchable` (the message names the JSON pointer), `annotation_reserved`, `label_reserved`, `toleration_refused`, `affinity_refused`, `metric_refused`, `storage_shrink`, `policy_violation`, `patch_failed`, `server_rejected`) then saves; effective at the next deploy |
| `POST /resources/{id}/kubernetes/overrides/validate` | `resource:update` | the same validation, no save; returns the patched objects and whether the cluster checked them (`server_validated`) |
| `GET /resources/{id}/kubernetes/pods` | `resource:read` | pods with plain-language state, ready, restarts, node, release, role (`app`, `hook`, `cron`, `files`) |
| `POST /resources/{id}/kubernetes/pods/{pod}/actions` `{"action": "restart"}` | `resource:operate` | deletes the pod; its workload starts a new one (audited `pod.restart`) |
| `GET /resources/{id}/kubernetes/pods/{pod}/logs?tail=&previous=` | `log:read` | the pod's recent log from the cluster (`previous`: the crashed run), scrubbed |
| `GET /resources/{id}/kubernetes/events` | `resource:read` | recent events of the resource's objects, newest first |
| `GET /resources/{id}/kubernetes/volumes` | `volume:read` | claims (class, size, phase, access modes) |
| `GET /resources/{id}/kubernetes/volumes/{claim}/files?path=` | `volume:read` | read-only listing (helper pod) |
| `GET /resources/{id}/kubernetes/volumes/{claim}/files/content?path=` | `volume:read` | file content, ≤ 1 MiB (`x-kubeify-truncated`) |
| `GET /resources/{id}/kubernetes/cron-jobs/{cron_job_id}/runs` | `resource:read` | runs of the CronJob (the cluster keeps 10 succeeded, 10 failed) |
| `GET /resources/{id}/kubernetes/storage-classes` | `resource:read` | the cluster's StorageClasses (the picker) |

Terminals into pods: `GET /resources/{id}/terminal?container=<pod>` (same
WebSocket protocol; default: the first ready app pod). Stored pod logs,
search and the live tail: `/resources/{id}/logs` (lines carry the pod name
as `container`). Deployment failures in Kubernetes mode use the codes
`pre_deploy_failed`, `post_deploy_failed`, `rollout_failed`, `canary_failed`,
`canary_error_rate`, `kubernetes_apply_failed`, `compose_not_supported`,
`no_release`.

### Kubernetes resource screens (Phase 6)

The resource screens are the same for both modes; Kubernetes mode changes
what some sections show.

- **Overview**: *Pods* replaces *Replicas* (state in plain language —
  "Keeps crashing (exit code 1, restarted 5 times)", "Waiting for a node: …"
  — restarts, node, started; row menu: *Recent log* with the previous
  container, *Restart pod*). The right column shows *Cluster* (namespace,
  strategy and serving color, last apply, drift corrections, the last
  reconcile error, nodes under memory/disk/process pressure) and *Events*.
- **Settings**: *Placement* shows the cluster and namespace. New sections:
  *Rollout* (rolling / blue-green / canary; canary steps with traffic % and
  hold time, error-rate threshold), *Autoscaling* (floor, ceiling, CPU and
  memory targets), *Scheduling* (node labels, spread over nodes, zones,
  disruption budget, session affinity), *Storage* (StorageClass picker,
  access mode, read-only root filesystem), *Volume claims* (claims with a
  read-only file browser) and, at the end, *Generated YAML* (pick an object,
  copy it) and *Override patches* (JSON, *Validate* and *Save patches*;
  errors per patch naming the refused field, the patched YAML after
  validation; the panel lists the patchable fields).
- **Logs** and **Terminal** work unchanged (pods instead of containers).

### Clusters (Phase 6): routes

All under `/api/v1`, tag `clusters`. Reads need `instance:servers` or an
org-level `server:read`; everything else `instance:servers`. Long work is
an **operation** (`202 {cluster_id, operation_id}`): one queued or running
per cluster (`409` otherwise); poll `GET /clusters/{id}` (`active_operation`)
or the operation itself.

| Route | Purpose |
|---|---|
| `GET /clusters` | `[Cluster]`: name, `kind` (`k3s`/`imported`), `status` (`provisioning`, `ready`, `degraded`, `unreachable`, `upgrading`, `failed`, `deleting`) + `status_message`, versions, `api_url`, `load_balancer`, `longhorn`, `addons_state`, `ingress_address`, `capabilities`, `node_count`, `ready_nodes`, `environment_count`, `dedicated_org_id` (`null`: shared), `credential_scope` (`full` = cluster-admin, `scoped`, `unknown`: from the RBAC self-check), `credential_expires_at` (provisioned clusters' short-lived token; `null`: imported, or the legacy long-lived token until the next reconfigure), `ingress_namespace` / `ingress_class` (imports keeping their own Traefik). |
| `POST /clusters` | Provision k3s: `{name, version?, nodes: [{server_id, role: server\|agent, ingress?, labels?, taints?}], load_balancer?: servicelb\|metallb, metallb_addresses?, longhorn?, default_storage_class?, cluster_cidr?, service_cidr?, registry_mirrors?}`. `202`. `422` codes: `invalid_cluster_name`, `unknown_k3s_version`, `control_plane_size` (0 or 2 servers), `server_in_cluster`, `server_offline`, `unsupported_arch`, `control_plane_host_ingress`, `reserved_label`, `invalid_node`, `invalid_cidr`, `overlapping_networks`, `invalid_address_range`, `invalid_mirror`. |
| `POST /clusters/import` | `{name, kubeconfig, context?, default_storage_class?, install_ingress?, ingress_namespace?, ingress_class?}` (schema `ImportClusterRequest`) → `201 ClusterDetail`. `422` field codes on `kubeconfig.*`: `invalid_kubeconfig` (field names the offending key, e.g. `kubeconfig.users[admin].user.exec`), `api_server_not_allowed`, `cluster_unreachable`, `insufficient_permissions`. With `install_ingress: false` the cluster keeps its own Traefik: `ingress_namespace` and `ingress_class` are required (`required`), and `install_ingress` `ingress_not_compatible` refuses a cluster without the `traefik.io/v1alpha1` IngressRoute/Middleware CRDs or without a Traefik pod (`app.kubernetes.io/name=traefik`) in that namespace. The kubeconfig is never returned. |
| `PUT /clusters/{id}/dedication` | `{org_id \| null, acknowledge_host_access?}` (`instance:servers`) → `ClusterDetail`. Dedicates the cluster and its node servers to one org (only its environments bind, only its Docker resources and builds land on the nodes; only its policy may loosen the host-escape rules there) or returns them to the pool; `409 reason: other_orgs_present` while another org's environments are bound or its work runs on a node, `server_dedicated_elsewhere`, `relaxed_workloads_present`, `builds_running`, `host_access_acknowledgement_required` (see "Dedication and the runtime policy"); `422 org_unknown`. Audited `cluster.dedicate`. |
| `GET /k3s-versions` | `{versions, default}`: the pinned catalogue. |
| `GET/PATCH/DELETE /clusters/{id}` | `ClusterDetail` (`cluster`, `nodes`, `active_operation`, `manages_nodes`). PATCH `{default_storage_class?, longhorn?, metallb_addresses?}` (installs follow as an `addons` operation). DELETE `{confirm: name}`: k3s → `202` uninstall; imported → `204` (forgotten, cluster untouched); `409 reason: cluster_in_use` while environments are bound. |
| `PUT /clusters/{id}/kubeconfig` | Imported clusters: replace the credentials (checked like an import). |
| `POST /clusters/{id}/addons` | Re-apply Kubeify's installs (`202`). |
| `GET /clusters/{id}/operations`, `GET .../operations/{op}`, `POST .../operations/{op}/cancel` | Operations with their step log (`{at, node, message}`); cancel stops at the next safe point. |
| `GET /clusters/{id}/events` | Plain-language events, newest first. |
| `POST /clusters/{id}/nodes` | Add nodes `{nodes: [NodeSpec]}` (`202`). |
| `PATCH/DELETE /clusters/{id}/nodes/{node}` | PATCH `{ingress}` (ServiceLB). DELETE `{confirm: node, force?}`: drain → delete → uninstall (`202`); `409 reason: control_plane_size`. |
| `POST /clusters/{id}/nodes/{node}/cordon`, `.../uncordon` | Immediate; `200 ClusterNode`. |
| `GET /clusters/{id}/nodes/{node}/drain-plan?force=` | Dry run: `{evict, skipped, blockers, warnings}`. |
| `POST /clusters/{id}/nodes/{node}/drain` | `{force?, timeout_secs?}` (`202`); the node stays cordoned. |
| `GET /clusters/{id}/upgrade-plan?version=` | `{version, steps: [{node, role, from, to}]}`; `412` with the planner's reason (a node not Ready, a skipped minor, a downgrade, nothing to do). |
| `POST /clusters/{id}/upgrade` | `{version, allow_not_ready?}` (`202`). |
| `GET/PUT /environments/{id}/runtime` | `{mode: docker\|kubernetes, cluster_id, cluster_name, namespace, resource_count}`; PUT `{cluster_id \| null}` needs `settings:manage` on the environment; the namespace is unique on the cluster (a longer environment-ID suffix when the short one is taken); `409 reason: environment_has_resources` / `cluster_not_ready` / `namespace_taken` / `cluster_dedicated` (dedicated to another org). |

Imported clusters answer node changes with `409 reason: imported_cluster`.

**Dedication and the runtime policy (both modes).** `PUT
/servers/{id}/dedication` `{org_id | null, acknowledge_host_access?}`
(`instance:servers`, audited `server.dedicate`) and its cluster twin set
`dedicated_org_id` (on `Server` and `Cluster`); a cluster's dedication is
also its node servers' (a node's own changes only with the cluster's:
`409 server_in_cluster`). `409` reasons: `other_orgs_present` (another
org's resources, builds or bound environments on the target or its
servers), `server_dedicated_elsewhere`, `relaxed_workloads_present`
(workloads of the dedicated org that use host-level access run or are
being deployed there; stop or move them), `builds_running`,
`host_access_acknowledgement_required` (the dedicated org could use
host-level access there: reprovision the host before sharing it, then
send `acknowledge_host_access: true`; audited as
`acknowledged_host_access`). Joining a server to a cluster (`POST
/clusters`, `POST /clusters/{id}/nodes`) is `422` per node when the
server is dedicated to another org (`server_dedicated_elsewhere`), is
dedicated while the cluster is shared (`server_dedicated`), or runs
another org's work while the cluster is dedicated
(`other_orgs_present`); a new cluster whose servers are all dedicated to
one org is dedicated to it. Placing a resource on a server dedicated to another org is
`422 placement/server_id server_dedicated`; auto-placement and builder
choice skip such servers. A deploy that needs a host-escape rule off
(`block_privileged`, `block_host_network`, `block_host_path_mounts`,
`block_docker_socket_mounts`) on a shared target answers `403
policy_violation` with that `rule` and a detail saying the target is
shared; `host_path_forbidden` refuses `/proc`, `/sys` and `/dev` host
paths always. **Kubernetes environments** also refuse on save (`422`):
`slug` `slug_reserved_suffix` (slugs ending in `-public`, `-blue`,
`-green`, `-canary`, `-pull`, `-env`, `-secret-env`, `-files`,
`-secret-files`, `-prehook`, `-posthook`) and `spec/ports/<i>/publish`
`publish_refused` (reserved or privileged ports; outside 30000–32767
without a load balancer). Override patches aimed at `Deployment/<slug>-blue`,
`-green` or `-canary` are stored as `Deployment/<slug>`.
`DELETE /servers/{id}` answers `409 reason: server_in_cluster` for a cluster
node.

### Clusters screens (Phase 6)

Servers lists **Clusters** under the server table (sidebar unchanged):
name and kind, status in words ("Ready, 3 of 3 nodes", "Degraded, 2 of 3
nodes ready"), version, environments; **Import cluster** (kubeconfig,
context, ingress switch; refusals name the field) and **Create cluster**
(name, version, servers with Control plane / Worker, the quorum rule shown
before submitting, ServiceLB or MetalLB, Longhorn). The cluster page
(`/servers/clusters/{id}`): the operation in progress with its last step
and Cancel; Nodes (role, status in words — "Ready", "Not ready, Memory
pressure", "Ready, cordoned" —, version, mesh address, capacity) with
Cordon/Uncordon, Drain… (plan preview: pods evicted, left alone, blockers;
force only by choice) and Remove… (type the name); Add nodes; k3s version
with Upgrade… (choose a version, see the node order, confirm); Kubeify's
components (Traefik, load balancer and address, Longhorn, storage, API
server, Kubeify's access — *Scoped role* or *cluster-admin* — and the
access token's renewal date); Dedication (shared, or one org; instance
admins change it); Activity; remove/forget the cluster (type the name).
Imported clusters show nodes read-only; an import that keeps its own
Traefik shows its namespace and class. Server settings have the same
Dedication section (with a warning on the control-plane host), and the
runtime policy page says the host-escape rules can be loosened only on
dedicated servers and clusters.

### Backups (Phase 7, workloads): routes

All under `/api/v1`, tag `backups`, authenticated; every change is audited.

| Route | Permission | What |
|---|---|---|
| `GET/PUT /instance/backup-settings` | `instance:settings` | `allow_private_endpoints` (SSRF guard opt-in for loopback/private endpoints), `mesh_store_port` |
| `GET/POST /orgs/{org}/backup-destinations` | `backup:read` / `provider:manage` (+ `instance:servers` for `local`/`mesh`) | list / create (`{name, server_id?, config: {kind: s3\|sftp\|local\|mesh, ...}}`). `local` and `mesh` store files on a server of the shared pool (servers are not owned by orgs), so creating one — or changing its `config` — also needs the instance permission `instance:servers`. `local` paths refuse system directories and sensitive roots (`/root`, `/home`, `/tmp`, `/var/tmp`, `/var/log`, `/var/lib/postgresql`, other services' data); the agent also refuses a path with a symlink or a world-writable directory on the way |
| `GET/POST /instance/backup-destinations` | `instance:settings` | instance-scope destinations (self-backups) |
| `GET/PATCH/DELETE /backup-destinations/{id}` | read / `provider:manage` | `config` shows no secrets (`secret_access_key_set`, `password_set`, `private_key_set`, `token_set`); `usage {policies, stored_backups, schedules [{id, name, resource_id, resource_name}] (≤ 50), self_backups}` for the delete confirmation; PATCH keeps omitted secrets; DELETE needs `?confirm=<name>` |
| `POST /backup-destinations/{id}/test` | `provider:manage` (org-scope local/mesh: also `instance:servers`, as for create, change and delete) | write/read/delete probe → `{ok, message, observed_host_key?, observed_host_key_fingerprint?, latency_ms}`. S3/SFTP endpoints on the control-plane hosts' own addresses, the mesh or the stack's networks fail (`ok: false`, "this server's own address or one of Kubeify's private networks") unless private backup endpoints are allowed |
| `GET /orgs/{org}/backup-policies` | `backup:read` (filtered) | every schedule in the org the caller may read, by resource then name (each with `resource_name` and `last_backup`) |
| `GET/POST /resources/{id}/backup-policies` | `backup:read` / `backup:manage` | schedules: `{name, source: database\|volume, volume?, method?: archive\|snapshot, schedule: "0 3 * * *"\|null, timezone, enabled, retention: {keep_last, keep_daily, keep_weekly, keep_monthly}, restore_test, missed_after_seconds, destination_ids}` (`snapshot`: Kubernetes-mode volumes with a CSI VolumeSnapshotClass, no destinations, no restore test; `422` `method` `snapshot_unavailable` with the reason otherwise) |
| `GET/PATCH/DELETE /backup-policies/{id}` | read / `backup:manage` | (`schedule: null` = on demand only) |
| `POST /backup-policies/{id}/run` | `backup:create` | run now → `202` backup |
| `GET/POST /resources/{id}/backups` | `backup:read` / `backup:create` | history (`?limit&before&status&policy_id&include_pruned`, `next_before` pages) / back up now (`{source?, volume?, method?: archive\|snapshot, destination_ids, restore_test?}`; `destination_ids` omitted for snapshots; `409` while one runs) |
| `GET /orgs/{org}/backups` | `backup:read` (filtered) | org-wide history (the sidebar page) |
| `GET/DELETE /backups/{id}` | read / `backup:manage` | details: `policy_name` (the schedule's name), `method` (`archive`\|`snapshot`), `kubernetes` (`{cluster_id, namespace, claim, snapshot, snapshot_class, restore_size}`, Kubernetes mode), copies, artifacts with both SHA-256s, key holders, restore test; DELETE removes it from every destination, or deletes the VolumeSnapshot (`?confirm=<resource slug>`); `409` while a restore or restore test of it is queued or running, or while retention is deleting it |
| `POST /backups/{id}/restore-test` | `backup:create` | restore into a throwaway container (Kubernetes mode: a pod in a throwaway namespace) now; `409` for snapshots and for a backup retention is removing |
| `POST /backups/{id}/restore` | `backup:restore` on the target (for `new`: on the target environment, checked before the database or volume is created, so a `403` leaves nothing behind); for `other` and `new` also `backup:restore` on the backup's own resource (or environment once it was deleted) | `{mode: same\|new\|other, confirm?, target_resource_id?, new?: {environment_id, name, server_id?}, destination_id?, safety_backup?, confirm_no_safety_backup?, target_volume?}` → `202` restore. `safety_backup: false` for a volume or Redis/Valkey backup over live data needs `confirm_no_safety_backup: "no safety backup"` (`422` otherwise). `new`: a database of the same engine, or for volume backups a new `volume` resource with its own claim (Kubernetes environments only). Snapshots restore within their own environment (`422` `snapshot_other_namespace`). `target_volume` (volume backups; default: the backed-up volume's name; a `volume` resource has only its own): exactly one of the target's own volumes, resolved and stored on the restore before anything runs (`422 target_volume volume_unknown` / `not_a_volume_backup`); the safety backup and the write both use it, and the `confirm` error names it. In Kubernetes environments its claim must carry the target's `kubeify.dev/resource-id` label (else the restore fails before its safety backup: "belongs to another resource"); in Docker mode the agent checks the volume's labels before it reads or writes. `409` while a backup or restore of the target is active (also: a backup is refused while a restore into its resource is). Copying a backup elsewhere discloses its data there, so a Viewer of production who administers staging cannot restore production data into staging. `409` while retention is removing the backup |
| `POST /backups/{id}/cancel` | `backup:create` | cancel a queued or running backup → `202` backup (`cancelled` at once when queued; a running one stops on the agent); `409` when finished |
| `POST /backup-restores/{id}/cancel` | `backup:restore` on the target | cancel a restore → `202` restore. Queued: `cancelled` at once. Running: stops only while it downloads and verifies; once it writes to the target it finishes, and the result says which. `409` when finished |
| `GET /backups/{id}/restores`, `GET /resources/{id}/restores`, `GET /backup-restores/{id}` | `backup:read` | restore history and state: also `job_id` (progress: `GET /jobs/{id}`), `agent_command_id`, and `steps [{key: prepare\|safety_backup\|restore, title, state: pending\|running\|succeeded\|failed\|skipped\|cancelled}]` |

Statuses — backup: `queued`, `running`, `succeeded` (every destination),
`partial` (some), `failed`, `cancelled`; copy: `pending`, `stored`,
`failed`, `pruned`; restore: `queued`, `running`, `succeeded`, `failed`,
`cancelled`; restore test: `pending`, `running`, `passed`, `failed`.
Errors use the usual problem documents (`422` field errors such as
`config/endpoint`, `destination_ids`, `confirm` `confirmation_mismatch`;
`409` for busy resources or non-restorable backups).

### Backups screens: workloads (Phase 7)

Guide for the dashboard (sidebar **Backups**; design option 01). One
place per action:

- **Backups page** (sidebar): `GET /orgs/{org}/backups` as a table —
  resource, when, trigger, status dot + plain label ("Stored in 3 of 3",
  "Stored in 1 of 2 — sftp unreachable"), size, restore test result.
  Filters: status, schedule. Row → backup detail. A "Destinations" tab on
  the same page lists `GET /orgs/{org}/backup-destinations` with the last
  test result and usage ("2 schedules, 14 backups").
- **Destination form**: kind switch (S3-compatible, SFTP, Local disk,
  Another server); S3 fields with a path-style toggle and an optional CA;
  SFTP with password *or* private key; local: server + absolute path;
  mesh: server only. Secrets are write-only: show "Set" with a "Replace"
  action instead of the value. **Test connection** after saving; for SFTP
  the first test shows "Host key SHA256:… — compare it with the server's
  fingerprint" with a **Pin this key** button (PATCH with
  `observed_host_key`). Explain refused private endpoints with a link to
  the instance setting (instance admins only).
- **Resource → Backups** (a section of the resource's Settings tab or its
  own tab for databases): schedules (`GET /resources/{id}/backup-policies`)
  with next run, retention in words ("Keep the last 7, 7 daily, 4 weekly,
  6 monthly"), destinations, restore test toggle; **Back up now**
  (choose destinations); the point-in-time list
  `GET /resources/{id}/backups` (newest first, pruned hidden).
- **Backup detail**: copies per destination with status/errors, the
  artifacts with their SHA-256 (monospace, copyable), duration, size,
  key holders ("Org key, recovery key"), restore test output, restores of
  it (`GET /backups/{id}/restores`). Actions: **Restore…**, **Test
  restore**, **Delete** (type the resource slug).
- **Restore dialog**: three choices — *Replace this resource's data*
  (`same`; show what will be overwritten, the safety backup checkbox
  (on), and a field to type the slug), *Restore into a new database*
  (`new`, databases: environment, name, server) or *into a new volume*
  (`new`, volume backups, Kubernetes environments: environment, name),
  *Restore into another resource* (`other`: pick a resource of the same
  engine; type its slug). Optional source destination. Then follow
  `GET /backup-restores/{id}` until it ends; failures show `error`
  verbatim ("checksum mismatch: ..."). For Kubernetes-mode targets whose
  data is a claim (Redis/Valkey, volumes), say "The workloads using this
  volume are scaled to zero during the restore".
- **Kubernetes mode**: the same screens. The backup detail shows
  "Kubernetes · <namespace>" from `kubernetes`, and the claim for volume
  backups. **Back up now** and the schedule form offer *Method* for
  volumes in Kubernetes environments: *Archive* (default) or *CSI
  snapshot*; choosing the snapshot hides destinations and the restore
  test toggle and shows: "Snapshots stay in the cluster, usually on the
  same storage. They are quick restore points, not off-site backups." A
  `422` `snapshot_unavailable` message is shown under the method field
  verbatim. Snapshot rows show "Snapshot · <restore_size>" instead of
  copies; **Test restore** is hidden for them.
- **Activity**: the project feed already includes `backup.*` and
  `restore.*` events (missed schedules, failures, restore tests, pruning).

### Kubeify self-backups (Phase 7): routes

Tag `backups`. Instance admins: `instance:settings` (reading, the
schedule, run now, delete), `instance:keys` (the recovery key).
Destinations are the instance-scoped backup destinations
(`/instance/backup-destinations`, same tag).

| Method and path | What |
|---|---|
| `GET /instance/self-backup` | Settings and status: `installation_id`, `enabled`, `schedule` (5-field cron), `timezone` (IANA), `retention {keep_last, keep_daily, keep_weekly, keep_monthly}`, `destination_ids`, `recovery_key {set, key_id, public_key, set_at, manifest_verify_key}` (`manifest_verify_key`: `kubeify-sv1-…`, generated with the key; null for a key set before self-backups were signed), `next_run_at`, `last_success_at` (the last-success indicator and what the update preflight reads: the newest `succeeded` backup that is verified, not pruned and stored completely on a destination that still exists), `last_failure_at`, `running` (backup ID), `install_settings_recorded_at`, `problems` (`[{code, message}]`, every reason a backup cannot run: `no_recovery_key`, `invalid_recovery_key`, `no_signing_key`, `no_destination`, `no_master_key`, `agent_offline`; empty = ready), `updated_at`. |
| `PATCH /instance/self-backup` | Change `enabled`, `schedule`, `timezone`, `retention` (`keep_last` 1–1000, the others 0–1000), `destination_ids` (≤ 8; replaces the list). `422` on the field: `schedule` (cron codes), `timezone_unknown`, `out_of_range`, `unknown_destination` (not an instance-scoped destination). Enabling or changing the schedule recomputes `next_run_at`. |
| `PUT /instance/self-backup/recovery-key` | `{public_key: "kubeify-rk1-…", rotate?: bool}` (`instance:keys`). Replacing a key that is set needs `rotate: true` (`409` otherwise; audited with the previous key ID). For keys generated elsewhere; `kubeify backup recovery-key export` sets it itself. Generates a new manifest signing key; the response's `recovery_key.manifest_verify_key` must be kept with the private key (a restore needs both: the key file may hold the private key line and the `kubeify-sv1-…` line). `422 invalid_recovery_key` (a private key is refused too). The private key is never sent to the API. |
| `GET /instance/self-backups?limit=&before=` | Runs, newest first (`limit` 1–200, default 50; `before` = the last item's `created_at`): `id`, `status` (`queued`, `running`, `succeeded`, `partial`, `failed`, `cancelled`, `missed`), `trigger` (`schedule`, `manual`, `cli`), `scheduled_for`, `kubeify_version`, `schema_version`, `recovery_key_id`, `plaintext_size`, `stored_size`, `destinations [{id, ok, error, stored_bytes}]`, `error`, `missed_count`, `job_id`, `created_at`, `started_at`, `finished_at`, `pruned_at`, `restored_at`, `verified` (its manifest signature was checked), `stored_copies` (complete copies on destinations that still exist; 0 once pruned), `counts_for_update` (it is a restorable pre-update point, see `last_success_at`). |
| `GET /instance/self-backups/{id}` | One run. |
| `POST /instance/self-backups` | Run now: `202` with the run (`job_id` streams progress at `GET /jobs/{id}`); `409` while one runs; `412` with the reason when not ready (no recovery key, no destination, a master key provider that cannot export the key — the shipped `file`, `env` and `vault_transit` providers all can); `503` when the control-plane host's agent is offline. |
| `DELETE /instance/self-backups/{id}` | `{"confirm": "<id>"}`: removes the backup from every destination it was written to (the row stays, `pruned_at` set); a queued or running backup is cancelled instead. `422 confirmation_mismatch`. |

Host commands (root, on the control-plane host): `kubeify backup create
[--no-wait] [--json]`, `kubeify backup list [--json]`, `kubeify backup
recovery-key export [--out FILE] [--rotate]`, and on a new machine
`kubeify restore --from <destination>` (`docs/install.md`).

Audit actions: `self_backup.settings_update`, `.recovery_key_set`,
`.create`, `.succeeded`, `.partial`, `.failed`, `.missed`, `.cancelled`,
`.cancel`, `.delete`, `.pruned`, `.restored`; `server.replace` (host
takeover after a restore). Notifications (Phase 9) subscribe to
`succeeded`/`failed`/`partial`/`missed`.

### Backups screens: Kubeify itself (Phase 7)

Sidebar **Backups → Kubeify itself** (instance admins only; others don't
see the tab).

- **Status line** at the top, quiet: a dot and one sentence from
  `last_success_at`/`last_failure_at`/`running` ("Last backup 3 hours ago",
  "Backing up now", "Last backup failed 20 minutes ago — see below", "Never
  backed up"). `problems` render as a single warning notice with the first
  problem and its fix (e.g. "Set a recovery key: run `kubeify backup
  recovery-key export` on the control-plane host"); *Back up now* stays
  disabled while `problems` is non-empty.
- **Recovery key** card: key ID and when it was set, the manifest verify
  key (copyable; the exported key file already contains it, a key
  generated elsewhere needs it next to the private key), or the empty state
  explaining that the key is generated on the host (copyable command) and
  is the only way to restore on a new machine. No private key is ever
  shown in the browser. A secondary action opens "Use a key generated
  elsewhere" (public key field → `PUT …/recovery-key`).
- **Schedule** card: enabled switch, cron input with a plain-language
  preview and the next run, time zone combobox, retention (number inputs:
  keep last / daily / weekly / monthly), destinations (multi-select of
  instance destinations with their last test status; link to manage
  destinations). Save → `PATCH`; field errors on their fields.
- **History** table: created, trigger, status dot + label, size, version,
  destinations (n of m), restored marker; row expands to per-destination
  outcomes and the error. Row menu: *Delete…* (type the ID; cancels when
  running). *Back up now* in the page head (`POST`, then follow the job).
- **Disaster recovery** help block: the `kubeify restore --from …` command
  for each selected destination (S3/SFTP/local filled in, secrets
  elided), and "Store the recovery key offline".

### Host maintenance (Phase 8): routes

All under `/api/v1`, tag `maintenance`. Reads need `instance:servers` or an
org-level `server:read` (the pool is install-wide); everything that changes
a server needs `instance:servers` (`server:manage` is not enough: a server
runs every org's workloads). Every change is audited; plans and
detections that change nothing are dry runs.

| Route | Purpose |
|---|---|
| `GET /servers/{id}/updates` | `ServerUpdates`: `scanned_at`, `scan_error`, `package_manager` (`apt`/`dnf`), `items` (`UpdateItem`: `component` — `os`, `kernel`, `docker`, `containerd`, `k3s`, `traefik`, `control_plane_traefik`, `wireguard`, `tailscale`, `agent` —, `label`, `current`, `latest`, `update_available`, `security_updates`, `changelog_url`, `affects_workloads`, `action` — `update`, `self_update` (the agent and control-plane proxy update with Kubeify's release process), `none` —, `note`, `packages` with per-package `security`, `advisories`, `url`, and `target` for k3s), `reboot_required` + `reboot_reasons`, kernels, `warnings`, the `windows` that apply (`window_source`: `server`, `cluster`, `none`) and `active_run`; `security_updates` (all items) and `automatic` (`enabled`, `include_docker`, `source`, `has_window`, `last_run_id`, `last_run_state` of the last automatic run). |
| `POST /servers/{id}/updates/detect` | Detects now (refreshes the package lists on the server) → `ServerUpdates`. Audited (`host_update.detect`). `503` when the agent is unreachable. Detection also runs every `detect_interval_minutes`. |
| `POST /servers/{id}/updates/plan` | Dry run of `{items, os_packages?}` → `{items (exact packages and versions), plan: {stop_order, restarts_docker, cluster_upgrade, reboot_after, reboots, confirm_required, notes}, confirm_text}`. `items: ["all"]` = every item with `action: update`. `412` before the first detection; `422` codes: `unknown_item`, `nothing_to_update`, `self_update_item`, `unknown_package`. |
| `GET/POST /servers/{id}/updates/runs` | History (`?limit=`, newest first, without logs) / start or schedule: `{items, os_packages?, when?: now\|window, confirm?}` → `201 HostUpdateRun`. `confirm` (the server's name) is required when the plan says `confirm_required` (Docker, containerd, k3s). `409 reason: run_active` (one unfinished run per server); `422` `confirmation_mismatch`, `no_maintenance_window`. |
| `GET /servers/{id}/updates/runs/{run}` | One run with `steps` (`baseline`, one per item; reboots: `cordon`, `drain`, `reboot`, `back`, `start`, `uncordon`, `verify`), `items`, `plan`, error, and `log`. States: `scheduled` (waiting for its window), `queued` (waiting for a slot), `running`, `succeeded`, `failed`, `rolled_back`, `cancelled`. |
| `POST /servers/{id}/updates/runs/{run}/cancel` | Waiting runs end at once; a running one stops before its next step (a started package operation finishes; a sent reboot cannot be taken back). `409` when finished. |
| `GET /servers/{id}/reboot/plan` | `{plan: {stop_order, reboots: true, confirm_required: true, notes}, confirm_text}`. A read like the run views (`server:read` in any organization). |
| `POST /servers/{id}/reboot` | `{confirm: name, when?}` → `201 HostUpdateRun` (kind `reboot`). The only way Kubeify reboots a server. |
| `GET/POST /servers/{id}/maintenance-windows` | The server's own windows / add one: `{weekdays: [1..7], start_time: "HH:MM", duration_minutes: 30..1440, timezone}` (IANA). `422` codes: `invalid_weekdays`, `invalid_time`, `out_of_range`, `invalid_timezone`. |
| `GET/POST /clusters/{id}/maintenance-windows` | The same for a cluster; nodes without own windows use them. |
| `PUT/DELETE /maintenance-windows/{window}` | Change / remove a window. Runs waiting for a window keep waiting. |
| `GET/PUT /host-maintenance/policy` | `{concurrency (1..50, default 1: one server at a time per cluster, and for the Docker-mode pool), detect_interval_minutes (15..10080, default 360), disk_low_percent (1..50, default 10), auto_security_updates (default false), auto_security_include_docker (default false)}`; `PUT` takes any subset (omitted fields keep their value). Automatic security updates (n70): security packages only, inside maintenance windows, never a reboot. |
| `GET/PUT /servers/{id}/maintenance-policy` | The server's own `{auto_security_updates, auto_security_include_docker}` (`null` inherits: server → its cluster → the instance) and, on reads, `effective: {enabled, include_docker, source: server|cluster|instance}`. |
| `GET/PUT /clusters/{id}/maintenance-policy` | The cluster's own setting, inherited by its nodes without their own (API-only). |
| `GET /servers/{id}/disk` | `instance:servers` (it asks the agent to measure Docker's data; readers see the stored totals in the server's metrics): `{disk_total_bytes, disk_available_bytes, docker: {images_bytes, containers_bytes, volumes_bytes, build_cache_bytes, reclaimable_bytes}, disk_low_percent, low}`. |
| `POST /servers/{id}/docker/prune/plan` | Dry run → `DockerPrunePlan` (valid 30 minutes): `candidates` (`kind` image/container/volume/build_cache, `id`, `name`, `size`, `kubeify`, `default_selected`, `reason`), `protected` (what stays, with the reason), `usage`, `default_bytes`. |
| `POST /servers/{id}/docker/prune` | `{plan_id, ids?, volumes?, confirm: name, confirm_volumes?}` → `{removed, skipped, reclaimed_bytes}`. `ids` defaults to the pre-selected candidates; volumes are never implied — each is listed under `volumes` and `confirm_volumes` must be `delete N volume(s)`. A plan executes once (`409`). The request is audited (`docker.prune`) before the agent runs, the outcome after (`docker.prune.result` / `docker.prune.failed`). `422` codes: `not_in_plan`, `volume_needs_explicit_listing`, `nothing_selected`, `confirmation_mismatch`. |

Events (system audit entries on the server, for Phase 9 notifications):
`update.available` (once per change of what is available),
`update.succeeded`, `update.failed` (with `rolled_back`), `disk.low` (at
most daily per server while it lasts), `update.automatic` and the system
audit entry `host_update.auto_request` (an automatic security run was
queued), `host_update.invalidated` (a waiting automatic run its policy no
longer selects, or a window run whose window closed before it changed
anything, was cancelled: `run_id`, `automatic`, `code` `policy_changed` /
`window_closed`, `reason`; the run ends `cancelled` with that reason as its
error). User actions: `host_update.detect`,
`host_update.request`, `host_update.cancel`, `server.reboot.request`,
`maintenance_window.create|update|delete`,
`host_maintenance.policy.update`,
`host_maintenance.server_policy.update`,
`host_maintenance.cluster_policy.update`, `docker.prune` (with the exact
objects).

### Image vulnerabilities: routes

Docker-mode images are scanned with a pinned Trivy on the server that runs
them, after each deploy, on a schedule and on request (n71, n72). Results
are per image digest; `unavailable` (no database, agent too old, offline
server, disk) is a soft state that keeps the last results.

| Route | Notes |
|---|---|
| `GET/PUT /vulnerability-scanning/policy` | `{enabled (default true), interval_hours (6..720, default 24)}`. Reads like the server pool; `PUT` needs `instance:servers`. |
| `GET /resources/{id}/vulnerabilities` | `resource:read` → `ResourceVulnerabilities`: `state` (`ok`, `pending`, `unavailable`, `failed`, `disabled`, `kubernetes`, `no_release`, `no_images`), `scanning`, `deployment_id`, summed `counts`/`fixable` (`critical`, `high`, `medium`, `low`, `unknown`), `scanned_at`, `fix_action` (`rebuild` / `redeploy`, when something is fixable) and `images` (per image: `component`, `image`, `digest`, `state`, `error`, `scanned_at`, `database_updated_at`, `scanner`, `os`, `counts`, `fixable`, `findings` — `id`, `severity`, `package`, `installed`, `fixed`, `source` (`os` or the ecosystem), `title`, `url` — and `more_findings`). |
| `POST /resources/{id}/vulnerabilities/scan` | `resource:operate` → `202` with the view; the scan runs on the resource's server in the background (`412` when scanning is off, never deployed or a Kubernetes deployment). Audited `vulnerability.scan_request`. |
| `GET /environments/{id}/vulnerabilities` | `{items: [{resource_id, fixable_critical, fixable_high}]}`: the environment's resources (that the caller may read) with fixable critical or high vulnerabilities (canvas badges). |
| `POST /resources/{id}/deploy` `{refresh_base: true}` | Rebuild against updated base images: every `FROM` is resolved again and no layer cache is used. Image sources need no flag: a deploy resolves the tag again. |

Events: `vulnerability.found` (system audit entry on the resource and a
notification, once per new set of fixable critical/high vulnerabilities in
an image); `vulnerability_scanning.policy.update`.

With [GitHub remediation](install.md#automatic-pull-requests-for-image-vulnerabilities)
enabled for a repository, high and critical findings can also produce a
pull request or an issue, including an issue when no fix is available.
This runs independently of notification delivery.

### Updates screens (Phase 8)

The server's **Updates** tab (`/servers/{id}/updates`):

- **Updates**: when it was last checked, **Check now**, and **Update all…**
  (the view's one primary action). A notice for a run in progress or
  waiting for its window (Details, Cancel…), for a failed check, and for a
  pending reboot with its reason and **Reboot…** ("Kubeify never reboots on
  its own"). The table: item (with a one-line note on what applying it
  does), installed, available — security fixes as a quiet count ("2
  security fixes"), not a badge —, release notes, and **Update…** per item.
  The agent and control-plane Traefik rows say "With Kubeify" when a newer
  release updates them. The workload edge has its own Traefik update.
- **Update dialog**: OS packages as a checklist with security updates first
  and all packages checked. The OS-only dialog offers **Select security
  fixes only** for a mix of routine and security upgrades. Each package
  shows `current → latest` and a security label where applicable. The
  dialog then shows the plan in order, the
  workloads that stop (in order; they start in reverse) and the plan's
  notes, **Now** or **In the maintenance window** (disabled without one),
  and the server's name typed when the plan needs it.
- **History**: every update and reboot with its result; a row opens a side
  panel with the steps, packages, stopped workloads and the run log.
- **Maintenance windows**: the server's windows (or its cluster's, marked
  "From its cluster"), next start, **Add window** (days, start, length,
  time zone) and Remove….
- **Disk**: root filesystem and Docker's images, containers, volumes and
  build cache; a low-space notice; **Review prune…** opens the exact plan
  grouped as Kubeify leftovers (checked), build cache (checked), objects
  Kubeify did not create (unchecked) and unused volumes (unchecked, with
  their own typed phrase), a "Kept" list with reasons, and the server's
  name typed to arm **Remove N objects (size)**.

### Kubeify self-update (Phase 8): routes

All need `instance:update` (instance admins), except reading agent
versions, which `instance:servers` may do too.

| Route | What |
|---|---|
| `GET /instance/updates` | The running release (`current_version`, `build_kind` release/development), live instances with their versions, settings, release source, last check and its error, the newest offered release (`available`), the active run, history, `rollback` (`available`, `target_version`, `reason`), `window_open` |
| `POST /instance/updates/check` | Check the channel now (a failure lands in `last_check_error`) |
| `PUT /instance/updates/settings` | `channel` (`stable`/`beta`), `auto_update`, `window` (`weekdays` ISO 1–7, `start` `HH:MM`, `minutes` 15–1440, `timezone`), `require_backup`, `backup_max_age_hours`, `agent_batch_size`, `agent_batch_pause_seconds`, `agent_failure_threshold` |
| `POST /instance/updates/releases` | Upload `{manifest, signature}` (air-gapped); `422 release_untrusted` when the signature does not verify, `412` when this build trusts no key |
| `GET /instance/updates/plan?version=` | `UpdatePlan`: versions, images by digest, `expand_migrations`, `contract_migrations`, `control_plane` hosts in order, `agents` (batches, up to date, offline), `backup` (required, fresh, last success), `blockers`, `warnings` |
| `GET/POST /instance/updates/runs` | History; start `{version, backup_override_reason?}` → `202` with the run. `409` while another run is active; `412` when blocked or the self-backup is too old without a reason |
| `GET /instance/updates/runs/{id}` | The run with its plan and steps (`preflight`, `control_plane:<server>`, `contract`, `agents`; rollback runs `rollback:<server>`), each with state, detail and log |
| `POST /instance/updates/runs/{id}/cancel` | Before the point of no return only (`409` after) |
| `POST /instance/updates/runs/{id}/contract-ignore-host` | `{server_id, reason}`: declares an **offline** control-plane host gone for good (as `POST /servers/{id}/declare-gone` does) for this run's `contract` step (audited `self_update.contract_host_ignored` with the reason). The contract step otherwise waits (up to 30 min, then leaves the contract migrations for the next update) until every instance row and every control-plane host runs the new release. `412` for an online or non-control-plane host, `409` when the run is not waiting for its contract migrations, `422` without a reason. Runs list them in `contract_ignored_hosts` |
| `POST /instance/updates/rollback` | Back to the previous release (`412` once its contract migrations ran, or while something is Tailscale only and that release does not know it, n94) |
| `GET /instance/updates/agents` | Every server's agent: `current_version`, `target_version` (the control plane's release), `update_available`, `can_update` + `blocked_reason`, `last_update` |
| `GET/POST /servers/{id}/agent-update` | One server's agent (the server's Updates tab); `POST` updates it now (`202`, `last_update.state = updating`); `412` while that agent is being updated or an update run is in progress |

Run states: `queued`, `running`, `succeeded`, `failed`, `rolled_back`,
`cancelled`. Events (audit): `self_update.available` (system, once per
release), `self_update.update_started|rollback_started|agents_started`,
`self_update.succeeded|failed|rolled_back|cancelled`, `self_update.start`,
`self_update.rollback`, `self_update.cancel_requested`,
`self_update.settings_update`, `self_update.release_uploaded`,
`self_update.check`, `agent.update`, `agent.update.succeeded|failed`.

### Settings → Updates screen (Phase 8)

`/settings/instance/updates`:

- **Kubeify**: version, build kind, live instances (and their versions
  during an update), release source, last check, **Check now**.
- **Available release** (or "the newest release on this channel"):
  version, release date, notes link, how it was verified, and **Update to
  X.Y.Z** (the page's primary action), which opens the plan: blockers and
  notes, versions, self-backup, hosts and agent batches, images by digest,
  migrations with when they run, a reason field when the self-backup is too
  old, **Start update**.
- While a run is active it replaces that section: status, the steps as
  stages, the current step's output (live), **Cancel update** until the
  first host is replaced.
- **Rollback**: the release it returns to and **Roll back to X**, or why
  it is not possible.
- **Agents**: every server's agent version against the target, its state
  (up to date, update available, updating, failed with the reason,
  offline) and **Update agent**.
- **Channel**, **Automatic updates** (switch, days, start, length, time
  zone), **Self-backup before updates**, **Agent batches**, one **Save**.
- **Offline releases**: **Upload a release** (both files pasted).
- **History**: each run's result; a row opens the steps with their output.

### Notifications (Phase 9): routes

All under `/api/v1`, tag `notifications`. Channels and org rules need
`notification:manage`; members (`org:read`) list channel names and kinds
(`can_manage: false`, no `address`/`chat_id`/`host`/`last_error`, and
`consecutive_failures`/`last_failure_at`/`disabled_reason` are `null`).
Credentials are write-only. Every change is audited.

| Route | Purpose |
|---|---|
| `GET /notifications/catalog` | `NotificationCatalog`: `version` (1), `groups` (`deploy`, `approval`, `backup`, `certificate`, `server`, `update`, `security`, `notification`), `kinds` (`kind`, `group`, `label`, `description`, usual `severity`, `personal` — false for security kinds, which are always mailed to the account itself). |
| `GET/POST /orgs/{id}/notification-channels` | List (`{channels, can_manage}`) / add `{kind, name, settings, rate_limit_per_minute?}` → `201 NotificationChannelSaved {channel, signing_secret}`. `settings` per kind: `email` `{address}`; `slack`/`discord` `{webhook_url}`; `telegram` `{bot_token, chat_id}`; `webhook` `{url, signing_secret?}` (omitted: generated, returned once). `422` fields are `settings/<field>`; codes `required`, `invalid_url` (Slack/Discord outside their official hosts, `http` where `https` is required, user info, fragments), `address_refused` (loopback, link-local/metadata or Kubeify's private networks), `invalid_email`, `invalid_token`, `invalid_chat_id`, `invalid_secret` (24–256 characters), `not_applicable` (a field of another kind). `409` name in use. |
| `GET/PATCH/DELETE /notification-channels/{id}` | One channel / change `{name?, enabled?, rate_limit_per_minute?, settings?, rotate_signing_secret?}` (credentials replaced only when given; turning a channel on clears its failure count, but does not re-send what failed or was skipped while it was off) → `NotificationChannelSaved` / delete (`204`; its rules and delivery log go with it). |
| `POST /notification-channels/{id}/test` | Sends a test message now (also on a channel that is off) → `{ok, message}` with the receiver's answer. |
| `GET /notification-channels/{id}/deliveries`, `GET /orgs/{id}/notification-deliveries` | The delivery log, newest first: `?limit=` (1–200, default 50), `?before=` (`next_before` of the previous page: an opaque cursor of creation time and ID, since one event's deliveries share a creation time; an RFC 3339 time is accepted too and means strictly before it), `?status=` (`pending`, `sent`, `failed`, `suppressed`, `skipped`). Each row: delivery `id` (the webhook's `X-Kubeify-Delivery`), channel, `status`, `attempts`, `last_error`, `coalesced`, times, and the event (`kind`, `severity`, `title`, `link`, `occurred_at`). |
| `GET/PUT /orgs/{id}/notification-rules` | Org defaults: `{rules: [{channel_id, events, min_severity}]}`, one rule per channel. `events`: kinds (`deploy.failed`), groups (`deploy.*`) or `*`; `min_severity` `info` (default), `warning`, `error`, `critical`. `422` `unknown_event`, `duplicate`, `required`, channel `not_found`. |
| `GET/PUT /projects/{id}/notification-rules` | A project's rules (`project:read` / `notification:manage` or `project:update`), with the `org_defaults` they replace and `can_edit`. A project rule replaces the org default of that channel for the project's events; `events: []` mutes the channel for the project. Muting or narrowing an org default (fewer events, a higher `min_severity`) needs `notification:manage` (`403` with `project:update` alone; a narrowing rule already stored may be resubmitted unchanged). |
| `GET/PUT /me/notifications` | Your settings: `{email, email_events, min_severity, muted_projects, defaults, mail_configured}`; `PUT {email_events, min_severity?, muted_projects?}`. Defaults until saved: `approval.requested`, `notification.channel_disabled`. Security kinds are refused (`always_on`). You only ever get events about things you may read. |
| `GET /me/notification-deliveries` | Your own emails (same shape and paging as the delivery log). |

Delivery: transient failures (network, 408/429/5xx) are retried 10 times
with backoff from `notifications.retry_base` (15 s, doubling, at most an
hour between tries; `Retry-After` honored): about **two hours** in all,
then the delivery is `failed`. Five failed deliveries in a row turn the
channel off (`disabled_reason`, `notification.channel_disabled`), so a
receiver that is down for longer than that while events keep coming
stops receiving until someone turns the channel back on; nothing is
re-sent then (the delivery log lists what was missed). Channels send at
most `rate_limit_per_minute` (default 30) messages a minute, with one
exception: a delivery on its last attempt is sent even when the channel is
at its limit (rather than lost), so a long backlog can briefly exceed it;
personal
emails at most `notifications.email_per_minute` (6) per person and
`notifications.email_global_per_minute` (120) per instance — a person's
burst is held back (`suppressed`) and the next email says how many were.
Events with a coalesce key (server offline, disk low, certificate
expiring) repeat to a target at most once per
`notifications.coalesce_window`; the next message's `coalesced` counts
the ones held back or failed since the last message.

Event kinds: `deploy.started|succeeded|failed`, `approval.requested`,
`backup.succeeded|partial|failed|missed|restore_test_failed`,
`restore.succeeded|failed`, `certificate.expiring`, `certificate.issue_failed` (a first issuance failed three times; once until issued), `server.offline`,
`disk.low`, `update.available|succeeded|failed|automatic`,
`vulnerability.found`, `kubeify.update_available`, `security.new_sign_in|factor_added|two_factor_disabled|token_created|brute_force`,
`notification.channel_disabled`.

### Webhook payloads and signatures

A generic webhook channel POSTs JSON (`Content-Type: application/json`,
`User-Agent: Kubeify-Notifications/<version>`), redirects not followed,
2xx = delivered, 408/429/5xx = retried with backoff (`Retry-After`
honored), anything else = failed:

```jsonc
{
  "id": "0193b0c4-…",              // event ID (several deliveries share it)
  "delivery_id": "0193b0c4-…",     // also X-Kubeify-Delivery; stable across retries
  "type": "deploy.failed",         // also X-Kubeify-Event
  "version": 1,
  "severity": "error",             // info | warning | error | critical
  "occurred_at": "2026-12-03T10:15:02Z",
  "title": "shop-api: deploy #9 failed",
  "detail": "health check failed after 120 s. The previous release keeps serving.",
  "url": "https://kubeify.example.com/resources/…/deployments",
  "org_id": "…", "project_id": "…", "environment_id": "…", "resource_id": "…", "server_id": null,
  "actor": "ada@example.com",
  "coalesced": 0,                  // similar events held back before this one
  "data": { "deployment_id": "…", "number": 9, "trigger": "deploy", "error_code": "deploy_failed", "kept_previous": true }
}
```

`data` depends on the kind and never holds secrets. Headers:

| Header | Value |
|---|---|
| `X-Kubeify-Signature` | `t=<unix seconds>,v1=<hex HMAC-SHA256(signing secret, "<t>.<raw body>")>` |
| `X-Kubeify-Timestamp` | the same `t` |
| `X-Kubeify-Event` | the event kind |
| `X-Kubeify-Delivery` | the delivery ID (dedupe retries with it) |

Verify on the **raw** body, compare in constant time, and reject
timestamps more than 5 minutes away (replays):

```python
import hashlib, hmac, time

def verify(secret: str, header: str, body: bytes, tolerance: int = 300) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    t = int(parts.get("t", "0"))
    if abs(time.time() - t) > tolerance:
        return False
    mac = hmac.new(secret.encode(), f"{t}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, parts.get("v1", ""))
```

```js
import { createHmac, timingSafeEqual } from "node:crypto"

export function verify(secret, header, rawBody, tolerance = 300) {
  const parts = Object.fromEntries(header.split(",").map((p) => p.split("=", 2)))
  const t = Number(parts.t)
  if (!Number.isFinite(t) || Math.abs(Date.now() / 1000 - t) > tolerance) return false
  const mac = createHmac("sha256", secret).update(`${t}.`).update(rawBody).digest()
  const got = Buffer.from(parts.v1 ?? "", "hex")
  return got.length === mac.length && timingSafeEqual(got, mac)
}
```

The reference implementation is `kubeify_server::notify::sign::verify`.

### Notifications screens (Phase 9)

- **Settings → Notifications** (`/settings/notifications`, shown to
  `notification:manage`): **Channels** (name and kind, where it sends —
  address, chat or host, never the URL —, status: On, Off, "Failing, N in a
  row", "Off after repeated failures"; last delivery; row actions Send
  test, Edit, Turn off/on, Rotate signing secret, Delete with the name
  typed), **Add channel** (type, name, the kind's fields; a generated
  signing secret is shown once with a copy button), **What goes where**
  (each channel's events as a grouped checklist — a group's checkbox
  selects it whole — and a minimum severity), and the **Delivery log**
  (All / Failed, the receiver's error under the event, "Sent after 3
  attempts", "Held back (repeat)", Show older).
- **Project → Notifications** (`/projects/{id}/notifications`, linked from
  the project page): per channel, whether the project follows the
  organization, chooses its own events (deploy, approval and backup kinds)
  or sends nothing.
- **Account → Notifications** (`/account/notifications`): the address,
  what is emailed (security kinds are not offered: they are always on),
  minimum severity, muted projects, and the emails sent to you.

### Reason codes

`invalid_credentials`, `invalid_code`, `challenge_invalid`,
`invalid_passkey`, `invalid_token`, `invalid_setup_token`, `locked`,
`csrf`, `cross_origin`, `session_required`, `two_factor_setup_required`,
`two_factor_required`, `reauthentication_required`,
`reauthentication_failed`, `last_sign_in_method`, `email_not_verified`,
`token_invalid`, `registration_closed`, `mail_not_configured`,
`password_sign_in_disabled`, `passkeys_disabled`, `passkeys_unavailable`,
`setup_completed`, `setup_token_missing`, `would_lock_out`,
`totp_already_enabled`, `passkey_exists`, `session_revoked` (`401`: the
session was signed out while the request ran), `default_org` /
`only_org` / `projects_remain` / `cloudflare_cleanup` / `cloudflare_cleanup_stuck` / `customer_domains_remain` (`409` on org deletion),
`cloudflare_objects` / `customer_domains_remain` / `customer_domains_stuck` (`409` on Cloudflare
connection deletion),
`webhook_signature_invalid` (`401` on the GitHub webhook receiver),
deploy controls (`frozen`, `source_not_allowed`, `policy_violation`,
`quota_exceeded`, `commit_unresolved`, `self_approval`,
`approval_permission_required`, `approver_role_required`,
`request_not_pending`, `request_expired`, `already_decided`),
certificates (`key_mismatch`, `key_invalid`, `certificate_invalid`,
`certificate_not_valid_now`, `domain_not_covered`, `wildcard_needs_dns01`,
`provider_invalid`, `address_not_allowed` — field codes in `errors`),
clusters (`cluster_in_use`, `imported_cluster`, `control_plane_size`,
`environment_has_resources`, `cluster_not_ready`, `server_in_cluster`),
Tailscale (`project_has_public_access`, `project_shared_names`,
`project_tailscale_only`, `tailscale_needs_upgrade`,
`tailscale_instant_address`),
host maintenance (`run_active`),
`operation_running` (`409` on `POST /instance/cloudflare/reset-ownership`),
origin protection (`join_endpoint`, `edge_unknown`, `kubernetes_node` on
`409` from `PUT /servers/{id}/origin`),
plus
the OAuth redirect reasons above. Branch on `code` first, then `reason`.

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
  grouped by /64. Behind Cloudflare (`behind_cloudflare`, n77), when that
  address is one of Cloudflare's, the client is the one in
  `CF-Connecting-IP` (also for sessions and the audit log).
- Over the limit: `429` with code `rate_limited` and a `Retry-After` header
  (seconds). Back off for at least that long.
- Sign-in, sign-up, setup, recovery and OAuth routes have an additional
  per-client limit (`auth.rate_limit.per_minute`, default 20/min, burst 10).
- Failed sign-ins lock the account (5 failures) or client network (50)
  with doubling backoff: `429`, `reason: locked`, `Retry-After`.
- Agent endpoints (gRPC, not `/api`): enrollment 10/min per client address
  (burst 5), certificate renewal 6/h per server (burst 3), control lookups
  60/h per server; `POST /servers/{id}/ping` 30/min per caller (burst 10).
- All of these budgets are kept **per control-plane instance**, in memory:
  with several instances behind a load balancer a client can get up to one
  budget per instance. Traefik's connection caps (20 concurrent agent
  connections per address and route) are per Traefik.

## WebSockets

`GET /api/v1/jobs/{id}/events` upgrades to a WebSocket that streams JSON
`JobStreamMessage` text frames: a `snapshot` first, then `state` and
`progress` events (and a fresh `snapshot` after missed events). The server
closes with `1000` once the job is finished and `1001` on shutdown. Client
messages are ignored.

Browser handshakes must come from the dashboard's own origin: the `Origin`
header, when present, must match `server.public_base_url` or the `Host` the
request was sent to. Other origins (including `null`) get `403
permission_denied`. A handshake that carries the session cookie must send
`Origin` (browsers always do; CSRF tokens cannot be attached to WebSocket
handshakes). Non-browser clients without a cookie send no `Origin` and are
unaffected.

Live logs, deployment events, terminals and host shells re-check the
caller every `server.stream_recheck_interval` (30 s by default): once the
session or API token that opened the stream is revoked or expired, the
user is disabled, or the stream's permission (`log:read`,
`resource:read`, `terminal:open`, host-shell access) is removed, the
server closes it with `1008` and a reason starting `signed out:` or
`access revoked:` (terminals send a `closed` message first). Clients
should not reconnect automatically after a `1008`. A deployment event
stream that loses only `log:read` keeps going without `logs` messages.

Every WebSocket message type is a documented component of the OpenAPI
document (for generated client types): `JobStreamMessage`,
`DeploymentStreamMessage` (log lines: `DeploymentLogLine`),
`LogStreamMessage` (lines: `ResourceLogLine`; the search page is
`ResourceLogPage`), `TerminalServerMessage` and `TerminalClientMessage`.

### Live logs (`GET /resources/{id}/logs/live`)

Text frames, JSON `LogStreamMessage`:

- `{"type": "lines", "lines": [LogLine, ...]}` — oldest first; the first
  message carries the `tail` history (possibly empty), then new lines as
  they are stored (about a second after the container wrote them; the
  agent ships in batches). `LogLine` = `seq`, `at`, `container`,
  `replica`, `deployment_id`, `role` (`replica`/`hook`/`job`), `stream`,
  `level`, `line`.
- `{"type": "gap", "skipped": N}` — reserved for when the server could not
  keep up.

The server pings every 30 s (`server.stream_recheck_interval`, when the
caller is re-checked); client messages are ignored (close to stop). Lines are filtered like the search; secret values of the
resource's releases are already replaced by `[redacted]`.

### Terminals (`GET /resources/{id}/terminal`, `GET /servers/{id}/host-shell`)

- **Binary frames**: client → server keystrokes (raw bytes, UTF-8 from
  xterm.js); server → client terminal output (raw bytes; feed them to
  `term.write(new Uint8Array(data))`).
- **Text frames, client → server** (`TerminalClientMessage`):
  `{"type": "resize", "cols": 120, "rows": 40}`,
  `{"type": "input", "data": "ls\n"}` (text alternative to a binary
  frame), `{"type": "close"}`.
- **Text frames, server → client** (`TerminalServerMessage`):
  `{"type": "opened", "session_id", "recorded", "idle_timeout_seconds",
  "max_session_seconds"}` first; `{"type": "closed", "exit_code",
  "reason"}` when the process ends (then the server closes the socket with
  1000); `{"type": "error", "message"}` when the terminal could not be
  opened or failed.

The session closes after 15 minutes without input, after 8 hours, when the
client disconnects (the PTY is closed), when the server's agent
disconnects, or when the caller's access ends (`closed` with
`exit_code: -1` and the reason, then close code `1008`; see above). Output is throttled (1 MiB/s; 256 KiB/s when the agent is
connected to another control-plane instance and traffic is relayed).

## MCP endpoint

`POST /api/mcp` speaks the [Model Context
Protocol](https://modelcontextprotocol.io) (Streamable HTTP), so an AI
assistant can do what its user can do. It is not part of the OpenAPI
document.

**Credential.** `Authorization: Bearer` with an API token (`kbt_...`) or an
OAuth access token (`kba_...`, valid only here). The session cookie is
ignored. Without a valid token: `401` with a `WWW-Authenticate` header that
points at `/.well-known/oauth-protected-resource/api/mcp`, from which MCP
clients start the OAuth sign-in by themselves:

| Route | Purpose |
|---|---|
| `GET /.well-known/oauth-protected-resource[/api/mcp]`, `GET /.well-known/oauth-authorization-server` | Discovery (RFC 9728, RFC 8414) |
| `POST /api/oauth/register` | Dynamic client registration (RFC 7591); `https` metadata-document client IDs need none |
| `POST /api/oauth/token`, `POST /api/oauth/revoke` | Form encoded; errors are OAuth's `{error, error_description}` |
| `POST /api/v1/oauth/authorize/check`, `POST /api/v1/oauth/authorize`, `POST /api/v1/oauth/authorize/deny` | What the consent page (`/oauth/authorize`) calls; browser session only |

An approved app is an API token with `connected_app` set: it is listed and
revoked under `/me/tokens`. Rules: [security model](security.md#connected-apps-oauth-for-the-mcp-endpoint).

**Protocol.** Stateless, one JSON-RPC message per `POST`, one JSON object
per answer (no event streams, sessions or batches; `GET` and `DELETE` are
`405`). A request with a protocol version in `_meta` is served as
2026-07-28 (`server/discover`, `tools/list`, `tools/call`; the
`MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers must match the
body). Otherwise 2025-11-25, 2025-06-18 and 2025-03-26 are served
(`initialize`, `ping`, `tools/list`, `tools/call`); batches, which
2025-03-26 allows, are refused in that version too. An `Origin` other than
the dashboard's is `403`.

**Tools.** About thirty for common work (`list_resources`,
`deploy_resource`, `search_logs`, `create_backup`, ...), and five that reach
the rest of the API:

| Tool | Does |
|---|---|
| `search_operations` | finds operations by keywords or tag |
| `describe_operation` | parameters and body as JSON Schema, result, errors |
| `read_operation` | calls a `GET` operation; changes nothing, so a client may approve it once |
| `write_operation` | calls a `POST`, `PUT` or `PATCH` operation |
| `delete_operation` | calls a `DELETE` operation |

The last three take `operation_id`, `path`, `query` and (not for reads)
`body`, and refuse operations of another kind. A call runs the REST
operation as the token: same permissions, validation, limits and audit
entry (actor `api_token`). A failed call is a tool result with `isError`
and the problem document's `status`, `code`, `detail`, `errors` and
`reason`. When a connected app lacks a permission its user has, the answer
is `403` with `error="insufficient_scope"` in `WWW-Authenticate` instead,
from which clients ask the user for more access. The same connection gets
that once in 5 minutes for a permission; in between, the refusal is a tool
result that says how to reconnect, because many clients only refresh their
token and give up at a second `403`. Results are cut at 100 kB with a hint
on how to ask for less; `listResources` returns a summary of each resource,
without its configuration and files (`getResource` has them), and only IDs,
slugs, names and kinds when the summaries are too long for one answer.

**Not available:** WebSocket streams and terminals, file uploads and
downloads, audit and variable exports, account security (password,
two-factor, sessions, tokens), answering invitations, changing personal
notification settings and the AI chat. The list with
reasons is `EXCLUDED` in `crates/server/src/mcp/catalog.rs`.

## Health, readiness and metrics

| Route | Meaning |
|---|---|
| `GET /api/v1/health` (also `/healthz`) | Liveness: the process serves HTTP. |
| `GET /api/v1/ready` (also `/readyz`) | Readiness: database reachable, migrations applied, not shutting down (`503` otherwise). `?probe=<16–64 hex>`: adds `probe`, the answer to a live panel-check probe this installation stored (absent otherwise). |
| `GET /metrics` | Prometheus metrics (`telemetry.metrics`). |

`/healthz`, `/readyz` and `/metrics` are outside `/api`, so Traefik does not
route them publicly; reach them over localhost or the mesh.

## Jobs

`GET /api/v1/jobs/{id}` is always served (Phase 10): an authenticated
caller reads a job's state and progress when they may read what it belongs
to — a deployment or cron run (`resource:read`), a backup, restore test or
restore (`backup:read` on the backup), a backup retention run
(`backup.prune`, `backup:read` on the policy's resource), a certificate
order (`cert.issue`: `org:read` on the certificate's org, or
`instance:settings` for an instance certificate — the same as
`GET /certificates/{id}`), a self-backup (`instance:settings`), a
self-update run (`instance:update`), a host update run, cluster operation
or registry garbage collection (`instance:servers`). Internal kinds (mail,
notification deliveries, GitHub webhooks, certificate delivery, teardown)
and jobs of nothing Kubeify knows answer `404`. The `job_id` fields of
backups, restores, self-backups and update runs point here. Cancelling is
per operation (deployments, backups, restores, cron runs, cluster
operations, update runs each have their own `cancel` route); the generic
job cancel below is development-only.

## Development-only endpoints

With `server.dev_endpoints=true` (never in production; the server logs a
warning) these routes are mounted, for **instance admins only**:

| Route | Purpose |
|---|---|
| `POST /api/v1/jobs/{id}/cancel` | Request cancellation. |
| `GET /api/v1/jobs/{id}/events` | Job event WebSocket. |
| `POST /api/v1/dev/jobs/demo` | Enqueue a demo job (progress steps, optional failure, idempotency key); its job is readable at `GET /jobs/{id}` by instance admins. |

They are tagged `jobs` and `dev` in the OpenAPI document. Without the flag
they answer `404`.
