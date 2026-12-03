# API conventions

The REST and WebSocket API of `kubeify-server`. The dashboard and the CLI use
this same API; nothing the UI does is meant to be impossible through it. The
authoritative reference for every route and schema is the OpenAPI document;
this page covers the conventions that apply to all of them.

> **Phase 1 status:** authentication (setup, sessions, passwords, TOTP,
> passkeys, OAuth/OIDC, API tokens), authorization, audit, mail and secrets
> encryption are built. Unauthenticated job routes are only mounted in
> development (see [Development-only endpoints](#development-only-endpoints)).
> The dashboard's step-by-step contract is in
> [Frontend integration](#frontend-integration).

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
    names it (e.g. `requires 'project:create'`);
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
(`project:read`, *not* `audit:read`) reads the same log for one project:
deploys and their outcomes, rollbacks, restarts/scales, resource
create/update/delete/restore, variable and shared-group changes,
databases, scheduled jobs, environments and the project itself, and
(Phase 4) deploy requests and approvals (`deployment_request.*`,
`deployment_approval.*`, `approval.*`). Reads of secrets
(`variable.reveal`, `secret.read`) and terminals are not activity. Items
(`ActivityItem`) carry `id`, `occurred_at`, `action`, `actor {type,
label}`, `target {type, id, label}`, `environment_id` and a `metadata`
object limited to non-secret keys (`deployment_id`, `number`, `trigger`,
`error_code`, `kept_previous`, `replicas`, `source_deployment_id`, `name`,
`kind`, `count`) — no IP, user agent, request ID or diff. Events in
environments the caller cannot read are left out (an environment-scoped
member sees only theirs). Paging: `limit` (1–100, default 40), opaque
`cursor` (`next_cursor`), optional `environment_id`.

## Route overview (Phase 1–2)

| Area | Routes |
|---|---|
| Me | `GET /me/permissions`, `GET /permissions` |
| Orgs | `GET/POST /orgs` (create: instance admins), `GET/PATCH/DELETE /orgs/{org_id}` |
| Projects | `GET/POST /orgs/{org_id}/projects`, `GET/PATCH/DELETE /projects/{id}`, `POST /projects/{id}/restore` |
| Environments | `GET/POST /projects/{id}/environments`, `GET/PATCH/DELETE /environments/{id}`, `POST /environments/{id}/restore` |
| Members | `GET/POST /orgs/{org_id}/members`, `PATCH/DELETE /memberships/{id}` |
| Roles | `GET/POST /orgs/{org_id}/roles`, `GET/PUT/DELETE /roles/{id}` (custom roles only for writes) |
| Invites | `GET/POST /orgs/{org_id}/invites`, `DELETE /invites/{id}`; acceptance is part of authentication |
| Audit | `GET /orgs/{org_id}/audit[/export]`, `GET /instance/audit[/export]` |
| Instance | `GET/PATCH /instance/settings`, `GET/PUT/DELETE /instance/mail`, `POST /instance/mail/test`, `POST /instance/keys/rotate` |
| Setup | `GET/POST /setup` |
| Sign-in (public) | `GET /auth/session`, `GET /auth/providers`, `POST /auth/login`, `POST /auth/login/mfa`, `POST /auth/login/mfa/passkey`, `POST /auth/passkey/options`, `POST /auth/passkey/verify`, `POST /auth/logout` |
| Sign-up and recovery (public) | `POST /auth/signup`, `POST /auth/email/verify`, `POST /auth/email/resend`, `POST /auth/password/forgot`, `POST /auth/password/reset` |
| OAuth/OIDC (public) | `POST /auth/oauth/{slug}/start`, `GET /auth/oauth/{slug}/callback` |
| Account | `GET/PATCH /me`, `POST /me/email/verification`, `POST /me/password`, `POST/DELETE /me/totp`, `POST /me/totp/confirm`, `POST /me/recovery-codes`, `GET/POST /me/passkeys`, `POST /me/passkeys/options`, `PATCH/DELETE /me/passkeys/{id}`, `GET /me/identities`, `DELETE /me/identities/{id}`, `GET /me/sessions`, `DELETE /me/sessions/{id}`, `POST /me/sessions/revoke-all`, `GET/POST /me/tokens`, `DELETE /me/tokens/{id}`, `POST /me/invites/accept` |
| Sign-in administration | `GET/PATCH /instance/auth`, `GET/POST /instance/auth/providers`, `GET/PATCH/DELETE /instance/auth/providers/{id}` |
| Servers (Phase 2) | `GET /servers[?include_removed=true]`, `GET/PATCH/DELETE /servers/{id}`, `GET /servers/{id}/metrics[?since=&limit=]`, `GET /servers/{id}/events[?limit=]`, `POST /servers/{id}/ping` |
| Join tokens (Phase 2) | `GET/POST /join-tokens`, `DELETE /join-tokens/{id}` |
| Mesh and firewall (Phase 2b) | `GET/PATCH /mesh`, `GET /servers/{id}/mesh`, `POST /servers/{id}/mesh/rotate`, `GET /servers/{id}/firewall` |

All under `/api/v1`; the OpenAPI document has the schemas. Notes:

- Creating an invite returns the single-use `token` and an `accept_url`
  (`{server.public_base_url}/invite#token=kbi_...`; the token is in the URL
  fragment so it never reaches server or proxy logs) exactly once; the
  server keeps only its SHA-256. With a mail provider and
  `server.public_base_url` configured the invite is also emailed.
- Mail settings never return secrets (`password_set`, `resend_api_key_set`
  instead); omit the password/API key on update to keep the stored one.
  `POST /instance/mail/test` sends synchronously and reports provider
  errors as `503 unavailable`.
- Routes that store secrets answer `503` when no master key is configured
  (`secrets.master_key_file`).
- **Servers** (Phase 2): reads need `instance:servers` or an org-level
  `server:read` (every built-in org role has it; the pool is shared by all
  orgs for now); changes need `instance:servers`. `POST /join-tokens`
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
   - `/login?error=<reason>`: `oauth_denied`, `oauth_invalid_state`,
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
  including `disabled`. Errors: `403 reason: registration_closed`; `412
  reason: mail_not_configured`.
- Email links: `/verify-email#token=kbv_...` → `POST /auth/email/verify
  {token}` → `200 {status: "verified"}` or `412 reason: token_invalid`.
  `/reset-password#token=kbr_...` → `POST /auth/password/reset {token,
  password}` → `200 {status: "password_reset"}`, then sign in. Tokens are
  in the URL fragment: read `location.hash`, never send it in a query.
- `POST /auth/password/forgot {email}` and `POST /auth/email/resend
  {email}` → always `202` (mail is throttled per address and per network;
  the answer never changes). A reset revokes the user's API tokens.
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
  get `422` with code `permission_not_held`); `DELETE /me/tokens/{id}`. While the instance requires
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
- `DELETE /orgs/{id} {confirm, new_default_org_id?}`: the default org is
  refused with `409 reason: default_org` unless `new_default_org_id` names
  its successor (instance admins).
- Custom roles: `PUT /roles/{id}` never changes the key (omit it or repeat
  it; a different one is `422 key_immutable`).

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
  provider and `client_secret_set` (the secret is never returned; omit it
  on `PATCH` to keep it). Delete with `{"confirm": "<slug>"}`. A provider
  whose stored settings (or kind) cannot be read by this release is still
  listed (and returned by `GET`) with `settings_unreadable: true`; its
  `settings` are then the defaults, not the stored values (which are never
  returned), and `kind` is `null` if the stored kind is unknown. It is not
  offered on the sign-in page, cannot be used, and `PATCH` answers `409`
  with reason `settings_unreadable`; only delete it.

### Servers screen (Phase 2)

- List: `GET /servers` → `status` (`pending` = enrolled, never connected;
  `online`; `offline`), `is_control_plane`, `labels`, `facts` (OS, kernel,
  CPU, memory, disk, Docker state/version, containerd, time sync, uptime),
  `metrics` (latest sample: CPU %, load, memory, disk, Docker disk usage
  when measured), `cert_not_after`, `last_seen_at`, `connected_since`,
  `connected_to` (control-plane instance). Poll it (e.g. every 10 s);
  heartbeats are not pushed over WebSocket yet.
- Add server: `POST /join-tokens {server_name?, labels?, ttl_seconds?,
  join_address?}` → show `command` once with a copy button, the expiry
  (`expires_at`) and the CA fingerprint (`ca_fingerprint`) the agent will
  pin. Then poll the list until a server with that name appears. The
  command passes the token as `KUBEIFY_JOIN_TOKEN` (never as an argument):
  `curl -fsSL '<install.sh>' | KUBEIFY_JOIN_TOKEN='kbj1_…' sh -s --
  --version X join --server '<address>'`. A server that enrolls but never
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
  (`round_trip_ms`, `relayed_by`), rename/labels `PATCH /servers/{id}
  {name?, labels?}` (`409` when the name is taken, also when two renames
  race), remove `DELETE /servers/{id} {"confirm": name}` (explain: the
  agent stops, workloads are not touched, run `kubeify uninstall` on the
  server to remove the agent files; joining it again needs a new token). A
  control-plane host cannot be removed: `409` with `reason:
  control_plane_server` — do not offer Remove for it.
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
| `GET /servers/{id}/firewall` | `report`: `managed`, `backend` (`nftables`/`ufw`/`firewalld`), `ruleset` (text), `applied_at`, `drift` + `drift_detail`, `error`; `last_error` (why the last apply failed — the agent kept the previous rules and retries every 30 s; `null` when fine); `control_endpoint_public`; `reported_at`. Reported every five metrics intervals. |

UI notes: show per server the overlay IP, a peer table with handshake age
(stale > 3 minutes is a problem) and a "relay" badge, `in_sync`, and the
firewall state with a drift warning; instance settings get a Mesh section
(CIDR read-only once locked, rotation interval, Tailscale key as a
write-only field).

### Deployments (Phase 3): routes

All need an authenticated caller; permissions are checked on the resource
(or environment/group) through the central policy; every mutation is
audited.

| Route | Permission | Notes |
|---|---|---|
| `GET/POST /environments/{id}/resources` | `resource:read` / `resource:create` | create: `kind`, `name`, `slug?`, `placement {server_id? , labels}`, `spec`, `registry?`, `files [{path, content}]` |
| `GET/PATCH/DELETE /resources/{id}`, `POST …/restore` | `resource:read` / `resource:update` / `resource:delete` | PATCH replaces `spec` as a whole; DELETE needs `{"confirm": "<slug>"}` |
| `PUT/DELETE /resources/{id}/registry-credentials` | `resource:update` | password write-only |
| `POST /resources/{id}/files/reveal` | `env:read_secret` | audited |
| `GET /resources/{id}/containers` | `resource:read` | live status (asks the server) |
| `POST /resources/{id}/deploy` · `/redeploy` | `deploy:create` | body optional: `{"idempotency_key"}`; `202` + deployment |
| `POST /resources/{id}/rollback` | `deploy:rollback` | `{"deployment_id"}` of a successful release whose images are kept (`rollback_available` on deployments; `409` otherwise) |
| `POST /resources/{id}/restart` · `/stop` · `/start` · `/scale` | `resource:operate` | scale: `{"replicas"}` |
| `GET /resources/{id}/deploy/preview` | `resource:read` | dry-run diff vs the current release; inline compose files add `diff.compose`: per service `{name, change: added/removed/changed, fields: {image, ports, env, volumes, command, entrypoint}}` |
| `GET /resources/{id}/deployments` | `resource:read` | newest first; `?before=&limit=` |
| `GET /deployments/{id}`, `…/diff?against=` | `resource:read` | variable values need `env:read` |
| `GET /deployments/{id}/logs?after=` | `log:read` | |
| `POST /deployments/{id}/cancel` | `deploy:cancel` | |
| `GET /deployments/{id}/events` (WebSocket) | `resource:read` | `snapshot`, `progress`, `logs` messages |
| `GET/POST /{environments,resources,variable-groups}/{id}/variables` | `env:read` / `env:write` | secrets always masked |
| `…/variables/import` · `…/export?reveal=` · `…/history` | `env:write` / `env:read` (+`env:read_secret`) | |
| `PATCH/DELETE /variables/{id}`, `POST …/reveal` | `env:write` / `env:read_secret` | reveal audited |
| `GET /resources/{id}/variables/resolved` | `env:read` | effective set with sources + errors |
| `GET/POST /orgs/{id}/variable-groups`, `GET/PATCH/DELETE /variable-groups/{id}` | `env:read` / `env:write` at the group's level | DELETE needs `confirm` |
| `GET/PUT /resources/{id}/variable-groups` | `env:read` / `env:write` | ordered `group_ids` |
| `GET /servers/{id}/ports`, `PUT …/port-range` | pool read / `instance:servers` | owners named only when visible |

### Builds (Phase 3): routes

| Route | Permission | Notes |
|---|---|---|
| `GET /resources/{id}/git` | `resource:read` | `repository {url, ref, transport, host, port}`, `credentials {kind, public_key, fingerprint, https_user, created_at}` (never the secret), `host_key_state` (`not_applicable`, `not_recorded`, `recorded`), `host_keys[]`, `hint` |
| `POST /resources/{id}/git/deploy-key` | `resource:update` | generates or rotates the ed25519 deploy key; `201 {public_key, fingerprint, replaced}`; audited `resource.git.deploy_key.generate`/`.rotate` |
| `PUT /resources/{id}/git/token` | `resource:update` | `{token, username?}` for HTTPS repositories (write-only; default user `x-access-token`) |
| `DELETE /resources/{id}/git/credentials` | `resource:update` | |
| `POST /resources/{id}/git/check` | `resource:update` | resolves the ref on a build server now: `{ok, code?, message?, commit?, host_key_fingerprints[], host_keys_recorded, server_id?}`; records host keys on first use; audited |
| `POST /resources/{id}/build-cache/clear` | `resource:update` | `202`; clears the resource's caches on every server that built it |
| `GET/PUT /environments/{id}/build-settings` | `project:read` / `settings:manage` | `{builds_on_app_servers}`: allow builds on the resources' own servers |
| `POST /environments/{id}/compose/validate` | `resource:create` | dry run: `{compose, path?, repository?}` → `{valid, services[], volumes[], errors[], unknown_variables[]}` (always `200`) |
| `GET /orgs/{id}/git-host-keys`, `POST …/forget` | `provider:manage` | forget: `{host, port?, confirm: host}`; the next fetch records the host's keys again |
| `GET/PUT /orgs/{id}/registry` | `provider:manage` | `{mode: managed\|external, external_url?, external_username?, external_password? (write-only)}` |
| `GET/PUT /instance/registry`, `POST …/ensure` | `instance:servers` | managed registry: `enabled`, `server_id` (null = control-plane host), `port` (8447), `address`, `running_on`, `tls_not_after`, `last_error`, `gc_*` |
| `GET/POST /instance/registry/gc` | `instance:servers` | GET: dry run (`delete[]` as `repository:tag`); POST: run now (`202 {job_id}`) |

Source and build settings are part of the resource spec (`PATCH
/resources/{id}`):

```json
{"source": {"type": "dockerfile",
            "repository": {"type": "git", "url": "git@git.example.com:acme/api.git", "ref": "main"},
            "dockerfile": "docker/Dockerfile", "context": ".",
            "build_args": {"NODE_ENV": "production"}, "target": "prod"},
 "build": {"server_id": null, "allow_app_server": false, "cache_mb": 4096,
           "timeout_seconds": 1800, "platforms": ["linux/amd64"]}}
```

`{"type": "git", "url": …, "ref": …, "dockerfile": …, …}` is the same
build with the repository inline. Compose: `{"type": "compose",
"repository": {…}, "path": "deploy/compose.yaml"}` or `{"type": "compose",
"inline": "services: …"}`, plus `"services": {"web": {"domains": [...]}}`
(stored; routing arrives with Phase 5). A compose resource takes its
command, ports, volumes, health checks and replicas from the file (setting
them on the resource is `422 compose_spec_fields`); scale it in the file
(`POST …/scale` is `409`). `{"type": "github"}` repositories are reserved
for Phase 4 (`422 source_not_supported`). Errors: `git_url_*`,
`git_ref_invalid`, `repo_path_invalid`, `build_arg_invalid`,
`build_target_invalid`, `platform_unknown`, `compose_*`,
`policy_violation:<rule>`.

**Variable references.** A value can embed other variables:

| Syntax | Resolves to |
|---|---|
| `${{ NAME }}` | `NAME` in the effective set of the resource being deployed (falls back to the defining group/environment) |
| `${{ environment.NAME }}` | the environment-level `NAME` |
| `${{ shared.GROUP.NAME }}` | `NAME` in the shared group `GROUP` (project group first, then org group); the group must be attached to the resource being resolved (`reference_group_not_attached` otherwise), and writing a reference to a group you cannot read is refused (`reference_group_forbidden`) |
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
`source_type`, `build_server_id` and `built_images` (pinned references;
only on deploys that built); rollbacks and redeploys reuse the stored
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
`port_conflict`, …; `kept_previous: true`
means the previous release kept serving.

### Resource screens (Phase 3)

Guide for the dashboard (spec §12: Project > Environment > Resource, tabs
Overview, Deployments, Logs, Terminal, Environment, Domains, Settings).

- **Environment page / resource list**: `GET
  /environments/{id}/resources`. Each row: name, kind, status dot from
  `status.state` (`running` green, `degraded` amber, `failed` red,
  `stopped` grey) and `status.summary` ("Running, 2 of 2 healthy"),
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
  in forms, reveal on demand), labels, hooks, drain/stop grace, rollback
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
  `GET /servers` filtered to online; default "Any build server
  (role=builder)"), "Allow building on this app's server" switch, cache
  size, timeout, platforms (token input), "Clear build cache". Explain in
  one line that builds never run on the app's server unless allowed.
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
| `POST /resources/{id}/containers/{name}/actions` | `{"action": "start"\|"stop"\|"restart"\|"remove"}`; `remove` needs `"confirm": "<container name>"` [`resource:operate`] |
| `GET /resources/{id}/volumes` | volumes the file browser can open (+ `writable`) [`volume:read`] |
| `GET /resources/{id}/volumes/{volume}/files?path=` | list a directory (≤ 1000 entries; `kind` `file`/`dir`/`symlink`/`other`; symlink `target` shown, never followed) [`volume:read`] |
| `GET …/files/content?path=[&download=true]` | file bytes: preview ≤ 1 MiB (`x-kubeify-truncated`), download ≤ 4 MiB (`413` above) [`volume:read`] |
| `PUT …/files/content?path=` | write a file (raw body ≤ 1 MiB, parents created) [`volume:write`] |
| `DELETE …/files?path=`, `POST …/directories?path=` | delete (recursive) / create a directory [`volume:write`] |
| `GET /databases/catalogue` | engines and versions (images pinned by digest) |
| `GET`/`POST /environments/{id}/databases` | list / create (`engine`, `version`, `placement`, `limits`, `deploy`) [`resource:read` / `resource:create`] |
| `GET /databases/{id}` | engine, version, status, connection (password `****`), `reference` (`${{ slug.DATABASE_URL }}`), backup hook [`resource:read`] |
| `POST /databases/{id}/connection/reveal` | the same with password and URLs in clear [`env:read_secret`; audited `secret.read`] |
| `PUT /databases/{id}/exposure` | `{"public": true, "confirm": "<slug>", "host_port"?}` / `{"public": false}`; answers with the deployment applying it (`deployment_id`) or, in a protected environment, the deployment request (`deployment_request_id`) and, when public, a warning; a refused deploy (`409` in flight, `412` frozen, policy, quota) leaves the exposure unchanged [`resource:update` + `deploy:create`] |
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
  click. Backups: show "Backups arrive with Phase 7" and the `backup.hook.method`.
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
| `POST /github/webhooks/{app_id}` | **public** (GitHub) | `X-Hub-Signature-256` HMAC required (`401`, reason `webhook_signature_invalid`); `202 {"result":"queued"}`, `200 {"result":"duplicate"}` for a known `X-GitHub-Delivery` or a signed body seen before (90 days), `200 {"result":"pong"}` for `ping`; `422 delivery_stale` for a `push`/`pull_request` older than 90 days; bodies up to 25 MB (`413` beyond); `429` past 600/min per client address or per app; `503` while too many deliveries are being read |
| `GET /orgs/{org_id}/github/apps` · `GET /github/apps/{id}` | members | `state` `pending`/`active`, `webhook_url`, `install_url`; never credentials |
| `POST /orgs/{org_id}/github/apps/manifest` | `provider:manage` | `{name?, organization?, web_url?, api_url?}` → `201 {app, post_url, manifest, state, expires_at}`; `409` without `server.public_base_url` |
| `POST /github/apps/manifest/complete` | `provider:manage` | `{state, code}` from the redirect → the active app; `404` unknown/expired/used state; `503` GitHub refused the code |
| `POST /orgs/{org_id}/github/apps` | `provider:manage` | import an existing app `{app_id, private_key, webhook_secret, web_url?, api_url?}` (checked with `GET /app`) |
| `PUT /github/apps/{id}/credentials` | `provider:manage` | `{private_key?, webhook_secret?}` (write-only) |
| `DELETE /github/apps/{id}` | `provider:manage` | `{"confirm": "<slug>"}` (`204`); its active previews are torn down first |
| `GET /orgs/{org_id}/github/installations` | members | installation `id` is what resource sources use; `repository_count`, `account_url` (on the app's GitHub host) |
| `POST /github/apps/{id}/installations/sync` | `provider:manage` | re-list installations and repositories from GitHub |
| `GET /github/installations/{id}/repositories` · `POST …/repositories/sync` | members · `provider:manage` | cached list; sync asks GitHub |
| `GET /github/apps/{id}/deliveries[?before=&limit=]` · `GET /github/deliveries/{id}` · `POST /github/deliveries/{id}/redeliver` | `provider:manage` | state `queued`/`processed`/`ignored`/`failed` with a `result` line; the single-delivery read includes `payload`; redeliver → `202` |
| `GET/PUT /environments/{id}/github/preview-settings` | `project:read` · `settings:manage` (+ `env:read_secret` for `include_secrets`) | `{enabled, include_secrets, fork_previews, max_previews 1–50, ttl_hours 1–720}`; `409` on a preview environment |
| `GET /environments/{id}/github/previews` | `project:read` | previews of a template: `state` `active`/`closed`/`expired`/`skipped`, `note` (why a preview was skipped, e.g. quotas), `environment_id`, `pull_request_url` (on the app's GitHub host) |
| `GET /deployments/{id}/commit-statuses` | `resource:read` | the commit statuses Kubeify reports for the deployment: `state`, `description`, `reported_state`/`reported_at` (what GitHub last accepted), `last_error`, `commit_url` |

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
  `github_installation.sync`, `github_delivery.redeliver`,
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
| `GET /resources/{id}/domains` | `{domains: [DomainView], ports, compose, routing}`: the resource's domains, the container ports a domain may target (empty for compose: any port of the chosen service), and the routing state of its server (`revision`, `applied_revision`, `in_sync`, `last_error`, `front_door`, `published`, `warnings`, `public_address`). |
| `POST /resources/{id}/domains` | `DomainRequest`: `hostname` (exact or `*.base`), `path_prefix` (`/`), `strip_prefix`, `target_port` (default: the first port), `component` (compose service, required for compose), `https_redirect` (default `true`), `www_redirect` (`none`, `www_to_apex` on the apex, `apex_to_www` on the www name), `request_headers`/`response_headers` (`{name: value}`, empty value removes), `ip_allowlist` (IPs/CIDRs), `rate_limit` (`{average, burst}` or `null`), `basic_auth: [{username, password?}]` (replaces the list; omit a stored user's password to keep it). `201` + `DomainView`; `409` name/path taken (also by another org's domain, a www alias, or the panel domain); `422` per-field codes (`domain_reserved`, `path_prefix_invalid`, `port_not_exposed`, `header_forbidden`, `header_value_invalid`, `cidr_invalid`, `rate_limit_invalid`, `www_redirect_invalid`, `username_invalid`, `password_length`, …; nested fields like `ip_allowlist/2`, `basic_auth/0/password`). |
| `GET/PUT/DELETE /domains/{id}` | One domain; PUT replaces it (same body as POST). DELETE `204`. Views never contain password hashes (`basic_auth_users` only); `url` is the domain's URL, `www_alias` the name that redirects to it, `kind` `custom`/`generated`/`preview`. |
| `GET /domains/{id}/dns` | DNS hint: `{hostname, resolved, expected, status, message}` with `status` `ok` / `mismatch` / `unresolved` / `unknown`. A hint only; nothing blocks on it. Wildcards are probed with `kubeify-dns-check.<base>`. |
| `POST /resources/{id}/domains/dns-check` | Same for a name not saved yet (`{hostname}`). |
| `GET/PUT /instance/routing` | `panel_domain`, `bootstrap_disabled`, `preview_base_domain`, `sslip_enabled`, `sslip_suffix`. PUT: omitted fields unchanged, `""` clears a name (clearing the panel domain re-enables the bootstrap port). `bootstrap_disabled: true` needs `confirm` (the panel domain) and a passing panel check, else `422` / `412 precondition_failed`. |
| `POST /instance/routing/panel-check` | `{panel_domain, dns, certificate, https_ok, ready, message}`: DNS hint against the control-plane hosts, the certificate state (`valid` counts only when delivered to every control-plane Traefik) and `GET https://<panel>/api/v1/ready` from the control plane. |
| `GET/PUT /orgs/{id}/routing` | `{preview_base_domain}`: the org's wildcard base for generated names (`null`: the instance's). |
| `GET/PUT /environments/{id}/routing` | `{auto_domains}`: every app and service with a TCP port gets a generated name. Turning it off keeps existing names. |
| `GET/PUT /servers/{id}/routing` | The server's routing state (as in the domain list); PUT `{public_address}` overrides the address used for DNS hints and sslip.io-style names (`null`: detected). |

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
- **Environment → Settings → Domains**: the generated-domains switch.
- **Server → Settings → Domains and edge router** (instance admins): the
  edge's state (revision, published ports, front door) and the public
  address override.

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
| `GET`/`POST /orgs/{org}/certificates`, `GET`/`POST /instance/certificates` | List; order an ACME certificate: `domains` (1–100, `*.` allowed), `challenge` (`http-01` default, `dns-01`; wildcards always DNS-01 → `422 wildcard_needs_dns01` if `http-01` is asked), `dns_provider_id`, `key_type`, `name`. `201` with `{certificate, warnings}`; issuance runs in the background. |
| `POST /orgs/{org}/certificates/upload`, `POST /instance/certificates/upload` | Upload `{name, chain_pem, key_pem, domains}`; `422` codes on the field: `certificate_invalid` (`chain_pem`), `key_invalid`/`key_mismatch` (`key_pem`), `certificate_not_valid_now`, `domain_not_covered` (`domains`). Expiring within 30 days is accepted with a warning. |
| `GET`/`PATCH`/`DELETE /certificates/{id}` | Detail (adds `chain_pem`); rename or reassign an uploaded certificate's names; delete with `{"confirm": "<name>"}`. |
| `POST /certificates/{id}/renew` | Renew now / retry now (ACME). `202`; `409` for uploads or while an order runs; `429 rate_limited` within a minute of the last change. |
| `GET /orgs/{org}/certificates/status?hostnames=a,b`, `GET /instance/certificates/status?hostnames=…` | Per name: `state` (`valid`, `expiring`, `issuing`, `failed`, `pending`, `none`), `certificate` (`id`, `name`, `source`, `issuer`, `not_after`, `instance`), `reason`, `next_attempt_at`, `deliveries` (`server_id`, `target`, `applied`, `error`). |
| `GET /dns-providers/kinds` | Provider kinds and their fields (`config` or write-only `credentials`). |
| `GET`/`POST /orgs/{org}/dns-providers`, `GET`/`POST /instance/dns-providers` | List; add `{name, kind, zones, config, credentials}` (`409` for a duplicate name; `422 provider_invalid`, `address_not_allowed` for an org's RFC 2136 server on a refused address). Views carry `credentials_set` (field names only) and the last test result. |
| `GET`/`PATCH`/`DELETE /dns-providers/{id}` | Detail; change (`credentials` replaced only when given); delete with `{"confirm": "<name>"}`. |
| `POST /dns-providers/{id}/test` | Checks the credentials (Cloudflare/Route 53 list zones; RFC 2136 adds and removes a `_kubeify-test` TXT record in the first zone) → `{ok, message}`, also stored on the provider. |

Unauthenticated, outside `/api`: `GET /.well-known/acme-challenge/{token}`
(the HTTP-01 responder; `text/plain` key authorization or `404`).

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
  issuance switch, Save), *Instance certificates* (panel domain,
  instance-wide wildcards) and instance *DNS providers*, same components.
- **Domains tab**: `<CertStatus hostname orgId />`
  (`web/src/components/certs/cert-status.tsx`) shows one name's status;
  `CertStatusView` renders an already loaded status.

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
`only_org` / `projects_remain` (`409` on org deletion),
`webhook_signature_invalid` (`401` on the GitHub webhook receiver),
deploy controls (`frozen`, `source_not_allowed`, `policy_violation`,
`quota_exceeded`, `commit_unresolved`, `self_approval`,
`approval_permission_required`, `approver_role_required`,
`request_not_pending`, `request_expired`, `already_decided`),
certificates (`key_mismatch`, `key_invalid`, `certificate_invalid`,
`certificate_not_valid_now`, `domain_not_covered`, `wildcard_needs_dns01`,
`provider_invalid`, `address_not_allowed` — field codes in `errors`), plus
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
  grouped by /64.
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

The server pings every 30 s; client messages are ignored (close to
stop). Lines are filtered like the search; secret values of the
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
client disconnects (the PTY is closed), or when the server's agent
disconnects. Output is throttled (1 MiB/s; 256 KiB/s when the agent is
connected to another control-plane instance and traffic is relayed).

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

They are tagged `jobs` and `dev` in the OpenAPI document. Jobs are not yet
scoped to an org, so these stay dev-only until they are; the demo route
stays dev-only for good. Without the flag they answer `404`.
