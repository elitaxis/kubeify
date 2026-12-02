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
- Password: `POST /me/password {current_password, new_password}` → `200
  {status, csrf_token}` (other sessions signed out; this one rotated).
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
  whose stored settings cannot be read is still listed (and returned by
  `GET`) with `settings_unreadable: true` and empty `settings`; it cannot
  be used or edited, only deleted.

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
  `mesh_auth_key_sent`; label each in plain language, security ones with a
  warning tone), "Test connection" `POST /servers/{id}/ping`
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
| `GET /mesh` | Instance mesh settings: `provider` (fixed), `overlay_cidr`, `cidr_locked` (a server has an address), `listen_port` (every node uses it), `rotation_interval_secs`, `revision`, `control_endpoints`, `control_endpoint_public` (agents still reach the control plane over the public route because no control-plane host has a mesh address yet — a bootstrap fallback, see `decisions.md`), `relay_endpoint`, `tailscale` (`login_server`, `tags`, `auth_key_set` — the key itself is never returned). |
| `PATCH /mesh` | Change `rotation_interval_secs` (0 or 3600–31622400), `overlay_cidr` (only while `cidr_locked` is false; `409` after), Tailscale `tailscale_login_server`/`tailscale_tags`/`tailscale_auth_key` (write-only; `""` clears). A different `provider` is `409`. Audited as `mesh.update` (the key only as `auth_key_changed`). |
| `GET /servers/{id}/mesh` | One server: `overlay_ip`, `public_key`, `rotation_stage` (`prepared`/`committed`/`null`), `last_rotated_at`, `endpoints`, `observed_ips`, `revision` vs `applied_revision` (`in_sync`), `relay_in_use`, `reported_at`, `peers[]` (`name`, `endpoint`, `last_handshake`, `handshake_age_secs`, `relayed`, `allowed_ips`, bytes), `control_endpoint_public` and the raw `report` (its `error` says why the node's mesh is down). Agents report every metrics interval. |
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
| `POST /resources/{id}/rollback` | `deploy:rollback` | `{"deployment_id"}` of a successful release |
| `POST /resources/{id}/restart` · `/stop` · `/start` · `/scale` | `resource:operate` | scale: `{"replicas"}` |
| `GET /resources/{id}/deploy/preview` | `resource:read` | dry-run diff vs the current release |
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

**Variable references.** A value can embed other variables:

| Syntax | Resolves to |
|---|---|
| `${{ NAME }}` | `NAME` in the effective set of the resource being deployed (falls back to the defining group/environment) |
| `${{ environment.NAME }}` | the environment-level `NAME` |
| `${{ shared.GROUP.NAME }}` | `NAME` in the shared group `GROUP` (project group first, then org group) |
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
sources; `building`/`pushing` arrive with builds), or `failed` /
`cancelled`. `stages[]` lists `queued, build, push, roll_out, healthy`
with `state` (`pending`, `running`, `succeeded`, `failed`, `skipped`,
`cancelled`), timestamps and the last message (`roll_out` messages read
like `health: waiting for the new replicas to become healthy`).
`error_code` on failure: `health_check_failed`, `pre_deploy_failed`,
`post_deploy_failed`, `image_pull_failed`, `policy_violation:<rule>`,
`edge_failed`, `agent_unavailable`, `cancelled`, …; `kept_previous: true`
means the previous release kept serving.

### Resource screens (Phase 3)

Guide for the dashboard (spec §12: Project > Environment > Resource, tabs
Overview, Deployments, Logs, Terminal, Environment, Domains, Settings).

- **Environment page / resource list**: `GET
  /environments/{id}/resources`. Each row: name, kind, status dot from
  `status.state` (`running` green, `degraded` amber, `failed` red,
  `stopped` grey) and `status.summary` ("Running, 2 of 2 healthy"),
  current release number, published ports (`ports[]`). Empty state: one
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
`only_org` / `projects_remain` (`409` on org deletion), plus the OAuth
redirect reasons above. Branch on `code` first, then `reason`.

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
