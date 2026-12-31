//! `/api/v1` handlers and the OpenAPI document generated from them.
//!
//! Routes are registered through `utoipa-axum`, so the axum router and the
//! OpenAPI paths come from the same declarations and cannot drift.
//! `kubeify-server openapi` prints the document; it is committed as
//! `openapi/openapi.json` (a test fails when that file is stale) and served
//! at `GET /api/v1/openapi.json`.

pub mod account;
pub mod activity;
pub mod attention;
pub mod audit;
pub mod auth;
pub mod auth_admin;
pub mod backups;
pub mod build_capacity;
pub mod build_contexts;
pub mod build_insights;
pub mod builds;
pub mod certs;
pub mod chat;
pub mod cloudflare;
pub mod cloudflare_dns;
pub mod clusters;
pub mod common;
pub mod containers;
pub mod cron;
pub mod custom_hostnames;
pub mod databases;
pub mod deploy_controls;
pub mod deployments;
pub mod detect;
pub mod github;
pub mod github_runner_analytics;
pub mod github_runners;
pub mod hostmaint;
pub mod image_updates;
pub mod instance;
pub mod jobs;
pub mod kubernetes;
pub mod logs;
pub mod me;
pub mod members;
pub mod mesh;
pub mod middlewares;
pub mod notifications;
pub mod oauth_server;
pub mod orgs;
pub mod origin;
pub mod projects;
pub mod resources;
pub mod routing;
pub mod self_backup;
pub mod self_update;
pub mod servers;
pub mod system;
pub mod terminal;
pub mod variables;
pub mod vulnscan;

use std::sync::OnceLock;

use axum::Router;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::error::{ErrorCodeSchema, FieldErrorSchema, Problem};
use crate::state::AppState;

/// Base OpenAPI document (info, tags, shared components).
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "Kubeify API",
        description = "REST and WebSocket API of the Kubeify control plane.\n\n\
            Errors are RFC 9457 `application/problem+json` documents with a stable `code` \
            (see the `ErrorCode` schema), optional per-field `errors`, and the request's \
            `request_id` (also returned in the `x-request-id` header).\n\n\
            Authentication: a browser session (`__Host-kubeify_session` cookie; unsafe \
            requests must echo the CSRF cookie in `X-CSRF-Token`) or an API token \
            (`Authorization: Bearer kbt_...`). Endpoints tagged `auth` are public (setup, \
            sign-in, sign-up, recovery).\n\n\
            Endpoints tagged `me`, `account`, `orgs`, `projects`, `members`, `audit`, \
            `instance`, `servers`, `resources`, `deployments`, `variables` and `builds` require an authenticated caller (`401 unauthenticated` otherwise); every \
            permission check goes through one policy function and fails with \
            `403 permission_denied` naming the missing permission, or `404` when the caller \
            may not know the object exists. Every mutation is recorded in the audit log.\n\n\
            `GET /jobs/{id}` needs an authenticated caller allowed to read the object the \
            job belongs to (a deployment, backup, restore, retention run, cron run, \
            resource teardown, certificate order, self-backup, update run or cluster operation). The other `jobs` routes and `dev` routes are served only \
            when `server.dev_endpoints` is enabled, and need an instance admin.",
        license(name = "MIT", identifier = "MIT"),
    ),
    tags(
        (name = "system", description = "Health, readiness, version and API metadata."),
        (name = "auth", description = "First-admin setup, sign-in (password, second factor, passkeys, OAuth/OIDC), sign-up, email verification, password reset, the current session."),
        (name = "chat", description = "AI chat using personal provider settings. Requires a browser session. Only the owner can add messages to an organization thread."),
        (name = "account", description = "The signed-in user's profile, password, two-factor, passkeys, linked identities, sessions and API tokens."),
        (name = "me", description = "The caller's effective permissions and the permission catalogue."),
        (name = "orgs", description = "Organizations."),
        (name = "projects", description = "Projects and environments (soft delete with a recovery window)."),
        (name = "members", description = "Role assignments, custom roles and invites."),
        (name = "audit", description = "The append-only audit log: filtered listing and export."),
        (name = "instance", description = "Instance administration (instance admins): settings, mail, encryption keys."),
        (name = "servers", description = "The server pool: servers enrolled with join tokens, their health (facts, metrics, events), join tokens. Reads need `instance:servers` or an org-level `server:read`; changes need `instance:servers`."),
        (name = "resources", description = "Apps, services and volumes in an environment (databases and cron jobs arrive later): configuration, placement on one server, published host ports, registry credentials, file mounts, container status. Soft delete with a recovery window."),
        (name = "deployments", description = "Deploy, redeploy, roll back, restart, stop, start and scale; deployment history with stages, timing, config diffs and logs; cancellation; live events over WebSocket."),
        (name = "variables", description = "Environment variables of environments, resources and shared groups: references, build/runtime flags, secrets (encrypted, masked, audited reveals), `.env` import/export, change history."),
        (name = "builds", description = "Builds: Git deploy keys and HTTPS tokens, pinned SSH host keys (trust on first use), connection checks, compose validation (dry run), environment build settings, build cache, the Kubeify-managed registry and per-org external registries."),
        (name = "operations", description = "Operations (authenticated): container logs (search and live tail over WebSocket), terminals into containers and host shells (WebSocket), terminal session history and recordings, container lists and actions, the volume file browser, operations settings. WebSocket protocols: see `docs/api.md`."),
        (name = "databases", description = "One-click databases (authenticated): Postgres, MySQL, MariaDB, MongoDB, Redis, Valkey — generated credentials, connection strings (masked unless `env:read_secret`), public exposure (off by default). A database is a resource of kind `database`: deploy, restart, stop, logs and delete through the resource endpoints."),
        (name = "cron", description = "Scheduled jobs of apps (authenticated): cron schedules with time zones, concurrency and missed-run policies, run now, run history with exit status, duration and output."),
        (name = "github", description = "GitHub App integration (Phase 4): registering apps (manifest flow or import; credentials encrypted), installations and repositories, webhook deliveries and redelivery, pull request preview settings and previews. The webhook receiver is public and authenticated by the delivery's HMAC signature; everything else requires an authenticated caller. Guide: `docs/api.md` (GitHub screens)."),
        (name = "routing", description = "Routing (Phase 5): domains of resources (several per resource, path prefixes, target port, HTTP→HTTPS and www↔apex redirects, request/response headers, basic auth, IP allowlists, rate limits), DNS hints, the panel domain and bootstrap port (D8), preview domains (wildcard base or sslip.io-style names) and each server's routing state. Requires an authenticated caller; writes need `domain:manage` (domains), instance admin (instance settings) or `settings:manage` (org settings). Guide: `docs/api.md` (Domains screens)."),
        (name = "certificates", description = "TLS certificates (Phase 5): ACME settings and account (instance), certificates ordered from an ACME CA (HTTP-01, DNS-01 for wildcards) or uploaded (key encrypted, never returned), renewal, certificate status per host name, and DNS providers for DNS-01 (Route 53, RFC 2136; credentials encrypted and write-only; `cloudflare` entries are Cloudflare connections, see the `cloudflare` tag). Org objects need `org:read` to read, `domain:manage` (certificates) or `provider:manage` (DNS providers) to change; instance-owned ones need instance admin. Guide: `docs/api.md` (Certificates screens)."),
        (name = "cloudflare", description = "Cloudflare connections (n76): one API token each (org: `provider:manage`; instance: instance admins), verified on the spot, encrypted and write-only. A connection lists the accounts and zones its token sees and, per zone, which capabilities it has (DNS records, Origin CA certificates, configuration rules, zone settings, custom hostnames), checked without changing anything, daily and on demand. DNS-01 uses the connection holding a name's zone. Also: the pre-filled \"create token\" links and Cloudflare's edge address ranges. Guide: `docs/api.md` (Cloudflare)."),
        (name = "clusters", description = "Kubernetes clusters (Phase 6): k3s provisioned on servers of the pool (control-plane and worker nodes, embedded etcd, HA with 3+ control-plane nodes; the API server, kubelet, etcd and flannel bound to the mesh) or existing clusters imported with a kubeconfig (validated, encrypted, nodes read-only); nodes (cordon, drain through the Eviction API, add, remove), k3s upgrades node by node with rollback, Kubeify's cluster installs (Traefik, ServiceLB/MetalLB, Longhorn), operations and events, and the environment ↔ cluster binding. Reads need `instance:servers` or `server:read`; changes need `instance:servers`; binding an environment needs `settings:manage` on it."),
        (name = "kubernetes", description = "Kubernetes-mode resources (Phase 6): status (pods, restarts, drift, node pressure in plain language), the generated YAML per object, validated override patches (JSON Patch or merge patch; runtime policy re-checked; server-side dry run), pods (restart), pod logs (including a crashed container's previous run), events, PersistentVolumeClaims with a read-only file browser, and CronJob run history. Terminals into pods use `GET /resources/{id}/terminal`; stored logs and the live tail use `/resources/{id}/logs`. Guide: `docs/api.md` (Kubernetes resource screens)."),
        (name = "backups", description = "Backups (Phase 7): backup destinations (S3-compatible, SFTP, local disk, another server over the mesh), workload backups of databases and volumes, restores, and Kubeify self-backups of the control plane (instance admins) with the offline recovery key. Guide: `docs/api.md` (Backups screens)."),
        (name = "maintenance", description = "Host maintenance (Phase 8): per-server update detection (OS packages with security updates flagged, Docker Engine, containerd, k3s, Traefik, WireGuard/Tailscale, the Kubeify agent — current vs latest with changelog links), update runs now or in a maintenance window (durable, cancellable, one server at a time per cluster or pool by default; Docker-mode drain = ordered stop/start with typed confirmation; k3s through the node-by-node cluster upgrade; health verification and rollback), reboots (only with a separate typed confirmation), weekly maintenance windows per server or cluster, the maintenance policy, disk usage and Docker prune (exact plan first, then a confirmed subset). Reads need `instance:servers` or `server:read`; changes need `instance:servers`. Guide: `docs/api.md` (Updates screens)."),
        (name = "vulnerabilities", description = "Vulnerability scans of deployed images (Docker mode): after each deploy and on a schedule, a pinned scanner on the resource's server reports vulnerabilities in the image's OS packages and language dependencies (counts by severity, fixable counts, the most severe findings with package, installed and fixed version). Results are kept per image digest. Reads need `resource:read`; a rescan `resource:operate`; the instance policy is changed with `instance:servers`. Rebuild with updated base images: `POST /resources/{id}/deploy` with `refresh_base`."),
        (name = "updates", description = "Kubeify self-update (Phase 8, `instance:update`): the running release and live control-plane instances, channel (stable/beta) and the optional automatic-update window, available releases (discovered on the channel or uploaded for air-gapped installs; minisign-verified with the embedded release key), the plan preview (images by digest, expand/contract migrations, hosts, agent batches), rolling update runs with per-step progress and logs, cancel before the point of no return, rollback while the contract migrations have not run, and every server's agent version with \"update this agent\". Guide: `docs/api.md` (Settings → Updates)."),
        (name = "notifications", description = "Notifications (Phase 9): org channels (email, Slack, Discord, Telegram, generic webhooks with HMAC-signed payloads; credentials encrypted and write-only), test sends, routing rules (org defaults and per-project rules by event kind/group and minimum severity), personal email settings, the event catalogue and the delivery log (status, attempts, last error). Channels and org rules need `notification:manage`; project rules `notification:manage` or `project:update`. Guide and webhook verification: `docs/api.md` (Notifications)."),
        (name = "jobs", description = "Durable background jobs. `GET /jobs/{id}` (progress of a backup, restore, certificate order, self-backup, update run, ...) is always served and authorized through the job's owning object; cancel and the event stream are development-only (`server.dev_endpoints`, instance admins)."),
        (name = "dev", description = "Development-only helpers. **Served only when `server.dev_endpoints` is enabled, to instance admins. Never enable in production.**"),
    ),
    components(schemas(
        Problem,
        ErrorCodeSchema,
        FieldErrorSchema,
        jobs::JobStreamMessage,
        audit::ExportFormat,
        // WebSocket message types (documented components; see `docs/api.md`).
        deployments::DeploymentStreamMessage,
        logs::LogStreamMessage,
        crate::ops::terminal::ServerMessage,
        crate::ops::terminal::ClientMessage
    )),
)]
struct ApiDoc;

fn system_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(system::health))
        .routes(routes!(system::ready))
}

fn public_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(system::version))
        .routes(routes!(system::openapi_json))
}

/// Sign-in, sign-up, setup and recovery: behind the stricter auth limit.
fn auth_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(auth::setup_status, auth::complete_setup))
        .routes(routes!(auth::login))
        .routes(routes!(auth::login_mfa))
        .routes(routes!(auth::login_mfa_passkey))
        .routes(routes!(auth::passkey_options))
        .routes(routes!(auth::passkey_verify))
        .routes(routes!(auth::signup))
        .routes(routes!(auth::verify_email))
        .routes(routes!(auth::resend_verification))
        .routes(routes!(auth::forgot_password))
        .routes(routes!(auth::reset_password))
        .routes(routes!(auth::oauth_start))
        .routes(routes!(auth::oauth_callback))
}

/// Public session routes (not under the stricter limit).
fn session_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(auth::get_session))
        .routes(routes!(auth::logout))
        .routes(routes!(auth::sign_in_options))
}

/// Authenticated routes outside the areas [`all_authenticated_routes`] adds.
/// Built from one function per area: a single chain of two hundred
/// `.routes(...)` calls had a 1.5 MB stack frame in debug builds (every
/// intermediate router gets its own slot), enough to overflow a 2 MiB
/// thread that starts the server (a test's main thread).
fn authenticated_routes() -> OpenApiRouter<AppState> {
    account_routes()
        .merge(org_routes())
        .merge(org_admin_routes())
        .merge(instance_routes())
        .merge(server_routes())
        .merge(cluster_routes())
        .merge(resource_routes())
        .merge(deployment_routes())
        .merge(variable_routes())
}

/// The caller's own account, instance sign-in settings and permissions.
fn account_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(jobs::get_job))
        .routes(routes!(chat::get_settings, chat::save_settings))
        .routes(routes!(chat::save_thinking))
        .routes(routes!(chat::list_chats, chat::send_message))
        .routes(routes!(chat::get_chat))
        .routes(routes!(account::get_account, account::update_account))
        .routes(routes!(account::send_my_verification))
        .routes(routes!(account::change_password))
        .routes(routes!(account::start_totp, account::disable_totp))
        .routes(routes!(account::confirm_totp))
        .routes(routes!(account::regenerate_recovery_codes))
        .routes(routes!(account::list_passkeys, account::register_passkey))
        .routes(routes!(account::passkey_registration_options))
        .routes(routes!(account::reauth_passkey_options))
        .routes(routes!(account::rename_passkey, account::delete_passkey))
        .routes(routes!(account::list_identities))
        .routes(routes!(account::unlink_identity))
        .routes(routes!(account::list_sessions))
        .routes(routes!(account::revoke_session))
        .routes(routes!(account::revoke_all_sessions))
        .routes(routes!(account::list_tokens, account::create_token))
        .routes(routes!(account::revoke_token))
        .routes(routes!(oauth_server::check_request))
        .routes(routes!(oauth_server::approve_request))
        .routes(routes!(oauth_server::deny_request))
        .routes(routes!(account::accept_invite))
        .routes(routes!(account::list_my_invites))
        .routes(routes!(account::accept_my_invite))
        .routes(routes!(account::decline_my_invite))
        .routes(routes!(
            auth_admin::get_auth_settings,
            auth_admin::update_auth_settings
        ))
        .routes(routes!(
            auth_admin::list_providers,
            auth_admin::create_provider
        ))
        .routes(routes!(
            auth_admin::get_provider,
            auth_admin::update_provider,
            auth_admin::delete_provider
        ))
        .routes(routes!(me::my_permissions))
        .routes(routes!(me::permission_catalog))
}

/// Orgs, attention, projects and environments.
fn org_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(orgs::list_orgs, orgs::create_org))
        .routes(routes!(orgs::get_org, orgs::update_org, orgs::delete_org))
        .routes(routes!(orgs::list_instance_orgs))
        .routes(routes!(orgs::set_default_org))
        .routes(routes!(attention::list_attention))
        .routes(routes!(projects::list_projects, projects::create_project))
        .routes(routes!(
            projects::get_project,
            projects::update_project,
            projects::delete_project
        ))
        .routes(routes!(projects::restore_project))
        .routes(routes!(activity::project_activity))
        .routes(routes!(
            projects::list_environments,
            projects::create_environment
        ))
        .routes(routes!(
            projects::get_environment,
            projects::update_environment,
            projects::delete_environment
        ))
        .routes(routes!(projects::restore_environment))
}

/// Deploy controls, members, audit and instance keys.
fn org_admin_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        // Deploy controls (Phase 4).
        .routes(routes!(
            deploy_controls::get_protection,
            deploy_controls::set_protection
        ))
        .routes(routes!(
            deploy_controls::get_allowed_sources,
            deploy_controls::set_allowed_sources
        ))
        .routes(routes!(
            deploy_controls::list_freeze_windows,
            deploy_controls::create_freeze_window
        ))
        .routes(routes!(
            deploy_controls::update_freeze_window,
            deploy_controls::delete_freeze_window
        ))
        .routes(routes!(
            deploy_controls::get_org_policy,
            deploy_controls::set_org_policy
        ))
        .routes(routes!(
            deploy_controls::get_project_policy,
            deploy_controls::set_project_policy
        ))
        .routes(routes!(
            deploy_controls::get_project_quota,
            deploy_controls::set_project_quota
        ))
        .routes(routes!(
            deploy_controls::get_environment_quota,
            deploy_controls::set_environment_quota
        ))
        .routes(routes!(deploy_controls::list_requests))
        .routes(routes!(deploy_controls::get_request))
        .routes(routes!(deploy_controls::approve_request))
        .routes(routes!(deploy_controls::reject_request))
        .routes(routes!(deploy_controls::cancel_request))
        .routes(routes!(members::list_members, members::add_member))
        .routes(routes!(members::change_member_role, members::remove_member))
        .routes(routes!(members::list_roles, members::create_role))
        .routes(routes!(
            members::get_role,
            members::update_role,
            members::delete_role
        ))
        .routes(routes!(members::list_invites, members::create_invite))
        .routes(routes!(members::revoke_invite))
        .routes(routes!(audit::list_org_audit))
        .routes(routes!(audit::export_org_audit))
        .routes(routes!(audit::list_instance_audit))
        .routes(routes!(audit::export_instance_audit))
        .routes(routes!(instance::get_settings, instance::update_settings))
        .routes(routes!(
            instance::get_mail,
            instance::put_mail,
            instance::delete_mail
        ))
        .routes(routes!(instance::test_mail))
        .routes(routes!(instance::rotate_keys))
}

/// Self-backups and self-update.
fn instance_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(
            self_backup::get_settings,
            self_backup::update_settings
        ))
        .routes(routes!(self_backup::set_recovery_key))
        .routes(routes!(self_backup::list, self_backup::create))
        .routes(routes!(self_backup::get, self_backup::delete))
        // Kubeify self-update (Phase 8).
        .routes(routes!(self_update::get_updates))
        .routes(routes!(self_update::check_now))
        .routes(routes!(self_update::put_settings))
        .routes(routes!(self_update::upload_release))
        .routes(routes!(self_update::get_plan))
        .routes(routes!(self_update::list_runs, self_update::start_update))
        .routes(routes!(self_update::get_run))
        .routes(routes!(self_update::cancel_run))
        .routes(routes!(self_update::ignore_contract_host))
        .routes(routes!(self_update::rollback))
        .routes(routes!(self_update::list_agents))
        .routes(routes!(self_update::get_agent, self_update::update_agent))
}

/// Servers, join tokens, host maintenance and image scans.
fn server_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(servers::list_servers))
        .routes(routes!(
            servers::get_server,
            servers::update_server,
            servers::remove_server
        ))
        .routes(routes!(servers::set_server_dedication))
        .routes(routes!(servers::declare_gone))
        .routes(routes!(
            github_runners::get_server_github_runners,
            github_runners::set_server_github_runners
        ))
        .routes(routes!(github_runners::clear_server_github_runner_caches))
        .routes(routes!(servers::server_metrics))
        .routes(routes!(servers::server_events))
        .routes(routes!(servers::ping_server))
        .routes(routes!(
            servers::list_join_tokens,
            servers::create_join_token
        ))
        .routes(routes!(servers::revoke_join_token))
        // Host maintenance (Phase 8).
        .routes(routes!(hostmaint::get_updates))
        .routes(routes!(hostmaint::detect_updates))
        .routes(routes!(hostmaint::plan_updates))
        .routes(routes!(hostmaint::list_runs, hostmaint::create_run))
        .routes(routes!(hostmaint::get_run))
        .routes(routes!(hostmaint::cancel_run))
        .routes(routes!(hostmaint::reboot_plan))
        .routes(routes!(hostmaint::reboot_server))
        .routes(routes!(
            hostmaint::list_server_windows,
            hostmaint::create_server_window
        ))
        .routes(routes!(
            hostmaint::list_cluster_windows,
            hostmaint::create_cluster_window
        ))
        .routes(routes!(hostmaint::update_window, hostmaint::delete_window))
        .routes(routes!(hostmaint::get_policy, hostmaint::set_policy))
        .routes(routes!(
            hostmaint::get_server_policy,
            hostmaint::set_server_policy
        ))
        .routes(routes!(
            hostmaint::get_cluster_policy,
            hostmaint::set_cluster_policy
        ))
        // Vulnerability scans of deployed images.
        .routes(routes!(vulnscan::get_policy, vulnscan::set_policy))
        .routes(routes!(vulnscan::get_resource))
        .routes(routes!(vulnscan::scan_resource))
        .routes(routes!(vulnscan::list_environment))
        .routes(routes!(hostmaint::get_disk))
        .routes(routes!(hostmaint::plan_prune))
        .routes(routes!(hostmaint::execute_prune))
}

/// Kubernetes clusters and the mesh.
fn cluster_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        // Kubernetes clusters (Phase 6).
        .routes(routes!(
            clusters::list_clusters,
            clusters::provision_cluster
        ))
        .routes(routes!(clusters::import_cluster))
        .routes(routes!(clusters::k3s_versions))
        .routes(routes!(
            clusters::get_cluster,
            clusters::update_cluster,
            clusters::delete_cluster
        ))
        .routes(routes!(clusters::replace_kubeconfig))
        .routes(routes!(clusters::set_cluster_dedication))
        .routes(routes!(clusters::reinstall_addons))
        .routes(routes!(clusters::list_operations))
        .routes(routes!(clusters::get_operation))
        .routes(routes!(clusters::cancel_operation))
        .routes(routes!(clusters::list_events))
        .routes(routes!(clusters::add_nodes))
        .routes(routes!(clusters::update_node, clusters::remove_node))
        .routes(routes!(clusters::cordon_node))
        .routes(routes!(clusters::uncordon_node))
        .routes(routes!(clusters::drain_plan))
        .routes(routes!(clusters::drain_node))
        .routes(routes!(clusters::upgrade_plan))
        .routes(routes!(clusters::upgrade_cluster))
        .routes(routes!(
            clusters::get_environment_runtime,
            clusters::set_environment_runtime
        ))
        .routes(routes!(mesh::get_mesh_settings, mesh::update_mesh_settings))
        .routes(routes!(mesh::get_server_mesh))
        .routes(routes!(mesh::rotate_server_mesh_key))
        .routes(routes!(mesh::get_server_firewall))
}

/// Resources, Kubernetes-mode resources and image updates.
fn resource_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(resources::server_ports))
        .routes(routes!(resources::set_port_range))
        .routes(routes!(
            resources::list_resources,
            resources::create_resource
        ))
        .routes(routes!(
            resources::get_resource,
            resources::update_resource,
            resources::delete_resource
        ))
        .routes(routes!(resources::restore_resource))
        .routes(routes!(
            resources::set_registry_credentials,
            resources::delete_registry_credentials
        ))
        .routes(routes!(resources::reveal_file))
        .routes(routes!(resources::list_containers))
        // Kubernetes-mode resources (Phase 6, workloads).
        .routes(routes!(kubernetes::get_status))
        .routes(routes!(kubernetes::get_manifests))
        .routes(routes!(
            kubernetes::get_overrides,
            kubernetes::set_overrides
        ))
        .routes(routes!(kubernetes::validate_overrides))
        .routes(routes!(kubernetes::list_pods))
        .routes(routes!(kubernetes::pod_action))
        .routes(routes!(kubernetes::pod_logs))
        .routes(routes!(kubernetes::list_events))
        .routes(routes!(kubernetes::list_claims))
        .routes(routes!(kubernetes::list_claim_files))
        .routes(routes!(kubernetes::read_claim_file))
        .routes(routes!(kubernetes::cron_runs))
        .routes(routes!(kubernetes::storage_classes))
        .routes(routes!(
            image_updates::get_image_updates,
            image_updates::set_image_updates
        ))
        .routes(routes!(image_updates::check_image_updates))
}

/// Deployments, builds and the managed registry.
fn deployment_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(deployments::deploy_resource))
        .routes(routes!(build_contexts::upload_context))
        .routes(routes!(build_contexts::build_from_context))
        .routes(routes!(deployments::redeploy_resource))
        .routes(routes!(deployments::rollback_resource))
        .routes(routes!(deployments::restart_resource))
        .routes(routes!(deployments::stop_resource))
        .routes(routes!(deployments::start_resource))
        .routes(routes!(deployments::scale_resource))
        .routes(routes!(deployments::preview_deploy))
        .routes(routes!(deployments::list_deployments))
        .routes(routes!(deployments::get_deployment))
        .routes(routes!(deployments::list_commit_statuses))
        .routes(routes!(deployments::diff_deployment))
        .routes(routes!(deployments::deployment_logs))
        .routes(routes!(deployments::cancel_deployment))
        .routes(routes!(deployments::deployment_events))
        .routes(routes!(builds::get_resource_git))
        .routes(routes!(builds::generate_deploy_key))
        .routes(routes!(builds::set_git_token))
        .routes(routes!(builds::delete_git_credentials))
        .routes(routes!(builds::check_resource_git))
        .routes(routes!(build_capacity::get_build_plan))
        // Shared build cache and build insights (n87).
        .routes(routes!(build_insights::list_build_cache))
        .routes(routes!(build_insights::clear_build_cache))
        .routes(routes!(build_insights::get_build_insights))
        .routes(routes!(build_insights::list_org_builds))
        .routes(routes!(build_insights::get_build_analytics))
        .routes(routes!(builds::list_git_host_keys))
        .routes(routes!(builds::forget_git_host_keys))
        .routes(routes!(builds::validate_compose))
        .routes(routes!(detect::detect_source))
        .routes(routes!(
            builds::get_environment_build_settings,
            builds::set_environment_build_settings
        ))
        .routes(routes!(builds::get_org_registry, builds::set_org_registry))
        .routes(routes!(
            builds::get_managed_registry,
            builds::set_managed_registry
        ))
        .routes(routes!(builds::ensure_managed_registry))
        .routes(routes!(builds::run_registry_gc, builds::plan_registry_gc))
}

/// Variables and variable groups.
fn variable_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(
            variables::list_environment_variables,
            variables::create_environment_variable
        ))
        .routes(routes!(variables::import_environment_variables))
        .routes(routes!(variables::export_environment_variables))
        .routes(routes!(variables::environment_variable_history))
        .routes(routes!(
            variables::list_resource_variables,
            variables::create_resource_variable
        ))
        .routes(routes!(variables::import_resource_variables))
        .routes(routes!(variables::export_resource_variables))
        .routes(routes!(variables::resource_variable_history))
        .routes(routes!(variables::resolved_variables))
        .routes(routes!(
            variables::list_group_variables,
            variables::create_group_variable
        ))
        .routes(routes!(variables::import_group_variables))
        .routes(routes!(variables::export_group_variables))
        .routes(routes!(variables::group_variable_history))
        .routes(routes!(
            variables::update_variable,
            variables::delete_variable
        ))
        .routes(routes!(variables::reveal_variable))
        .routes(routes!(variables::list_groups, variables::create_group))
        .routes(routes!(
            variables::get_group,
            variables::update_group,
            variables::delete_group
        ))
        .routes(routes!(
            variables::attached_groups,
            variables::set_attached_groups
        ))
}

/// Operations (Phase 3): logs, terminals, containers, volume files,
/// databases, scheduled jobs. Authenticated like [`authenticated_routes`].
fn operations_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(logs::search_logs))
        .routes(routes!(logs::live_logs))
        .routes(routes!(logs::get_log_settings, logs::set_log_settings))
        .routes(routes!(terminal::open_terminal))
        .routes(routes!(terminal::create_host_shell_ticket))
        .routes(routes!(terminal::open_host_shell))
        .routes(routes!(terminal::list_terminal_sessions))
        .routes(routes!(terminal::list_host_shell_sessions))
        .routes(routes!(terminal::get_recording))
        .routes(routes!(
            terminal::get_operations_settings,
            terminal::set_operations_settings
        ))
        .routes(routes!(containers::list_server_containers))
        .routes(routes!(containers::container_action))
        .routes(routes!(containers::list_volumes))
        .routes(routes!(containers::list_files, containers::delete_file))
        .routes(routes!(containers::read_file, containers::write_file))
        .routes(routes!(containers::make_directory))
        .routes(routes!(databases::catalogue_view))
        .routes(routes!(
            databases::list_databases,
            databases::create_database
        ))
        .routes(routes!(databases::get_database))
        .routes(routes!(databases::reveal_connection))
        .routes(routes!(databases::set_exposure))
        .routes(routes!(databases::renew_certificate))
        .routes(routes!(cron::list_cron_jobs, cron::create_cron_job))
        .routes(routes!(
            cron::get_cron_job,
            cron::update_cron_job,
            cron::delete_cron_job
        ))
        .routes(routes!(cron::run_cron_job))
        .routes(routes!(cron::list_cron_runs))
        .routes(routes!(cron::get_cron_run))
        .routes(routes!(cron::get_cron_run_logs))
        .routes(routes!(cron::cancel_cron_run))
}

/// Backups (Phase 7): destinations, schedules, backups, restores.
/// Authenticated like [`authenticated_routes`].
fn backups_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(
            backups::get_backup_settings,
            backups::put_backup_settings
        ))
        .routes(routes!(
            backups::list_org_destinations,
            backups::create_org_destination
        ))
        .routes(routes!(
            backups::list_instance_destinations,
            backups::create_instance_destination
        ))
        .routes(routes!(
            backups::get_destination,
            backups::update_destination,
            backups::delete_destination
        ))
        .routes(routes!(backups::test_destination))
        .routes(routes!(backups::list_policies, backups::create_policy))
        .routes(routes!(backups::list_org_policies))
        .routes(routes!(
            backups::get_policy,
            backups::update_policy,
            backups::delete_policy
        ))
        .routes(routes!(backups::run_policy))
        .routes(routes!(
            backups::list_resource_backups,
            backups::create_backup
        ))
        .routes(routes!(backups::list_org_backups))
        .routes(routes!(backups::get_backup, backups::delete_backup))
        .routes(routes!(backups::restore_test))
        .routes(routes!(backups::restore_backup))
        .routes(routes!(backups::list_backup_restores))
        .routes(routes!(backups::list_resource_restores))
        .routes(routes!(backups::get_restore))
        .routes(routes!(backups::cancel_backup))
        .routes(routes!(backups::cancel_restore))
}

/// GitHub App integration (Phase 4). Authenticated like
/// [`authenticated_routes`].
fn github_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(github::list_apps, github::import_app))
        .routes(routes!(github_runner_analytics::get))
        .routes(routes!(github::start_manifest))
        .routes(routes!(github::complete_manifest))
        .routes(routes!(github::get_app, github::delete_app))
        .routes(routes!(github::rotate_credentials))
        .routes(routes!(github::sync_webhook_url))
        .routes(routes!(github::list_installations))
        .routes(routes!(github::sync_installations))
        .routes(routes!(github::list_repositories))
        .routes(routes!(github::sync_repositories))
        .routes(routes!(
            github::get_remediation_policy,
            github::set_remediation_policy
        ))
        .routes(routes!(github::list_deliveries))
        .routes(routes!(github::get_delivery))
        .routes(routes!(github::redeliver))
        .routes(routes!(
            github::get_preview_settings,
            github::set_preview_settings
        ))
        .routes(routes!(github::list_previews))
}

/// Routing (Phase 5): domains, DNS hints, panel domain, preview domains,
/// server routing state. Authenticated like [`authenticated_routes`].
fn routing_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(routing::list_domains, routing::create_domain))
        .routes(routes!(
            custom_hostnames::get_settings,
            custom_hostnames::put_settings,
            custom_hostnames::delete_settings
        ))
        .routes(routes!(custom_hostnames::check_settings))
        .routes(routes!(custom_hostnames::list, custom_hostnames::create))
        .routes(routes!(custom_hostnames::get, custom_hostnames::delete))
        .routes(routes!(custom_hostnames::check))
        .routes(routes!(custom_hostnames::resolve_conflict))
        .routes(routes!(
            custom_hostnames::remove_ssl_exception,
            custom_hostnames::allow_ssl_exception
        ))
        .routes(routes!(
            routing::get_domain,
            routing::update_domain,
            routing::delete_domain
        ))
        .routes(routes!(routing::generate_domain))
        .routes(routes!(routing::check_domain_dns))
        .routes(routes!(routing::check_hostname_dns))
        .routes(routes!(
            routing::get_routing_settings,
            routing::update_routing_settings
        ))
        .routes(routes!(routing::check_panel_domain))
        .routes(routes!(
            routing::get_org_routing,
            routing::update_org_routing
        ))
        .routes(routes!(
            routing::get_environment_routing,
            routing::update_environment_routing
        ))
        .routes(routes!(
            routing::get_server_routing,
            routing::update_server_routing
        ))
        .routes(routes!(
            origin::get_server_origin,
            origin::update_server_origin
        ))
        .routes(routes!(origin::get_instance_origin))
        .routes(routes!(
            middlewares::list_middlewares,
            middlewares::create_middleware
        ))
        .routes(routes!(
            middlewares::get_middleware,
            middlewares::update_middleware,
            middlewares::delete_middleware
        ))
        .routes(routes!(
            middlewares::list_domain_middlewares,
            middlewares::set_domain_middlewares,
            middlewares::attach_domain_middleware
        ))
        .routes(routes!(middlewares::detach_domain_middleware))
}

/// TLS certificates and DNS providers (Phase 5). Authenticated like
/// [`authenticated_routes`].
fn certs_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(certs::get_acme_settings, certs::put_acme_settings))
        .routes(routes!(certs::forget_acme_account))
        .routes(routes!(
            certs::list_org_certificates,
            certs::create_org_certificate
        ))
        .routes(routes!(certs::upload_org_certificate))
        .routes(routes!(certs::org_status))
        .routes(routes!(
            certs::list_instance_certificates,
            certs::create_instance_certificate
        ))
        .routes(routes!(certs::upload_instance_certificate))
        .routes(routes!(certs::instance_status))
        .routes(routes!(
            certs::get_certificate,
            certs::update_certificate,
            certs::delete_certificate
        ))
        .routes(routes!(certs::renew_certificate))
        .routes(routes!(certs::list_provider_kinds))
        .routes(routes!(
            certs::list_org_providers,
            certs::create_org_provider
        ))
        .routes(routes!(
            certs::list_instance_providers,
            certs::create_instance_provider
        ))
        .routes(routes!(
            certs::get_provider,
            certs::update_provider,
            certs::delete_provider
        ))
        .routes(routes!(certs::test_provider))
        .routes(routes!(cloudflare::token_template))
        .routes(routes!(cloudflare::list_org, cloudflare::create_org))
        .routes(routes!(
            cloudflare::list_instance,
            cloudflare::create_instance
        ))
        .routes(routes!(
            cloudflare::get,
            cloudflare::patch,
            cloudflare::remove
        ))
        .routes(routes!(cloudflare::check))
        .routes(routes!(cloudflare::ip_ranges))
        .routes(routes!(
            cloudflare_dns::get_instance,
            cloudflare_dns::put_instance
        ))
        .routes(routes!(cloudflare_dns::take_over_instance))
        .routes(routes!(cloudflare_dns::get_org))
        .routes(routes!(cloudflare_dns::take_over_domain))
        .routes(routes!(cloudflare_dns::list_conflicts))
        .routes(routes!(cloudflare_dns::take_over_zone))
        .routes(routes!(cloudflare_dns::proxy_adopted))
        .routes(routes!(cloudflare_dns::approve_wildcard_rule))
        .routes(routes!(cloudflare_dns::take_over_origin_pull))
        .routes(routes!(cloudflare_dns::set_zone_strict))
        .routes(routes!(cloudflare_dns::resolve_fallback_review))
        .routes(routes!(cloudflare_dns::reset_ownership))
}

/// The public GitHub webhook receiver (signature-authenticated).
fn notifications_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(notifications::catalog))
        .routes(routes!(
            notifications::list_channels,
            notifications::create_channel
        ))
        .routes(routes!(
            notifications::get_channel,
            notifications::update_channel,
            notifications::delete_channel
        ))
        .routes(routes!(notifications::test_channel))
        .routes(routes!(notifications::list_channel_deliveries))
        .routes(routes!(notifications::list_org_deliveries))
        .routes(routes!(
            notifications::get_org_rules,
            notifications::set_org_rules
        ))
        .routes(routes!(
            notifications::get_project_rules,
            notifications::set_project_rules
        ))
        .routes(routes!(
            notifications::get_personal,
            notifications::set_personal
        ))
        .routes(routes!(notifications::list_my_deliveries))
}

fn github_webhook_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(crate::github::webhook::receive))
}

fn dev_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(jobs::cancel_job))
        .routes(routes!(jobs::job_events))
        .routes(routes!(jobs::enqueue_demo))
}

/// Liveness/readiness routes (never rate limited).
pub fn system_router() -> Router<AppState> {
    system_routes().split_for_parts().0
}

/// Always-on API routes (including the public session routes).
pub fn public_router() -> Router<AppState> {
    public_routes()
        .merge(session_routes())
        .merge(github_webhook_routes())
        .split_for_parts()
        .0
}

/// Unauthenticated sign-in, sign-up, setup and recovery routes (the
/// router puts the stricter authentication rate limit on them).
pub fn auth_router() -> Router<AppState> {
    auth_routes().split_for_parts().0
}

/// Every authenticated route, with its OpenAPI paths: the one source of
/// [`authenticated_router`], [`authenticated_openapi`] and [`openapi`].
fn all_authenticated_routes() -> OpenApiRouter<AppState> {
    authenticated_routes()
        .merge(operations_routes())
        .merge(certs_routes())
        .merge(github_routes())
        .merge(routing_routes())
        .merge(backups_routes())
        .merge(notifications_routes())
}

/// Routes that need an authenticated [`crate::actor::Caller`] (they extract
/// it themselves and answer `401` without one).
pub fn authenticated_router() -> Router<AppState> {
    all_authenticated_routes().split_for_parts().0
}

/// The OpenAPI document of exactly the routes [`authenticated_router`]
/// serves (the MCP endpoint's catalogue is built from it).
#[must_use]
pub fn authenticated_openapi() -> utoipa::openapi::OpenApi {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(all_authenticated_routes())
        .into_openapi()
}

/// Routes served only with `server.dev_endpoints` (instance admins only).
pub fn dev_router() -> Router<AppState> {
    dev_routes().split_for_parts().0
}

/// The complete OpenAPI document (including dev-only routes).
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(system_routes())
        .merge(public_routes())
        .merge(session_routes())
        .merge(auth_routes())
        .merge(all_authenticated_routes())
        .merge(github_webhook_routes())
        .merge(dev_routes())
        .into_openapi()
}

/// The OpenAPI document as pretty JSON with a trailing newline (the exact
/// content of `openapi/openapi.json`).
#[must_use]
pub fn spec_json() -> String {
    let mut s = openapi()
        .to_pretty_json()
        .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"));
    s.push('\n');
    s
}

/// Cached [`spec_json`].
pub(crate) fn spec_json_cached() -> &'static str {
    static SPEC: OnceLock<String> = OnceLock::new();
    SPEC.get_or_init(spec_json)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    /// Fails when `openapi/openapi.json` doesn't match the code. Regenerate:
    /// `cargo run -p kubeify-server -- openapi > openapi/openapi.json`
    /// (or run this test with `KUBEIFY_UPDATE_OPENAPI=1`), then
    /// `pnpm -C web gen:api`.
    #[test]
    fn committed_openapi_is_up_to_date() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../openapi/openapi.json");
        let generated = super::spec_json();
        if std::env::var_os("KUBEIFY_UPDATE_OPENAPI").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &generated).unwrap();
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == generated,
            "openapi/openapi.json is stale. Regenerate with \
             `cargo run -p kubeify-server -- openapi > openapi/openapi.json` \
             (or KUBEIFY_UPDATE_OPENAPI=1 cargo test -p kubeify-server --lib), \
             then `pnpm -C web gen:api`."
        );
    }

    #[test]
    fn spec_has_expected_paths() {
        let spec: serde_json::Value = serde_json::from_str(&super::spec_json()).unwrap();
        for p in [
            "/api/v1/health",
            "/api/v1/ready",
            "/api/v1/version",
            "/api/v1/openapi.json",
            "/api/v1/jobs/{id}",
            "/api/v1/jobs/{id}/cancel",
            "/api/v1/jobs/{id}/events",
            "/api/v1/dev/jobs/demo",
            "/api/v1/me/permissions",
            "/api/v1/account/ai",
            "/api/v1/account/ai/thinking",
            "/api/v1/orgs/{org_id}/chats",
            "/api/v1/orgs/{org_id}/chats/{id}",
            "/api/v1/permissions",
            "/api/v1/orgs",
            "/api/v1/orgs/{org_id}",
            "/api/v1/orgs/{org_id}/projects",
            "/api/v1/orgs/{org_id}/attention",
            "/api/v1/projects/{project_id}",
            "/api/v1/projects/{project_id}/restore",
            "/api/v1/projects/{project_id}/environments",
            "/api/v1/environments/{environment_id}",
            "/api/v1/environments/{environment_id}/restore",
            "/api/v1/orgs/{org_id}/members",
            "/api/v1/memberships/{membership_id}",
            "/api/v1/orgs/{org_id}/roles",
            "/api/v1/roles/{role_id}",
            "/api/v1/orgs/{org_id}/invites",
            "/api/v1/invites/{invite_id}",
            "/api/v1/orgs/{org_id}/audit",
            "/api/v1/orgs/{org_id}/audit/export",
            "/api/v1/instance/audit",
            "/api/v1/instance/audit/export",
            "/api/v1/instance/settings",
            "/api/v1/instance/mail",
            "/api/v1/instance/mail/test",
            "/api/v1/instance/keys/rotate",
            "/api/v1/instance/orgs",
            "/api/v1/instance/default-org",
            "/api/v1/setup",
            "/api/v1/auth/session",
            "/api/v1/auth/providers",
            "/api/v1/auth/login",
            "/api/v1/auth/login/mfa",
            "/api/v1/auth/login/mfa/passkey",
            "/api/v1/auth/passkey/options",
            "/api/v1/auth/passkey/verify",
            "/api/v1/auth/logout",
            "/api/v1/auth/signup",
            "/api/v1/auth/email/verify",
            "/api/v1/auth/email/resend",
            "/api/v1/auth/password/forgot",
            "/api/v1/auth/password/reset",
            "/api/v1/auth/oauth/{slug}/start",
            "/api/v1/auth/oauth/{slug}/callback",
            "/api/v1/me",
            "/api/v1/me/password",
            "/api/v1/me/totp",
            "/api/v1/me/totp/confirm",
            "/api/v1/me/recovery-codes",
            "/api/v1/me/passkeys",
            "/api/v1/me/passkeys/options",
            "/api/v1/me/reauth/passkey",
            "/api/v1/me/passkeys/{passkey_id}",
            "/api/v1/me/identities",
            "/api/v1/me/identities/{identity_id}",
            "/api/v1/me/sessions",
            "/api/v1/me/sessions/{session_id}",
            "/api/v1/me/sessions/revoke-all",
            "/api/v1/me/tokens",
            "/api/v1/me/tokens/{token_id}",
            "/api/v1/oauth/authorize",
            "/api/v1/oauth/authorize/check",
            "/api/v1/oauth/authorize/deny",
            "/api/v1/me/invites/accept",
            "/api/v1/instance/auth",
            "/api/v1/instance/auth/providers",
            "/api/v1/instance/auth/providers/{provider_id}",
            "/api/v1/servers",
            "/api/v1/servers/{server_id}",
            "/api/v1/servers/{server_id}/metrics",
            "/api/v1/servers/{server_id}/events",
            "/api/v1/servers/{server_id}/ping",
            "/api/v1/join-tokens",
            "/api/v1/join-tokens/{token_id}",
            "/api/v1/servers/{server_id}/ports",
            "/api/v1/servers/{server_id}/port-range",
            "/api/v1/environments/{environment_id}/resources",
            "/api/v1/resources/{resource_id}",
            "/api/v1/resources/{resource_id}/restore",
            "/api/v1/resources/{resource_id}/registry-credentials",
            "/api/v1/resources/{resource_id}/files/reveal",
            "/api/v1/resources/{resource_id}/containers",
            "/api/v1/resources/{resource_id}/deploy",
            "/api/v1/resources/{resource_id}/redeploy",
            "/api/v1/resources/{resource_id}/rollback",
            "/api/v1/resources/{resource_id}/restart",
            "/api/v1/resources/{resource_id}/stop",
            "/api/v1/resources/{resource_id}/start",
            "/api/v1/resources/{resource_id}/scale",
            "/api/v1/resources/{resource_id}/deploy/preview",
            "/api/v1/resources/{resource_id}/deployments",
            "/api/v1/resources/{resource_id}/image-updates",
            "/api/v1/resources/{resource_id}/image-updates/check",
            "/api/v1/deployments/{deployment_id}",
            "/api/v1/deployments/{deployment_id}/diff",
            "/api/v1/deployments/{deployment_id}/commit-statuses",
            "/api/v1/deployments/{deployment_id}/logs",
            "/api/v1/deployments/{deployment_id}/cancel",
            "/api/v1/deployments/{deployment_id}/events",
            "/api/v1/environments/{environment_id}/variables",
            "/api/v1/environments/{environment_id}/variables/import",
            "/api/v1/environments/{environment_id}/variables/export",
            "/api/v1/environments/{environment_id}/variables/history",
            "/api/v1/resources/{resource_id}/variables",
            "/api/v1/resources/{resource_id}/variables/resolved",
            "/api/v1/variable-groups/{group_id}/variables",
            "/api/v1/variables/{variable_id}",
            "/api/v1/variables/{variable_id}/reveal",
            "/api/v1/orgs/{org_id}/variable-groups",
            "/api/v1/variable-groups/{group_id}",
            "/api/v1/resources/{resource_id}/variable-groups",
            // Operations (Phase 3).
            "/api/v1/resources/{resource_id}/logs",
            "/api/v1/resources/{resource_id}/logs/live",
            "/api/v1/resources/{resource_id}/log-settings",
            "/api/v1/resources/{resource_id}/terminal",
            "/api/v1/servers/{server_id}/host-shell/tickets",
            "/api/v1/servers/{server_id}/host-shell",
            "/api/v1/orgs/{org_id}/terminal-sessions",
            "/api/v1/instance/terminal-sessions",
            "/api/v1/terminal-sessions/{session_id}/recording",
            "/api/v1/instance/operations",
            "/api/v1/servers/{server_id}/containers",
            "/api/v1/resources/{resource_id}/containers/{container}/actions",
            "/api/v1/resources/{resource_id}/volumes",
            "/api/v1/resources/{resource_id}/volumes/{volume}/files",
            "/api/v1/resources/{resource_id}/volumes/{volume}/files/content",
            "/api/v1/resources/{resource_id}/volumes/{volume}/directories",
            "/api/v1/databases/catalogue",
            "/api/v1/environments/{environment_id}/databases",
            "/api/v1/databases/{resource_id}",
            "/api/v1/databases/{resource_id}/connection/reveal",
            "/api/v1/databases/{resource_id}/exposure",
            "/api/v1/databases/{resource_id}/tls/renew",
            "/api/v1/resources/{resource_id}/cron-jobs",
            "/api/v1/cron-jobs/{cron_job_id}",
            "/api/v1/cron-jobs/{cron_job_id}/run",
            "/api/v1/cron-jobs/{cron_job_id}/runs",
            "/api/v1/cron-runs/{run_id}",
            "/api/v1/cron-runs/{run_id}/logs",
            "/api/v1/cron-runs/{run_id}/cancel",
            // GitHub App integration (Phase 4).
            "/api/v1/github/webhooks/{app_id}",
            "/api/v1/orgs/{org_id}/github/apps",
            "/api/v1/orgs/{org_id}/github/apps/manifest",
            "/api/v1/github/apps/manifest/complete",
            "/api/v1/github/apps/{app_id}",
            "/api/v1/github/apps/{app_id}/credentials",
            "/api/v1/github/apps/{app_id}/installations/sync",
            "/api/v1/github/apps/{app_id}/deliveries",
            "/api/v1/orgs/{org_id}/github/installations",
            "/api/v1/github/installations/{installation_id}/repositories",
            "/api/v1/github/installations/{installation_id}/repositories/sync",
            "/api/v1/github/installations/{installation_id}/vulnerability-remediation",
            "/api/v1/github/deliveries/{delivery_id}",
            "/api/v1/github/deliveries/{delivery_id}/redeliver",
            "/api/v1/environments/{environment_id}/github/preview-settings",
            "/api/v1/environments/{environment_id}/github/previews",
        ] {
            assert!(spec["paths"].get(p).is_some(), "missing {p}");
        }
        let codes = &spec["components"]["schemas"]["ErrorCode"]["enum"];
        assert_eq!(
            codes.as_array().unwrap().len(),
            kubeify_core::ErrorCode::ALL.len()
        );
    }
}
