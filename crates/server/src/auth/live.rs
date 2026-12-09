//! Re-validating long-lived streams (terminals, host shells, live logs,
//! deployment events).
//!
//! A WebSocket is authorized once, at the handshake. Every open stream
//! keeps a [`StreamAuth`] and calls [`StreamAuth::recheck`] on its
//! periodic tick ([`recheck_interval`]: `server.stream_recheck_interval`,
//! 30 s by default): one query
//! ([`kubeify_db::tenancy::live_principal`]) re-reads whether the user is
//! still active, whether the browser session or API token the handshake
//! used is still live (not revoked, expired or idle-expired), and the
//! user's current grants; the stream's permission is then checked again on
//! its target. A stream that fails closes with [`REVOKED_CLOSE_CODE`] and
//! the reason. The check reads the database, so a revocation on any
//! control-plane instance reaches streams held by every other instance
//! within one interval.

use std::time::Duration;

use kubeify_core::SessionId;
use kubeify_core::authz::{
    self, Actor, Identity, InstancePermission, Permission, Principal, Target,
};

use crate::actor::Caller;
use crate::state::AppState;

/// How often an open stream re-checks its caller
/// (`server.stream_recheck_interval`).
#[must_use]
pub fn recheck_interval(state: &AppState) -> Duration {
    state.config.server.stream_recheck_interval
}

/// WebSocket close code of a stream whose access ended (1008, policy
/// violation).
pub const REVOKED_CLOSE_CODE: u16 = 1008;

/// Consecutive failed re-checks (database errors) after which a stream is
/// closed anyway.
const MAX_FAILED_CHECKS: u32 = 3;

/// What a stream needs to keep holding.
#[derive(Debug, Clone)]
pub enum Need {
    /// A permission on a target (`terminal:open` on the resource,
    /// `log:read`, `resource:read`, ...).
    Permission(Permission, Target),
    /// Host shells: an instance admin (`instance:servers`) with
    /// `host_shell:open` at org scope somewhere.
    HostShell,
}

/// The credential and permission a stream was opened with.
#[derive(Debug, Clone)]
pub struct StreamAuth {
    identity: Option<Identity>,
    session: Option<SessionId>,
    need: Need,
    failures: u32,
}

/// Why a stream's access ended (close reason; at most 123 bytes).
pub type Revoked = &'static str;

impl StreamAuth {
    /// The stream of `caller`, authenticated with the browser `session`
    /// (`None`: an API token or, in tests, an injected identity).
    #[must_use]
    pub fn new(caller: &Caller, session: Option<SessionId>, need: Need) -> Self {
        let identity = match caller.actor.principal() {
            Principal::Identity(i) => Some(*i),
            Principal::System => None,
        };
        Self {
            identity,
            session,
            need,
            failures: 0,
        }
    }

    /// `Ok(())` while the stream may continue; `Err(reason)` once the
    /// session or token was revoked or expired, the user disabled or
    /// deleted, or the permission removed. A database error keeps the
    /// stream open, up to three failed checks in a row.
    pub async fn recheck(&mut self, state: &AppState) -> Result<(), Revoked> {
        match self.current(state).await? {
            Some(actor) if !allowed(&actor, &self.need) => {
                Err("access revoked: the permission was removed")
            }
            _ => Ok(()),
        }
    }

    /// [`Self::recheck`] that also returns the caller as it is now
    /// (`None`: not re-read this time — a database error, or the system
    /// actor), for streams that check further permissions.
    pub async fn recheck_actor(&mut self, state: &AppState) -> Result<Option<Actor>, Revoked> {
        let actor = self.current(state).await?;
        match actor {
            Some(a) if !allowed(&a, &self.need) => {
                Err("access revoked: the permission was removed")
            }
            a => Ok(a),
        }
    }

    async fn current(&mut self, state: &AppState) -> Result<Option<Actor>, Revoked> {
        let Some(identity) = self.identity else {
            return Ok(None); // the system actor: no credential to expire
        };
        let token = match identity {
            Identity::ApiToken { token_id, .. } => Some(token_id),
            Identity::User { .. } => None,
        };
        let live = kubeify_db::tenancy::live_principal(
            &state.pool,
            identity.user_id(),
            self.session,
            token,
        )
        .await;
        let (instance_admin, grants) = match live {
            Ok(Some(p)) => {
                self.failures = 0;
                p
            }
            Ok(None) => {
                return Err("signed out: the session or token ended, or the user was disabled");
            }
            Err(e) => {
                self.failures += 1;
                tracing::warn!(error = %e, failures = self.failures, "cannot re-check a stream's access");
                return if self.failures >= MAX_FAILED_CHECKS {
                    Err("access could not be re-checked")
                } else {
                    Ok(None)
                };
            }
        };
        Ok(Some(Actor::new(identity, instance_admin, grants)))
    }
}

/// Whether `actor` holds what `need` asks for.
#[must_use]
pub fn allowed(actor: &Actor, need: &Need) -> bool {
    match need {
        Need::Permission(p, t) => authz::authorize(actor, *p, t).is_ok(),
        Need::HostShell => host_shell_allowed(actor),
    }
}

/// Host shells: an instance admin (server pool) who also holds
/// `host_shell:open` at org scope somewhere.
#[must_use]
pub fn host_shell_allowed(actor: &Actor) -> bool {
    authz::authorize_instance(actor, InstancePermission::Servers).is_ok()
        && actor.grants().iter().any(|g| {
            actor
                .permissions_at(&Target::Org {
                    org_id: g.scope.org_id(),
                })
                .contains(Permission::HostShellOpen)
        })
}
