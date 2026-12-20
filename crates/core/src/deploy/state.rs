//! The deployment state machine.
//!
//! ```text
//!            ┌──────────── cancelled (any non-terminal state)
//!  queued ──▶ building ──▶ pushing ──▶ deploying ──▶ succeeded
//!     │           └──────────┴────────────┴────────▶ failed
//!     └────────────────────────────────▶ deploying   (image sources skip build/push)
//! ```
//!
//! Every deployment also records per-stage timing ([`Stage`]: `queued →
//! build → push → roll_out → healthy`). For image sources the build and
//! push stages are `skipped`; the build service fills them in later.

use serde::{Deserialize, Serialize};

/// Lifecycle state of a deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeploymentState {
    /// Waiting for a worker.
    Queued,
    /// Building the image (build service; skipped for images).
    Building,
    /// Pushing the image to the registry (skipped for images).
    Pushing,
    /// Rolling out on the server.
    Deploying,
    /// Done: the release is healthy (or the operation completed).
    Succeeded,
    /// Failed; the previous release keeps serving.
    Failed,
    /// Cancelled before completion; the previous release keeps serving.
    Cancelled,
}

impl DeploymentState {
    /// Every state.
    pub const ALL: &'static [Self] = &[
        Self::Queued,
        Self::Building,
        Self::Pushing,
        Self::Deploying,
        Self::Succeeded,
        Self::Failed,
        Self::Cancelled,
    ];

    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Building => "building",
            Self::Pushing => "pushing",
            Self::Deploying => "deploying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s)
    }

    /// No further transitions.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    /// Whether `self → to` is allowed.
    #[must_use]
    pub const fn can_transition(self, to: Self) -> bool {
        use DeploymentState as S;
        match (self, to) {
            (S::Queued, S::Building | S::Deploying)
            | (S::Building, S::Pushing | S::Deploying)
            | (S::Pushing, S::Deploying)
            | (S::Deploying, S::Succeeded) => true,
            (from, S::Failed | S::Cancelled) => !from.is_terminal(),
            _ => false,
        }
    }
}

/// What started a deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// A new release from the current configuration (the image tag is
    /// resolved to a digest again).
    Deploy,
    /// The current release again, with fresh containers (same digest and
    /// configuration snapshot).
    Redeploy,
    /// A previous successful release.
    Rollback,
    /// Rolling restart of the current release.
    Restart,
    /// Stop every replica.
    Stop,
    /// Start the current release again after a stop.
    Start,
    /// Change the replica count of the current release.
    Scale,
    /// Build only (`kubeify build` without `--deploy`, n88): build and push
    /// the image from an uploaded context; nothing rolls out, and the
    /// result is never a release (not current, not a rollback target).
    Build,
}

impl Trigger {
    /// Every trigger.
    pub const ALL: &'static [Self] = &[
        Self::Deploy,
        Self::Redeploy,
        Self::Rollback,
        Self::Restart,
        Self::Stop,
        Self::Start,
        Self::Scale,
        Self::Build,
    ];

    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deploy => "deploy",
            Self::Redeploy => "redeploy",
            Self::Rollback => "rollback",
            Self::Restart => "restart",
            Self::Stop => "stop",
            Self::Start => "start",
            Self::Scale => "scale",
            Self::Build => "build",
        }
    }

    /// Parses a stored name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s)
    }

    /// Whether a successful deployment with this trigger becomes the
    /// resource's current release (rollback targets are releases).
    #[must_use]
    pub const fn creates_release(self) -> bool {
        matches!(self, Self::Deploy | Self::Redeploy | Self::Rollback)
    }
}

/// Pipeline stages, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Waiting for a worker.
    Queued,
    /// Image build.
    Build,
    /// Image push.
    Push,
    /// Pull, pre-deploy hook, new replicas, health gate, traffic switch,
    /// post-deploy hook, old replicas drained.
    RollOut,
    /// Healthy and serving.
    Healthy,
}

impl Stage {
    /// Every stage in order.
    pub const ALL: &'static [Self] = &[
        Self::Queued,
        Self::Build,
        Self::Push,
        Self::RollOut,
        Self::Healthy,
    ];

    /// Stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Build => "build",
            Self::Push => "push",
            Self::RollOut => "roll_out",
            Self::Healthy => "healthy",
        }
    }
}

/// State of one stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum StageState {
    /// Not reached yet.
    Pending,
    /// In progress.
    Running,
    /// Done.
    Succeeded,
    /// Failed.
    Failed,
    /// Not needed (e.g. build for a prebuilt image).
    Skipped,
    /// Never reached because the deployment ended early.
    Cancelled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use DeploymentState as S;

    #[test]
    fn transitions_table() {
        let allowed = [
            (S::Queued, S::Building),
            (S::Queued, S::Deploying),
            (S::Building, S::Pushing),
            (S::Building, S::Deploying),
            (S::Pushing, S::Deploying),
            (S::Deploying, S::Succeeded),
        ];
        for &from in S::ALL {
            for &to in S::ALL {
                let want = allowed.contains(&(from, to))
                    || (!from.is_terminal() && matches!(to, S::Failed | S::Cancelled));
                assert_eq!(from.can_transition(to), want, "{from:?} -> {to:?}");
            }
        }
        for s in S::ALL {
            assert_eq!(S::parse(s.as_str()), Some(*s));
        }
        assert!(
            !S::Queued.can_transition(S::Succeeded),
            "no skipping roll-out"
        );
    }

    #[test]
    fn triggers() {
        for t in Trigger::ALL {
            assert_eq!(Trigger::parse(t.as_str()), Some(*t));
        }
        assert!(Trigger::Rollback.creates_release());
        assert!(!Trigger::Scale.creates_release());
        assert_eq!(Stage::ALL.len(), 5);
    }
}
