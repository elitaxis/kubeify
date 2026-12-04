//! Pure self-update rules shared by `kubeify-server` (rolling update job,
//! plans) and the CLI (`kubeify update`): which releases are offered, which
//! upgrades are allowed, how agents are batched, and when a rollout is
//! healthy, still waiting, or must roll back.

use std::time::Duration;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::manifest::{Channel, DEP_POSTGRES, Manifest};

/// Why an upgrade to a release is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Not newer than what runs (downgrades go through `rollback` only).
    #[error(
        "Kubeify {installed} is installed; {target} is not newer. Downgrades are not updates \
         (use rollback to return to the previous release)"
    )]
    NotNewer {
        /// Installed version.
        installed: Version,
        /// Requested version.
        target: Version,
    },
    /// The installed version is older than the release's
    /// `min_compatible_version`.
    #[error("Kubeify {installed} cannot update directly to {target}; update to {min} first")]
    TooOld {
        /// Installed version.
        installed: Version,
        /// Requested version.
        target: Version,
        /// Oldest version allowed to update to it.
        min: Version,
    },
    /// The bundled Postgres major version would change.
    #[error(
        "{target} bundles Postgres {to} but the database runs Postgres {from}; a major \
         Postgres upgrade needs a data migration the updater does not perform"
    )]
    PostgresMajor {
        /// Requested version.
        target: Version,
        /// Running major.
        from: u64,
        /// The release's major.
        to: u64,
    },
}

/// Major version from a Postgres image tag (`16-alpine`, `16.4`).
#[must_use]
pub fn postgres_major(tag: &str) -> Option<u64> {
    tag.split(['.', '-']).next()?.parse().ok()
}

/// Checks that `installed` may update to `manifest`. `postgres_major` is
/// the running bundled Postgres major (`None` for an external database).
pub fn check_upgrade(
    installed: &Version,
    manifest: &Manifest,
    postgres_major_running: Option<u64>,
) -> Result<(), Refusal> {
    if manifest.version <= *installed {
        return Err(Refusal::NotNewer {
            installed: installed.clone(),
            target: manifest.version.clone(),
        });
    }
    if *installed < manifest.min_compatible_version {
        return Err(Refusal::TooOld {
            installed: installed.clone(),
            target: manifest.version.clone(),
            min: manifest.min_compatible_version.clone(),
        });
    }
    if let Some(from) = postgres_major_running
        && let Ok(pg) = manifest.dependency(DEP_POSTGRES)
        && let Some(to) = postgres_major(&pg.tag)
        && to != from
    {
        return Err(Refusal::PostgresMajor {
            target: manifest.version.clone(),
            from,
            to,
        });
    }
    Ok(())
}

/// Whether `candidate` is offered to an install on `installed` that follows
/// `channel`.
#[must_use]
pub fn offered(installed: &Version, channel: Channel, candidate: &Version) -> bool {
    candidate > installed && channel.offers(Channel::for_version(candidate))
}

// ------------------------------------------------------------- agents

/// One agent the rollout may update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTarget<Id> {
    /// Server ID.
    pub id: Id,
    /// Sort key (server name).
    pub name: String,
    /// Reported agent version (`None`: unknown / unparsable).
    pub version: Option<Version>,
    /// Connected now.
    pub online: bool,
    /// The control-plane host's own agent: the control-plane step updates
    /// it together with the stack.
    pub control_plane: bool,
}

/// How agents are rolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPolicy {
    /// Agents per batch after the first (canary) batch of one.
    pub batch_size: u32,
    /// Pause between batches.
    pub pause_seconds: u32,
    /// Stop the rollout once more than this many agents failed.
    pub failure_threshold: u32,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            batch_size: 5,
            pause_seconds: 30,
            failure_threshold: 0,
        }
    }
}

/// The agent part of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRollout<Id> {
    /// Batches in order: a canary of one, then `batch_size` each.
    pub batches: Vec<Vec<Id>>,
    /// Already on (or past) the target.
    pub up_to_date: Vec<Id>,
    /// Behind but offline now: not updated by this run (they get the update
    /// later from "Update agent" or the next run).
    pub offline: Vec<Id>,
    /// Updated by the control-plane step (the control-plane hosts' agents).
    pub with_control_plane: Vec<Id>,
}

/// Plans the agent batches for `target`.
#[must_use]
pub fn plan_agents<Id: Clone>(
    agents: &[AgentTarget<Id>],
    target: &Version,
    policy: AgentPolicy,
) -> AgentRollout<Id> {
    let mut sorted: Vec<&AgentTarget<Id>> = agents.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = AgentRollout {
        batches: Vec::new(),
        up_to_date: Vec::new(),
        offline: Vec::new(),
        with_control_plane: Vec::new(),
    };
    let mut todo = Vec::new();
    for a in sorted {
        if a.version.as_ref().is_some_and(|v| v >= target) {
            out.up_to_date.push(a.id.clone());
        } else if a.control_plane {
            out.with_control_plane.push(a.id.clone());
        } else if !a.online {
            out.offline.push(a.id.clone());
        } else {
            todo.push(a.id.clone());
        }
    }
    let size = usize::try_from(policy.batch_size.max(1)).unwrap_or(1);
    let mut rest = todo.into_iter();
    if let Some(canary) = rest.next() {
        out.batches.push(vec![canary]);
    }
    let rest: Vec<Id> = rest.collect();
    out.batches.extend(rest.chunks(size).map(<[Id]>::to_vec));
    out
}

/// What to do after a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchVerdict {
    /// Go on with the next batch (after the pause).
    Continue,
    /// Too many failures: stop the rollout (failed agents restore their
    /// previous binary on their own).
    Stop,
}

/// Decides after batch `index` (0 = the canary) given its failures and
/// the failures so far. A failed canary always stops the rollout,
/// whatever `failure_threshold` allows.
#[must_use]
pub fn after_batch(
    index: usize,
    failed_in_batch: u32,
    failed_so_far: u32,
    policy: AgentPolicy,
) -> BatchVerdict {
    if index == 0 && failed_in_batch > 0 {
        return BatchVerdict::Stop;
    }
    if failed_so_far > policy.failure_threshold {
        BatchVerdict::Stop
    } else {
        BatchVerdict::Continue
    }
}

// ------------------------------------------------------- control plane

/// What the health check of an updated control-plane host saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostHealth {
    /// The host's update process reported success (containers replaced,
    /// readiness and the dashboard through Traefik checked).
    pub host_reported_success: bool,
    /// The host's update process gave up (it rolled back itself).
    pub host_reported_failure: bool,
    /// Live control-plane instances on the target version.
    pub instances_on_target: u32,
    /// Instances expected on the target version so far (hosts done).
    pub instances_expected: u32,
    /// The host's agent session is back (and on the target version).
    pub agent_connected: bool,
}

/// Verdict of a host's health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthVerdict {
    /// Everything came back on the new release.
    Healthy,
    /// Not there yet; check again.
    Waiting(String),
    /// Roll back (with why).
    Failed(String),
}

/// Evaluates a host's health after `waited` of at most `deadline`.
#[must_use]
pub fn host_verdict(h: HostHealth, waited: Duration, deadline: Duration) -> HealthVerdict {
    if h.host_reported_failure {
        return HealthVerdict::Failed(
            "the host's update did not pass its readiness checks and was rolled back there".into(),
        );
    }
    let missing = if !h.host_reported_success {
        Some("the host's update is still running".to_owned())
    } else if h.instances_on_target < h.instances_expected {
        Some(format!(
            "{} of {} control-plane instances run the new release",
            h.instances_on_target, h.instances_expected
        ))
    } else if !h.agent_connected {
        Some("the host's agent has not reconnected on the new release".to_owned())
    } else {
        None
    };
    match missing {
        None => HealthVerdict::Healthy,
        Some(why) if waited >= deadline => {
            HealthVerdict::Failed(format!("health check timed out: {why}"))
        }
        Some(why) => HealthVerdict::Waiting(why),
    }
}

/// Whether host `host` may be taken out of service now: another healthy
/// instance keeps serving, or it is the only host (single-host installs
/// swap with readiness gating and roll back on their own).
#[must_use]
pub fn may_replace(healthy_elsewhere: u32, hosts: u32) -> bool {
    hosts <= 1 || healthy_elsewhere >= 1
}

/// Steps of a run, in order. Everything up to and including
/// [`Step::Preflight`] can be cancelled; [`Step::ControlPlane`] is the
/// point of no return for *cancel* (a rollback is still possible until
/// [`Step::Contract`] applied contract migrations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Signature, compatibility, self-backup, agents online.
    Preflight,
    /// Per host: download, pull images, expand migrations, replace the
    /// containers with readiness gating; then the health check.
    ControlPlane,
    /// Contract migrations (after every instance runs the new release).
    Contract,
    /// Agents in batches.
    Agents,
}

impl Step {
    /// All steps in order.
    pub const ALL: [Self; 4] = [
        Self::Preflight,
        Self::ControlPlane,
        Self::Contract,
        Self::Agents,
    ];

    /// Stable key.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::ControlPlane => "control_plane",
            Self::Contract => "contract",
            Self::Agents => "agents",
        }
    }

    /// Parses a key.
    #[must_use]
    pub fn parse(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == key)
    }

    /// Human title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Preflight => "Preflight",
            Self::ControlPlane => "Control plane",
            Self::Contract => "Contract migrations",
            Self::Agents => "Agents",
        }
    }

    /// A run may still be cancelled while it has not started this step.
    #[must_use]
    pub const fn cancellable_before(self) -> bool {
        matches!(self, Self::ControlPlane | Self::Contract | Self::Agents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::sample;

    fn v(s: &str) -> Version {
        s.parse().unwrap()
    }

    #[test]
    fn upgrade_rules() {
        let mut m = sample("1.2.0");
        m.min_compatible_version = v("1.1.0");
        m.dependencies.get_mut(DEP_POSTGRES).unwrap().tag = "16-alpine".into();
        assert!(check_upgrade(&v("1.1.3"), &m, Some(16)).is_ok());
        assert!(check_upgrade(&v("1.1.3"), &m, None).is_ok());
        assert!(matches!(
            check_upgrade(&v("1.2.0"), &m, None),
            Err(Refusal::NotNewer { .. })
        ));
        assert!(matches!(
            check_upgrade(&v("1.3.0"), &m, None),
            Err(Refusal::NotNewer { .. })
        ));
        assert!(matches!(
            check_upgrade(&v("1.0.9"), &m, None),
            Err(Refusal::TooOld { .. })
        ));
        m.dependencies.get_mut(DEP_POSTGRES).unwrap().tag = "17-alpine".into();
        assert!(matches!(
            check_upgrade(&v("1.1.3"), &m, Some(16)),
            Err(Refusal::PostgresMajor {
                from: 16,
                to: 17,
                ..
            })
        ));
        assert!(
            check_upgrade(&v("1.1.3"), &m, None).is_ok(),
            "external database"
        );
        assert_eq!(postgres_major("16.4-alpine"), Some(16));
        assert_eq!(postgres_major("latest"), None);
    }

    #[test]
    fn offers_follow_the_channel() {
        assert!(offered(&v("1.0.0"), Channel::Stable, &v("1.1.0")));
        assert!(!offered(&v("1.0.0"), Channel::Stable, &v("1.1.0-rc.1")));
        assert!(offered(&v("1.0.0"), Channel::Beta, &v("1.1.0-rc.1")));
        assert!(offered(&v("1.0.0"), Channel::Beta, &v("1.0.1")));
        assert!(!offered(&v("1.1.0"), Channel::Beta, &v("1.1.0-rc.1")));
        assert!(!offered(&v("1.1.0"), Channel::Stable, &v("1.1.0")));
    }

    fn agent(id: u32, name: &str, version: &str, online: bool, cp: bool) -> AgentTarget<u32> {
        AgentTarget {
            id,
            name: name.into(),
            version: version.parse().ok(),
            online,
            control_plane: cp,
        }
    }

    #[test]
    fn agents_are_batched_after_a_canary() {
        let agents = vec![
            agent(1, "e", "1.0.0", true, false),
            agent(2, "a", "1.0.0", true, false),
            agent(3, "cp", "1.0.0", true, true),
            agent(4, "d", "1.1.0", true, false),
            agent(5, "c", "", true, false),
            agent(6, "b", "1.0.0", false, false),
            agent(7, "f", "1.0.0", true, false),
            agent(8, "g", "1.0.0", true, false),
        ];
        let policy = AgentPolicy {
            batch_size: 2,
            ..AgentPolicy::default()
        };
        let p = plan_agents(&agents, &v("1.1.0"), policy);
        assert_eq!(p.batches, vec![vec![2], vec![5, 1], vec![7, 8]]);
        assert_eq!(p.up_to_date, vec![4]);
        assert_eq!(p.offline, vec![6]);
        assert_eq!(p.with_control_plane, vec![3]);

        let none = plan_agents(&agents[3..4], &v("1.1.0"), policy);
        assert!(none.batches.is_empty());
        let zero = plan_agents(
            &agents,
            &v("1.1.0"),
            AgentPolicy {
                batch_size: 0,
                ..policy
            },
        );
        assert_eq!(zero.batches.len(), 5, "batch size 0 counts as 1");
    }

    #[test]
    fn batches_stop_beyond_the_threshold() {
        let p = AgentPolicy {
            failure_threshold: 1,
            ..AgentPolicy::default()
        };
        assert_eq!(after_batch(1, 0, 0, p), BatchVerdict::Continue);
        assert_eq!(after_batch(1, 1, 1, p), BatchVerdict::Continue);
        assert_eq!(after_batch(2, 1, 2, p), BatchVerdict::Stop);
        assert_eq!(
            after_batch(1, 1, 1, AgentPolicy::default()),
            BatchVerdict::Stop
        );
        // L8: a failed canary stops the rollout even when the threshold
        // would allow the failure.
        assert_eq!(after_batch(0, 1, 1, p), BatchVerdict::Stop);
        assert_eq!(after_batch(0, 0, 0, p), BatchVerdict::Continue);
    }

    #[test]
    fn rollback_triggers() {
        let deadline = Duration::from_secs(300);
        let ok = HostHealth {
            host_reported_success: true,
            instances_on_target: 1,
            instances_expected: 1,
            agent_connected: true,
            ..HostHealth::default()
        };
        assert_eq!(
            host_verdict(ok, Duration::ZERO, deadline),
            HealthVerdict::Healthy
        );
        let failed = HostHealth {
            host_reported_failure: true,
            ..ok
        };
        assert!(matches!(
            host_verdict(failed, Duration::ZERO, deadline),
            HealthVerdict::Failed(_)
        ));
        let no_instance = HostHealth {
            instances_on_target: 0,
            ..ok
        };
        assert!(matches!(
            host_verdict(no_instance, Duration::from_secs(10), deadline),
            HealthVerdict::Waiting(_)
        ));
        assert!(matches!(
            host_verdict(no_instance, deadline, deadline),
            HealthVerdict::Failed(why) if why.contains("timed out")
        ));
        let no_agent = HostHealth {
            agent_connected: false,
            ..ok
        };
        assert!(matches!(
            host_verdict(no_agent, deadline, deadline),
            HealthVerdict::Failed(why) if why.contains("agent")
        ));
        let running = HostHealth::default();
        assert!(matches!(
            host_verdict(running, Duration::ZERO, deadline),
            HealthVerdict::Waiting(_)
        ));
    }

    #[test]
    fn never_zero_healthy_instances() {
        assert!(may_replace(0, 1), "single host: readiness-gated swap");
        assert!(!may_replace(0, 2));
        assert!(may_replace(1, 2));
    }

    #[test]
    fn rollout_order_and_cancel_points() {
        assert_eq!(
            Step::ALL.map(Step::key),
            ["preflight", "control_plane", "contract", "agents"]
        );
        assert!(Step::ALL.windows(2).all(|w| w[0] < w[1]));
        assert!(!Step::Preflight.cancellable_before());
        assert!(Step::ControlPlane.cancellable_before());
        assert_eq!(Step::parse("contract"), Some(Step::Contract));
        assert_eq!(Step::parse("x"), None);
    }
}
