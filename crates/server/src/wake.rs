//! Waking leader-side schedulers on every instance.
//!
//! The cron, backup and host-maintenance schedulers and the `routing`
//! leader's generated-domain pass run on whichever
//! instance holds their leader role and sleep until their next due slot
//! (or their tick). A change on *this* instance wakes the local scheduler
//! directly; [`changed`] also sends `NOTIFY kubeify_wake,
//! '<scheduler>:<instance>'`, and every instance's [`listen`] (on the
//! process's shared `LISTEN` connection) wakes its own scheduler for
//! changes made elsewhere — so in HA a change reaches the leader within
//! [`NOTIFY_COALESCE`] instead of its tick. Changes on one instance
//! within that window send one notification per scheduler (a burst of
//! changes, or one change that kicks several servers, costs one
//! `NOTIFY`). Waking a scheduler that is not
//! leading here is harmless (one extra pass if it leads later). A lost
//! notification only delays the pass until the scheduler's own tick; when
//! the listener may have missed some it wakes every scheduler once.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use kubeify_core::InstanceId;
use tokio_util::sync::CancellationToken;

use crate::state::AppState;

/// NOTIFY channel. Payload: `<scheduler>:<instance id>` (the sender).
pub const CHANNEL: &str = "kubeify_wake";

/// Changes of one scheduler's work on one instance within this window
/// send one `NOTIFY` (after the window, so it follows every change in it).
pub const NOTIFY_COALESCE: Duration = Duration::from_millis(250);

/// A leader-side scheduler that sleeps until it is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheduler {
    /// Cron jobs (`ops::cron`).
    Cron,
    /// Backup policies (`backup::schedule`).
    Backups,
    /// Host maintenance runs (`hostmaint::scheduler`).
    HostMaint,
    /// Generated and preview domains (`routing`).
    Routing,
    /// Managed DNS records at Cloudflare (`cloudflare::dns`, n78).
    CloudflareDns,
}

impl Scheduler {
    const ALL: [Self; 5] = [
        Self::Cron,
        Self::Backups,
        Self::HostMaint,
        Self::Routing,
        Self::CloudflareDns,
    ];

    /// Name in the payload.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cron => "cron",
            Self::Backups => "backups",
            Self::HostMaint => "hostmaint",
            Self::Routing => "routing",
            Self::CloudflareDns => "cloudflare_dns",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }

    /// Wakes this instance's scheduler.
    pub fn wake_local(self) {
        match self {
            Self::Cron => crate::ops::cron::wake_scheduler(),
            Self::Backups => crate::backup::schedule::wake_scheduler(),
            Self::HostMaint => crate::hostmaint::scheduler::wake(),
            Self::Routing => crate::routing::wake_generated(),
            Self::CloudflareDns => crate::cloudflare::dns::wake(),
        }
    }
}

/// The payload of a wake-up sent by `instance`.
#[must_use]
pub fn payload(s: Scheduler, instance: InstanceId) -> String {
    format!("{}:{instance}", s.as_str())
}

/// The scheduler a payload wakes, unless `me` sent it (already woken).
#[must_use]
pub fn parse(payload: &str, me: InstanceId) -> Option<Scheduler> {
    let (name, from) = payload.split_once(':')?;
    let s = Scheduler::parse(name)?;
    (from != me.to_string()).then_some(s)
}

/// Notifications scheduled and not yet sent, per scheduler and sending
/// instance (tests run several instances in one process).
fn pending() -> &'static Mutex<HashSet<(Scheduler, InstanceId)>> {
    static P: OnceLock<Mutex<HashSet<(Scheduler, InstanceId)>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Takes the right to send the next notification of `s` from `instance`:
/// false when one is already scheduled (it is sent after this change, so
/// it covers it).
fn schedule_notify(s: Scheduler, instance: InstanceId) -> bool {
    pending()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((s, instance))
}

/// The scheduled notification is about to be sent: later changes schedule
/// another.
fn take_notify(s: Scheduler, instance: InstanceId) {
    pending()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&(s, instance));
}

/// What `s` schedules changed (after commit): wakes it here at once and,
/// in the background, on every other instance (one `NOTIFY` per
/// [`NOTIFY_COALESCE`]).
pub fn changed(state: &AppState, s: Scheduler) {
    s.wake_local();
    let me = state.instance_id;
    if !schedule_notify(s, me) {
        return;
    }
    let pool = state.pool.clone();
    let payload = payload(s, me);
    tokio::spawn(async move {
        tokio::time::sleep(NOTIFY_COALESCE).await;
        // Cleared before sending: a change committed after this point
        // schedules its own notification.
        take_notify(s, me);
        if let Err(e) = kubeify_db::servers::notify(&pool, CHANNEL, &payload).await {
            tracing::debug!(error = %e, "cannot notify other instances' schedulers");
        }
    });
}

/// Wakes local schedulers on other instances' changes (every instance).
pub async fn listen(state: AppState, stop: CancellationToken) {
    let me = state.instance_id;
    let mut backoff = Duration::from_millis(200);
    loop {
        let connect = async {
            let mut l = kubeify_db::pool::listener(&state.pool).await?;
            l.listen(CHANNEL).await?;
            Ok::<_, sqlx::Error>(l)
        };
        let mut l = tokio::select! {
            () = stop.cancelled() => return,
            r = connect => match r {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "scheduler wake listener: connect failed");
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(Duration::from_secs(10));
                    continue;
                }
            },
        };
        backoff = Duration::from_millis(200);
        loop {
            let n = tokio::select! {
                () = stop.cancelled() => return,
                n = l.try_recv() => n,
            };
            match n {
                Ok(Some(n)) => {
                    if let Some(s) = parse(n.payload(), me) {
                        s.wake_local();
                    }
                }
                // Some may have been missed: one pass each.
                Ok(None) => Scheduler::ALL.into_iter().for_each(Scheduler::wake_local),
                Err(e) => {
                    tracing::warn!(error = %e, "scheduler wake listener failed; reconnecting");
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_round_trip_and_skip_the_sender() {
        let me = InstanceId::generate();
        let other = InstanceId::generate();
        for s in Scheduler::ALL {
            assert_eq!(parse(&payload(s, other), me), Some(s));
            assert_eq!(parse(&payload(s, me), me), None, "own change");
        }
        assert_eq!(parse("nonsense", me), None);
        assert_eq!(parse(&format!("other:{other}"), me), None);
    }

    #[test]
    fn notifications_coalesce_per_scheduler_and_instance() {
        let a = InstanceId::generate();
        let b = InstanceId::generate();
        assert!(schedule_notify(Scheduler::Routing, a));
        assert!(!schedule_notify(Scheduler::Routing, a), "one pending send");
        assert!(schedule_notify(Scheduler::Cron, a), "per scheduler");
        assert!(schedule_notify(Scheduler::Routing, b), "per instance");
        take_notify(Scheduler::Routing, a);
        assert!(schedule_notify(Scheduler::Routing, a), "after the send");
        for (s, i) in [
            (Scheduler::Routing, a),
            (Scheduler::Cron, a),
            (Scheduler::Routing, b),
        ] {
            take_notify(s, i);
        }
    }
}
