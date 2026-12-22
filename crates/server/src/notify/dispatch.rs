//! From the outbox to the receivers.
//!
//! 1. A source calls [`super::emit`] in its transaction: the event row and
//!    a `pg_notify` commit (or roll back) with the change itself.
//! 2. The **dispatcher** (leader-elected, one per installation) wakes on
//!    the notification, and sweeps every `notifications.dispatch_interval`
//!    for anything it missed. For each event it plans the deliveries
//!    ([`super::resolve`]), coalesces repeats, inserts one delivery row per
//!    target (unique per event and target, so a crash between planning and
//!    marking can't duplicate one) and queues a `notify.deliver` job per
//!    pending delivery, then marks the event dispatched — all in one
//!    transaction.
//! 3. **Workers** run `notify.deliver`: rate limit per channel, send,
//!    record the outcome in the delivery log; retry transient failures with
//!    exponential backoff; after repeated permanent failures turn the
//!    channel off and emit `notification.channel_disabled`.

use std::time::Duration;

use kubeify_core::UserId;
use kubeify_core::authz::{Actor, Identity};
use kubeify_db::notify::{self as db, NewDelivery, StoredEvent};
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use kubeify_db::{DbError, Leadership};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::channels;
use super::event::{Audience, Event, info};
use super::format::Message;
use super::net::SendError;
use super::resolve::{Personal, channels_for, may_receive};
use crate::state::AppState;

/// Failed deliveries in a row that turn a channel off.
pub const DISABLE_AFTER: i32 = 5;
/// How often old events and orphaned deliveries are cleaned up.
const PRUNE_EVERY: Duration = Duration::from_secs(3600);

/// A planned target.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PlannedTarget {
    org_id: Option<Uuid>,
    channel_id: Option<Uuid>,
    user_id: Option<Uuid>,
}

async fn plan(conn: &mut PgConnection, ev: &StoredEvent) -> Result<Vec<PlannedTarget>, DbError> {
    let mut out = Vec::new();
    let orgs: Option<Vec<Uuid>> = match (ev.org_id, ev.subject_user_id) {
        (Some(o), _) => Some(vec![o]),
        (None, Some(u)) => Some(subject_orgs(conn, u).await?),
        (None, None) => None,
    };
    if orgs.as_ref().is_none_or(|o| !o.is_empty()) {
        let rules = db::candidate_rules(&mut *conn, orgs.as_deref(), ev.project_id).await?;
        for channel in channels_for(ev, &rules) {
            let org = rules
                .iter()
                .find(|r| r.channel_id == channel)
                .map(|r| r.org_id);
            out.push(PlannedTarget {
                org_id: org,
                channel_id: Some(channel),
                user_id: None,
            });
        }
    }
    if let Some(reach) = personal_reach(ev) {
        for c in db::personal_candidates(&mut *conn, reach).await? {
            let p = Personal::from_stored(c.email_events, c.min_severity, c.muted_projects);
            if !p.wants(ev) {
                continue;
            }
            let id = UserId::from_uuid(c.user_id);
            let Some(user) = kubeify_db::tenancy::get_user(&mut *conn, id).await? else {
                continue;
            };
            let grants = kubeify_db::tenancy::load_grants(&mut *conn, id).await?;
            let actor = Actor::new(Identity::User { user_id: id }, user.instance_admin, grants);
            if may_receive(&actor, ev) {
                out.push(PlannedTarget {
                    org_id: ev.org_id,
                    channel_id: None,
                    user_id: Some(c.user_id),
                });
            }
        }
    }
    Ok(out)
}

/// Whose settings to load for an event's personal emails (`None`: nobody
/// may get one). Instance-wide events only reach people who can hold the
/// permission their audience needs, so they never load every user's grants.
fn personal_reach(ev: &StoredEvent) -> Option<db::PersonalReach> {
    let audience = info(&ev.kind)?.audience;
    if audience == Audience::Subject {
        return None;
    }
    match (ev.org_id, audience) {
        (Some(o), _) => Some(db::PersonalReach::Members(o)),
        (None, Audience::Org | Audience::InstanceUpdate) => Some(db::PersonalReach::InstanceAdmins),
        (None, Audience::ServerPool) => Some(db::PersonalReach::PoolReaders),
        // Resource, approver and notification-manager events always
        // belong to an org.
        (None, _) => None,
    }
}

/// Orgs whose channels receive a user's own security events: only those
/// the user administers (`member:manage` or `audit:read` at org scope).
/// Being a member is not enough: an admin of another org could enrol
/// someone and then read their sign-ins, tokens and 2FA changes.
async fn subject_orgs(conn: &mut PgConnection, user: Uuid) -> Result<Vec<Uuid>, DbError> {
    use kubeify_core::authz::{Permission, Target, authorize};
    let id = UserId::from_uuid(user);
    let Some(u) = kubeify_db::tenancy::get_user(&mut *conn, id).await? else {
        return Ok(Vec::new());
    };
    let grants = kubeify_db::tenancy::load_grants(&mut *conn, id).await?;
    let actor = Actor::new(Identity::User { user_id: id }, u.instance_admin, grants);
    Ok(db::orgs_of_user(&mut *conn, user)
        .await?
        .into_iter()
        .filter(|o| {
            let target = Target::Org {
                org_id: kubeify_core::OrgId::from_uuid(*o),
            };
            authorize(&actor, Permission::MemberManage, &target).is_ok()
                || authorize(&actor, Permission::AuditRead, &target).is_ok()
        })
        .collect())
}

/// Why a planned personal email may no longer be sent: the planner's
/// authorization check again, with the recipient's current grants (a
/// membership or role revoked while the delivery was queued or retrying).
async fn recipient_revoked(
    conn: &mut PgConnection,
    user: &kubeify_db::tenancy::User,
    ev: &StoredEvent,
) -> Result<Option<&'static str>, DbError> {
    let grants = kubeify_db::tenancy::load_grants(&mut *conn, user.id).await?;
    let actor = Actor::new(
        Identity::User { user_id: user.id },
        user.instance_admin,
        grants,
    );
    Ok((!may_receive(&actor, ev))
        .then_some("The recipient’s access to this event was revoked before delivery."))
}

/// Why a planned channel delivery may no longer be sent: a user's own
/// security event reaches only the channels of orgs that user still
/// administers (rights lost after planning: skipped).
async fn channel_revoked(
    conn: &mut PgConnection,
    channel_org: Uuid,
    ev: &StoredEvent,
) -> Result<Option<&'static str>, DbError> {
    let (None, Some(subject)) = (ev.org_id, ev.subject_user_id) else {
        return Ok(None);
    };
    Ok(
        (!subject_orgs(conn, subject).await?.contains(&channel_org)).then_some(
            "This person’s administrator access to the organization was revoked before delivery.",
        ),
    )
}

/// Plans and queues the deliveries of one event (no-op when it was already
/// dispatched). Returns how many deliveries were queued.
///
/// # Errors
///
/// Database errors (the event stays undispatched and is retried).
pub async fn dispatch(state: &AppState, id: Uuid) -> Result<usize, DbError> {
    let mut tx = state.pool.begin().await?;
    let Some(ev) = db::lock_undispatched(&mut tx, id).await? else {
        return Ok(0);
    };
    let targets = plan(&mut tx, &ev).await?;
    let window = time::Duration::try_from(state.config.notifications.coalesce_window)
        .unwrap_or(time::Duration::ZERO);
    let since = OffsetDateTime::now_utc() - window;
    let mut queued = 0;
    for t in targets {
        let (status, coalesced, note) = match ev.coalesce_key.as_deref() {
            Some(key) if !window.is_zero() => {
                if db::recent_for_target(&mut *tx, t.channel_id, t.user_id, key, since).await? {
                    (
                        "suppressed",
                        0,
                        Some(
                            "Kubeify held back this alert because it recently sent the same one here.".to_owned(),
                        ),
                    )
                } else {
                    let n =
                        db::suppressed_since_last(&mut *tx, t.channel_id, t.user_id, key).await?;
                    ("pending", i32::try_from(n).unwrap_or(i32::MAX), None)
                }
            }
            _ => ("pending", 0, None),
        };
        let delivery = NewDelivery {
            id: Uuid::now_v7(),
            event_id: ev.id,
            org_id: t.org_id,
            channel_id: t.channel_id,
            user_id: t.user_id,
            status,
            coalesce_key: ev.coalesce_key.clone(),
            coalesced,
            note,
        };
        if db::insert_delivery(&mut *tx, &delivery).await? && status == "pending" {
            state
                .queue
                .enqueue_in(
                    &mut tx,
                    &DeliverJob {
                        delivery_id: delivery.id,
                    },
                    EnqueueOptions::new()
                        .idempotency_key(format!("notify-delivery:{}", delivery.id)),
                )
                .await?;
            queued += 1;
        }
    }
    db::mark_dispatched(&mut *tx, ev.id).await?;
    tx.commit().await?;
    tracing::debug!(event = %ev.id, kind = %ev.kind, queued, "notification event dispatched");
    Ok(queued)
}

async fn sweep(state: &AppState) {
    let ids = match db::undispatched(&state.pool, OffsetDateTime::now_utc(), 200).await {
        Ok(ids) => ids,
        Err(e) => {
            tracing::warn!(error = %e, "notifications: cannot list pending events");
            return;
        }
    };
    for id in ids {
        if let Err(e) = dispatch(state, id).await {
            tracing::warn!(event = %id, error = %e, "notifications: dispatch failed; will retry");
        }
    }
}

async fn prune(state: &AppState) {
    let day_ago = OffsetDateTime::now_utc() - time::Duration::DAY;
    match db::give_up_orphaned(&state.pool, day_ago).await {
        Ok(n) if n > 0 => tracing::warn!(
            deliveries = n,
            "notifications: gave up on orphaned deliveries"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "notifications: cannot clean up deliveries"),
    }
    let keep = time::Duration::try_from(state.config.notifications.retention)
        .unwrap_or(time::Duration::days(30));
    match db::prune_events(&state.pool, OffsetDateTime::now_utc() - keep).await {
        Ok(n) if n > 0 => tracing::info!(events = n, "notifications: pruned old events"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "notifications: prune failed"),
    }
}

/// The dispatcher loop of the leader.
pub async fn run(state: AppState, leadership: Leadership) {
    tracing::info!(
        term = leadership.term(),
        "notification dispatcher: starting"
    );
    let mut listener: Option<kubeify_db::listen::Listener> = None;
    let mut tick = tokio::time::interval(state.config.notifications.dispatch_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_prune: Option<tokio::time::Instant> = None;
    loop {
        if listener.is_none() {
            match kubeify_db::pool::listener(&state.pool).await {
                Ok(mut l) => match l.listen(db::NOTIFY_CHANNEL).await {
                    Ok(()) => listener = Some(l),
                    Err(e) => tracing::warn!(error = %e, "notifications: LISTEN failed"),
                },
                Err(e) => tracing::warn!(error = %e, "notifications: cannot connect the listener"),
            }
            // Anything announced while not listening is picked up here.
            sweep(&state).await;
        }
        let next = async {
            match listener.as_mut() {
                Some(l) => l.try_recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = leadership.lost() => break,
            r = next => match r {
                Ok(Some(note)) => {
                    if let Ok(id) = note.payload().parse::<Uuid>()
                        && let Err(e) = dispatch(&state, id).await
                    {
                        tracing::warn!(event = %id, error = %e, "notifications: dispatch failed; will retry");
                    }
                }
                // Reconnected, fell behind, or lost: sweep (and reconnect
                // if needed) on the next turn.
                Ok(None) | Err(_) => listener = None,
            },
            _ = tick.tick() => {
                sweep(&state).await;
                // Hourly.
                if last_prune.is_none_or(|t| t.elapsed() >= PRUNE_EVERY) {
                    last_prune = Some(tokio::time::Instant::now());
                    prune(&state).await;
                }
            }
        }
    }
    tracing::info!(
        term = leadership.term(),
        "notification dispatcher: stopping"
    );
}

/// Job: send one delivery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliverJob {
    /// The delivery.
    pub delivery_id: Uuid,
}

impl Job for DeliverJob {
    const KIND: &'static str = "notify.deliver";
    const MAX_ATTEMPTS: u32 = 10;
}

/// Handler for [`DeliverJob`].
#[derive(Debug, Clone)]
pub struct DeliverHandler {
    /// Server state.
    pub state: AppState,
}

/// Delay before retry number `attempt` (1-based): `base * 2^(attempt-1)`,
/// at most an hour.
#[must_use]
pub fn retry_delay(base: Duration, attempt: u32) -> Duration {
    let exp = attempt.saturating_sub(1).min(16);
    base.checked_mul(1_u32 << exp)
        .unwrap_or(Duration::from_secs(3600))
        .min(Duration::from_secs(3600))
}

impl JobHandler for DeliverHandler {
    type Job = DeliverJob;

    async fn handle(&self, job: DeliverJob, ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(d) = db::get_delivery(&state.pool, job.delivery_id).await? else {
            return Ok(());
        };
        if d.status != "pending" {
            return Ok(());
        }
        let Some(ev) = db::get_event(&state.pool, d.event_id).await? else {
            return Ok(());
        };
        let mut msg = Message::of(
            &ev,
            &d.id.to_string(),
            d.coalesced,
            state.public_base_url().as_deref(),
        );
        let mut channel = None;
        let result = if let Some(cid) = d.channel_id {
            let Some(ch) = db::get_channel(&state.pool, cid).await? else {
                return Ok(());
            };
            if !ch.enabled {
                db::record_attempt(
                    &state.pool,
                    d.id,
                    "skipped",
                    Some("This channel is off."),
                    false,
                )
                .await?;
                return Ok(());
            }
            // Authorization is checked again on every attempt (retries
            // too): planning may be minutes or hours old.
            let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
            if let Some(why) = channel_revoked(&mut conn, ch.org_id, &ev).await? {
                drop(conn);
                db::record_attempt(&state.pool, d.id, "skipped", Some(why), false).await?;
                tracing::info!(delivery = %d.id, "notification delivery skipped: {why}");
                return Ok(());
            }
            drop(conn);
            // A slot of the channel's per-minute limit is reserved under a
            // lock, so concurrent workers never exceed it together. On the
            // last attempt it is sent anyway rather than lost.
            let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
            if !db::reserve_channel_slot(
                &mut conn,
                ch.id,
                d.id,
                i64::from(ch.rate_limit_per_minute),
                ctx.is_final_attempt(),
            )
            .await?
            {
                return Err(JobError::retry_after(
                    "This channel reached its message limit. Kubeify will try again.",
                    Duration::from_secs(20),
                ));
            }
            drop(conn);
            let r = match channels::open(state, &ch).await {
                Ok(creds) => channels::send(state, &ch, &creds, &ev, &msg).await,
                Err(e) => Err(SendError::permanent(format!(
                    "Kubeify couldn’t decrypt this channel’s credentials. Details: {e}"
                ))),
            };
            channel = Some(ch);
            r
        } else if let Some(uid) = d.user_id {
            match kubeify_db::tenancy::get_user(&state.pool, UserId::from_uuid(uid)).await? {
                Some(u) if u.status == kubeify_db::tenancy::UserStatus::Active => {
                    let cfg = &state.config.notifications;
                    let mut conn = state.pool.acquire().await.map_err(DbError::from)?;
                    // Checked again on every attempt (retries too).
                    if let Some(why) = recipient_revoked(&mut conn, &u, &ev).await? {
                        drop(conn);
                        db::record_attempt(&state.pool, d.id, "skipped", Some(why), false).await?;
                        tracing::info!(delivery = %d.id, "notification email skipped: {why}");
                        return Ok(());
                    }
                    match db::reserve_email_slot(
                        &mut conn,
                        uid,
                        d.id,
                        cfg.email_per_minute,
                        cfg.email_global_per_minute,
                    )
                    .await?
                    {
                        db::EmailSlot::Reserved => {}
                        // The instance-wide limit protects the mail
                        // provider: wait, and hold back rather than flood
                        // when it never frees up.
                        db::EmailSlot::GlobalLimited if !ctx.is_final_attempt() => {
                            return Err(JobError::retry_after(
                                "Waiting because this Kubeify reached its email limit.",
                                Duration::from_secs(20),
                            ));
                        }
                        // One person's burst: held back now; their next
                        // email says how many were (a digest line).
                        db::EmailSlot::RecipientLimited | db::EmailSlot::GlobalLimited => {
                            db::hold_back_email(&mut *conn, d.id).await?;
                            tracing::info!(delivery = %d.id, "notification email held back (rate limit)");
                            return Ok(());
                        }
                    }
                    msg.held_emails = db::emails_held_since_last(&mut *conn, uid).await?;
                    drop(conn);
                    channels::send_email(state, &u.email, &msg).await
                }
                _ => {
                    db::record_attempt(
                        &state.pool,
                        d.id,
                        "skipped",
                        Some("This account was removed or disabled."),
                        false,
                    )
                    .await?;
                    return Ok(());
                }
            }
        } else {
            return Ok(());
        };
        match result {
            Ok(()) => {
                db::record_attempt(&state.pool, d.id, "sent", None, true).await?;
                if let Some(ch) = &channel {
                    db::channel_succeeded(&state.pool, ch.id).await?;
                }
                tracing::info!(delivery = %d.id, kind = %ev.kind, "notification delivered");
                Ok(())
            }
            Err(SendError::Transient {
                message,
                retry_after,
            }) if !ctx.is_final_attempt() => {
                db::record_attempt(&state.pool, d.id, "pending", Some(&message), true).await?;
                let delay = retry_after.unwrap_or_else(|| {
                    retry_delay(state.config.notifications.retry_base, ctx.attempt())
                });
                Err(JobError::retry_after(message, delay))
            }
            Err(e) => {
                let message = e.to_string();
                failed(state, &d, channel.as_ref(), &message).await?;
                Err(JobError::permanent(message))
            }
        }
    }
}

/// Records a failed delivery; turns the channel off after
/// [`DISABLE_AFTER`] failures in a row (and says so).
async fn failed(
    state: &AppState,
    d: &db::Delivery,
    ch: Option<&db::Channel>,
    message: &str,
) -> Result<(), DbError> {
    let mut tx = state.pool.begin().await?;
    db::record_attempt(&mut *tx, d.id, "failed", Some(message), true).await?;
    if let Some(ch) = ch
        && db::channel_failed(&mut tx, ch.id, message, DISABLE_AFTER).await?
    {
        tracing::warn!(channel = %ch.id, "notification channel turned off after repeated failures");
        crate::audit::record_system(
            &mut tx,
            crate::audit::AuditEntry::new(
                "notification_channel.disabled",
                crate::audit::AuditTarget::org(
                    kubeify_core::OrgId::from_uuid(ch.org_id),
                    "notification_channel",
                    ch.id,
                    ch.name.clone(),
                ),
            )
            .metadata(json!({"kind": ch.kind, "failures": DISABLE_AFTER, "last_error": message})),
        )
        .await?;
        super::emit(
            &mut tx,
            Event::new(
                "notification.channel_disabled",
                format!("Notification channel “{}” was turned off", ch.name),
            )
            .org(ch.org_id)
            .detail(format!(
                "{DISABLE_AFTER} deliveries in a row failed. Last error: {message}. Fix the channel, then turn it back on."
            ))
            .link("/settings/notifications")
            .meta(json!({"channel_id": ch.id, "channel_name": ch.name, "channel_kind": ch.kind})),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        let b = Duration::from_secs(15);
        assert_eq!(retry_delay(b, 1), Duration::from_secs(15));
        assert_eq!(retry_delay(b, 2), Duration::from_secs(30));
        assert_eq!(retry_delay(b, 4), Duration::from_secs(120));
        assert_eq!(retry_delay(b, 20), Duration::from_secs(3600));
    }
}
