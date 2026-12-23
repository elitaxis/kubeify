//! Backup schedules and retention.
//!
//! **Scheduling**: the `backups` leader wakes at the earliest due slot (at
//! least every [`TICK`], and when a policy changes), locks due
//! policies (`FOR UPDATE SKIP LOCKED`) and plans each with the cron
//! missed-run policy ([`kubeify_core::ops::cron::plan_due`]) using the
//! policy's `missed_after_seconds` as the starting deadline: the latest due
//! slot runs if it is at most that late, every other slot is **missed**
//! (`backup.missed` event with the count). A slot whose previous backup is
//! still running is missed too (backups of one resource never overlap).
//! Schedules are evaluated in the policy's IANA time zone (DST as for
//! scheduled jobs).
//!
//! **Retention** (`backup.prune`, after every successful backup of a
//! policy): grandfather-father-son selection over the policy's successful
//! backups in its time zone ([`kubeify_core::ops::backup::select`]); the
//! rest are deleted from every destination holding a copy (manifest
//! first) and marked pruned.

use std::time::Duration;

use kubeify_core::ops::backup::{CivilDate, Retention, civil_date, select};
use kubeify_core::ops::cron as core_cron;
use kubeify_core::validate::CronSchedule;
use kubeify_core::{Error as CoreError, ResourceId};
use kubeify_db::backups::{self as db, Policy};
use kubeify_db::deploy as ddb;
use kubeify_db::queue::{EnqueueOptions, Job, JobContext, JobError, JobHandler};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{destinations, events, run};
use crate::ops::cron::{next_run, time_zone};
use crate::state::AppState;

/// Longest the scheduler sleeps: it wakes at the earliest due slot and
/// when a policy changes on any instance ([`crate::wake`]; a lost
/// notification is seen within this; policies allow at least 60 s of delay
/// before a slot counts as missed). Each wake-up reads one
/// [`db::SchedulerOutlook`]; the policy pass runs only when a slot is due
/// (or after a wake-up), the crash-recovery sweeps only while a backup,
/// restore, restore test or prune is in flight.
pub const TICK: Duration = Duration::from_secs(30);
/// How often archives left without copies are pruned
/// ([`db::copyless_unmanaged`]; they qualify ten minutes after they
/// finished).
const COPYLESS_EVERY: Duration = Duration::from_secs(10 * 60);
/// Shortest pause between two passes.
const MIN_TICK: Duration = Duration::from_secs(1);

fn scheduler_wake() -> &'static tokio::sync::Notify {
    static W: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    W.get_or_init(tokio::sync::Notify::new)
}

/// Wakes this instance's scheduler (a policy was created, changed or
/// deleted).
pub fn wake_scheduler() {
    scheduler_wake().notify_one();
}

/// The next slot of a policy after `after` (`None`: on demand only or
/// invalid).
#[must_use]
pub fn next_of(p: &Policy, after: OffsetDateTime) -> Option<OffsetDateTime> {
    let schedule = CronSchedule::parse(p.schedule.as_deref()?).ok()?;
    let tz = time_zone(&p.timezone)?;
    next_run(&schedule, &tz, after)
}

/// A policy's retention rules.
#[must_use]
pub fn retention_of(p: &Policy) -> Retention {
    let u = |v: i32| u32::try_from(v).unwrap_or(0);
    Retention {
        keep_last: u(p.keep_last),
        keep_daily: u(p.keep_daily),
        keep_weekly: u(p.keep_weekly),
        keep_monthly: u(p.keep_monthly),
    }
    .bounded()
}

/// The civil date of `t` in the IANA zone `tz` (UTC when unknown).
#[must_use]
pub fn civil_in(t: OffsetDateTime, tz: &str) -> Option<CivilDate> {
    let offset = time_zone(tz)
        .and_then(|z| {
            let ts = jiff::Timestamp::from_second(t.unix_timestamp()).ok()?;
            Some(z.to_offset(ts).seconds())
        })
        .unwrap_or(0);
    civil_date(t.unix_timestamp(), offset)
}

/// One full scheduler pass: due policies, then every crash-recovery
/// sweep. Returns backups queued.
pub async fn tick(state: &AppState) -> Result<usize, CoreError> {
    let queued = schedule_due(state).await?;
    recover(state).await?;
    prune_copyless(state).await?;
    Ok(queued)
}

/// Queues (or records as missed) the slots of due policies. Returns
/// backups queued.
async fn schedule_due(state: &AppState) -> Result<usize, CoreError> {
    let now = OffsetDateTime::now_utc();
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let due = db::lock_due_policies(&mut tx, now, 100).await?;
    let mut queued = 0;
    let mut missed_events = Vec::new();
    for p in due {
        let Some(next_at) = p.next_run_at else {
            continue;
        };
        let plan = core_cron::plan_due(
            next_at.unix_timestamp(),
            now.unix_timestamp(),
            i64::from(p.missed_after_seconds),
            |t| {
                OffsetDateTime::from_unix_timestamp(t)
                    .ok()
                    .and_then(|t| next_of(&p, t))
                    .map(OffsetDateTime::unix_timestamp)
            },
        );
        let mut missed = plan.missed;
        let mut reason =
            "The main Kubeify server didn’t start the scheduled backup in time.".to_owned();
        if let Some(slot) = plan
            .run
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
        {
            let r = ddb::get_resource(&mut *tx, ResourceId::from_uuid(p.resource_id)).await?;
            db::lock_resource_backups(&mut tx, p.resource_id).await?;
            let busy = !db::active_backups(&mut *tx, p.resource_id)
                .await?
                .is_empty();
            let restoring = !db::active_restores(&mut *tx, p.resource_id)
                .await?
                .is_empty();
            match r {
                Some(r) if r.deleted_at.is_none() && restoring => {
                    missed += 1;
                    reason = "a restore into the resource was running".into();
                }
                Some(r) if r.deleted_at.is_none() && !busy => {
                    let dests = db::policy_destinations(&mut *tx, p.id).await?;
                    // Snapshots stay in the cluster: no destinations.
                    if dests.is_empty() && p.method != "snapshot" {
                        missed += 1;
                        reason = "the schedule has no destinations".into();
                    } else {
                        run::queue_backup(
                            state,
                            &mut tx,
                            &r,
                            &run::NewBackup {
                                trigger: "schedule",
                                policy_id: Some(p.id),
                                source_kind: p.source_kind.clone(),
                                volume: p.volume.clone(),
                                destinations: dests,
                                scheduled_for: Some(slot),
                                requested_by: None,
                                restore_test: p.restore_test,
                                method: p.method.clone(),
                            },
                        )
                        .await?;
                        queued += 1;
                    }
                }
                Some(r) if r.deleted_at.is_none() => {
                    missed += 1;
                    reason = "the previous backup of the resource was still running".into();
                }
                _ => {}
            }
        }
        if missed > 0 {
            missed_events.push((p.clone(), missed, reason));
        }
        let next = plan
            .next
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok());
        db::set_next_run(&mut *tx, p.id, next).await?;
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    for (p, n, reason) in missed_events {
        missed_event(state, &p, n, &reason).await;
    }
    Ok(queued)
}

/// Finishes backups, restore tests, prunes and restores whose job died.
async fn recover(state: &AppState) -> Result<(), CoreError> {
    // Rows whose job ended without finishing them (crashes).
    for id in db::stuck_backups(&state.pool).await? {
        if let Some(b) = db::get_backup(&state.pool, id).await? {
            let _ = run::finish(state, &b, Err("the backup was interrupted".into())).await;
        }
    }
    // Restore tests whose job died: finished from their agent command
    // (they no longer hold the backup), left alone while it runs.
    for id in db::stuck_restore_tests(&state.pool).await? {
        super::restore::finish_stuck_test(state, id).await?;
    }
    // Prune markers of prunes that died: the backups are usable again
    // (retention picks them up on its next run).
    for id in db::clear_stale_prunes(&state.pool).await? {
        tracing::warn!(backup = %id, "cleared the marker of an interrupted prune");
    }
    // Restores whose job died: finished from their agent command once it
    // answered; left running (the target locked) while it may still
    // write (DS 7–8 N12).
    for id in db::stuck_restores(&state.pool).await? {
        super::restore::finish_stuck(state, id).await?;
    }
    Ok(())
}

/// Archives no policy keeps whose every copy is gone: pruned.
async fn prune_copyless(state: &AppState) -> Result<(), CoreError> {
    for id in db::copyless_unmanaged(&state.pool).await? {
        if let Err(e) = prune_backup(state, id, None).await {
            tracing::warn!(backup = %id, error = %e, "cannot mark a backup without copies pruned");
        }
    }
    Ok(())
}

async fn missed_event(state: &AppState, p: &Policy, missed: u32, reason: &str) {
    let Ok(Some(r)) = ddb::get_resource(&state.pool, ResourceId::from_uuid(p.resource_id)).await
    else {
        return;
    };
    let target = crate::deploy::ops::resource_audit(&r);
    if let Ok(mut conn) = state.pool.acquire().await
        && let Err(e) = crate::audit::record_system(
            &mut conn,
            crate::audit::AuditEntry::new("backup.missed", target).metadata(json!({
                "policy_id": p.id, "policy": p.name, "missed": missed, "reason": reason,
            })),
        )
        .await
    {
        tracing::warn!(error = %e, "cannot record the missed backup event");
    }
}

/// The scheduler loop (run while holding the `backups` leader role).
pub async fn run_scheduler(state: AppState, leadership: kubeify_db::Leadership) {
    // The first pass (taking the role) and every wake-up run the policy
    // pass whatever the outlook says.
    let mut woken = true;
    let mut last_copyless: Option<tokio::time::Instant> = None;
    loop {
        let mut wait = TICK;
        match db::scheduler_outlook(&state.pool).await {
            Ok(o) => {
                let now = OffsetDateTime::now_utc();
                if (woken || o.next_due.is_some_and(|at| at <= now))
                    && let Err(e) = schedule_due(&state).await
                {
                    tracing::warn!(error = %e, "backup scheduler pass failed");
                }
                if (woken || o.in_flight)
                    && let Err(e) = recover(&state).await
                {
                    tracing::warn!(error = %e, "backup recovery pass failed");
                }
                if let Some(at) = o.next_due {
                    wait = wait.min(Duration::try_from(at - now).unwrap_or_default());
                }
            }
            Err(e) => tracing::warn!(error = %e, "backups: scheduler outlook"),
        }
        if last_copyless.is_none_or(|t| t.elapsed() >= COPYLESS_EVERY) {
            last_copyless = Some(tokio::time::Instant::now());
            if let Err(e) = prune_copyless(&state).await {
                tracing::warn!(error = %e, "pruning backups without copies failed");
            }
        }
        woken = false;
        tokio::select! {
            () = leadership.lost() => return,
            () = scheduler_wake().notified() => woken = true,
            () = tokio::time::sleep(wait.max(MIN_TICK)) => {}
        }
    }
}

/// Applies a policy's retention.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneJob {
    /// The policy.
    pub policy_id: Uuid,
}

impl Job for PruneJob {
    const KIND: &'static str = "backup.prune";
    const MAX_ATTEMPTS: u32 = 3;
}

/// Handler of [`PruneJob`].
#[derive(Debug, Clone)]
pub struct PruneHandler {
    /// Server state.
    pub state: AppState,
}

/// Queues retention for a policy (coalesced while one is queued).
pub async fn queue_prune(state: &AppState, policy: Uuid) -> Result<(), CoreError> {
    state
        .queue
        .enqueue(
            &PruneJob { policy_id: policy },
            EnqueueOptions::new().idempotency_key(format!(
                "backup-prune:{policy}:{}",
                OffsetDateTime::now_utc().unix_timestamp() / 60
            )),
        )
        .await?;
    Ok(())
}

/// What retention removes: per backup, the destinations whose copy goes
/// (`None`: the whole backup — CSI snapshots, which live in the cluster).
pub type PrunePlan = Vec<(Uuid, Option<Vec<Uuid>>)>;

/// Retention per destination copy: on every destination the policy's
/// rules keep the newest copies *stored there*, so a backup only fills a
/// kept slot where its copy exists (a run of `partial` backups that reached
/// one destination never pushes the last copies off another). Snapshots are
/// one group of their own. `None` when a date cannot be computed.
#[must_use]
pub fn plan_retention(items: &[db::RetentionItem], tz: &str, r: &Retention) -> Option<PrunePlan> {
    use std::collections::BTreeMap;
    // Group key: Some(destination) for archive copies, None for snapshots.
    let mut groups: BTreeMap<Option<Uuid>, Vec<usize>> = BTreeMap::new();
    for (i, it) in items.iter().enumerate() {
        if it.method == "snapshot" {
            groups.entry(None).or_default().push(i);
        } else {
            for d in &it.destinations {
                groups.entry(Some(*d)).or_default().push(i);
            }
        }
    }
    let mut drop: BTreeMap<Uuid, Option<Vec<Uuid>>> = BTreeMap::new();
    for (dest, idx) in groups {
        let dated: Vec<(i64, CivilDate)> = idx
            .iter()
            .map(|&i| {
                let t = items[i].created_at;
                Some((t.unix_timestamp(), civil_in(t, tz)?))
            })
            .collect::<Option<_>>()?;
        let keep = select(&dated, r);
        for (&i, k) in idx.iter().zip(keep) {
            if k {
                continue;
            }
            let id = items[i].id;
            match dest {
                None => {
                    drop.insert(id, None);
                }
                Some(d) => {
                    if let Some(v) = drop.entry(id).or_insert_with(|| Some(Vec::new())) {
                        v.push(d);
                    }
                }
            }
        }
    }
    // Keep the newest-first order of `items`.
    Some(
        items
            .iter()
            .filter_map(|it| drop.remove(&it.id).map(|d| (it.id, d)))
            .collect(),
    )
}

/// The copies retention removes (by policy rules, in its time zone).
pub async fn to_prune(state: &AppState, p: &Policy) -> Result<PrunePlan, CoreError> {
    let items = db::retention_items(&state.pool, p.id).await?;
    Ok(plan_retention(&items, &p.timezone, &retention_of(p)).unwrap_or_default())
}

/// What [`prune_backup`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pruned {
    /// No stored copy is left: the backup is marked pruned.
    Complete,
    /// The chosen copies went; others are kept (or could not be deleted).
    Partial,
    /// A queued or running restore or restore test uses it: nothing done.
    InUse,
    /// Another prune of it is still deleting copies: nothing done (it is
    /// neither pruned nor usable until that finishes; a prune that died is
    /// taken over after [`db::STALE_PRUNE_SECS`]).
    InProgress,
}

/// Deletes a backup's copies on `only` (every destination holding it when
/// `None`); marks it pruned when no stored copy is left. Refused while a
/// restore or restore test of it is queued or running (M5: checked under
/// the backup row's lock, which restores take too).
pub async fn prune_backup(
    state: &AppState,
    id: Uuid,
    only: Option<&[Uuid]>,
) -> Result<Pruned, CoreError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let gate = db::begin_prune(&mut tx, id).await?;
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    match gate {
        db::PruneGate::Started => {}
        db::PruneGate::InUse => return Ok(Pruned::InUse),
        db::PruneGate::InProgress => return Ok(Pruned::InProgress),
        db::PruneGate::Gone => return Ok(Pruned::Complete),
    }
    let result = prune_copies(state, id, only).await;
    match result {
        Ok(Pruned::Complete) => {
            db::mark_pruned(&state.pool, id).await?;
            Ok(Pruned::Complete)
        }
        other => {
            db::end_prune(&state.pool, id).await?;
            other
        }
    }
}

async fn prune_copies(
    state: &AppState,
    id: Uuid,
    only: Option<&[Uuid]>,
) -> Result<Pruned, CoreError> {
    let Some(b) = db::get_backup(&state.pool, id).await? else {
        return Ok(Pruned::Complete);
    };
    // CSI snapshots: delete the VolumeSnapshot in the cluster.
    if b.method == "snapshot" {
        if let Err(e) = super::kube_run::delete_snapshot(state, &b).await {
            tracing::warn!(backup = %id, error = %e, "cannot delete a snapshot");
            return Ok(Pruned::Partial);
        }
        return Ok(Pruned::Complete);
    }
    let mut left = 0;
    for c in db::list_copies(&state.pool, &[id]).await? {
        if c.status != "stored" {
            continue;
        }
        if only.is_some_and(|o| !o.contains(&c.destination_id)) {
            left += 1;
            continue;
        }
        let Some(d) = db::get_destination(&state.pool, c.destination_id).await? else {
            continue;
        };
        // Progress, before and after each copy: keeps the prune marker
        // fresh (a stale one means the prune died and is taken over), also
        // across one slow deletion.
        db::touch_prune(&state.pool, id).await?;
        let deleted = destinations::delete_dirs(state, &d, std::slice::from_ref(&b.dir)).await;
        db::touch_prune(&state.pool, id).await?;
        match deleted {
            Ok((deleted, _)) if deleted.contains(&b.dir) => {
                db::upsert_copy(&state.pool, id, d.id, "pruned", 0, "").await?;
            }
            Ok((_, errs)) => {
                left += 1;
                tracing::warn!(backup = %id, destination = %d.id, errors = ?errs, "cannot prune a backup copy");
            }
            Err(e) => {
                left += 1;
                tracing::warn!(backup = %id, destination = %d.id, error = %e, "cannot prune a backup copy");
            }
        }
    }
    Ok(if left == 0 {
        Pruned::Complete
    } else {
        Pruned::Partial
    })
}

impl JobHandler for PruneHandler {
    type Job = PruneJob;

    async fn handle(&self, job: PruneJob, _ctx: JobContext) -> Result<(), JobError> {
        let state = &self.state;
        let Some(p) = db::get_policy(&state.pool, job.policy_id).await? else {
            return Ok(());
        };
        let plan = to_prune(state, &p)
            .await
            .map_err(|e| JobError::retryable(e.to_string()))?;
        let mut pruned = Vec::new();
        for (id, only) in &plan {
            if prune_backup(state, *id, only.as_deref())
                .await
                .map_err(|e| JobError::retryable(e.to_string()))?
                == Pruned::Complete
            {
                pruned.push(*id);
            }
        }
        // Archives without any stored copy left (their destinations were
        // deleted): nothing to keep, so they leave the retention set.
        for it in db::retention_items(&state.pool, p.id).await? {
            if it.method != "snapshot"
                && it.destinations.is_empty()
                && !plan.iter().any(|(id, _)| *id == it.id)
                && prune_backup(state, it.id, None)
                    .await
                    .map_err(|e| JobError::retryable(e.to_string()))?
                    == Pruned::Complete
            {
                pruned.push(it.id);
            }
        }
        if !pruned.is_empty()
            && let Some(b) = db::get_backup(&state.pool, pruned[0]).await?
        {
            let _ = events::record(
                state,
                "backup.pruned",
                &b,
                json!({"pruned": pruned.len(), "backup_ids": pruned, "policy": p.name}),
            )
            .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(schedule: &str, tz: &str) -> Policy {
        let now = OffsetDateTime::now_utc();
        Policy {
            id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            resource_id: Uuid::now_v7(),
            name: "nightly".into(),
            source_kind: "database".into(),
            volume: None,
            schedule: Some(schedule.into()),
            timezone: tz.into(),
            enabled: true,
            keep_last: 3,
            keep_daily: 0,
            keep_weekly: 0,
            keep_monthly: 0,
            restore_test: false,
            method: "archive".into(),
            missed_after_seconds: 3600,
            next_run_at: None,
            created_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    fn item(id: u128, hours_ago: i64, dests: &[u128]) -> db::RetentionItem {
        db::RetentionItem {
            id: Uuid::from_u128(id),
            created_at: at("2026-12-02T12:00:00Z") - time::Duration::hours(hours_ago),
            method: "archive".into(),
            destinations: dests.iter().map(|d| Uuid::from_u128(*d)).collect(),
        }
    }

    /// M4: `partial` backups that reached only destination A never push
    /// the last copies off destination B.
    #[test]
    fn retention_is_applied_per_destination_copy() {
        const A: u128 = 0xA;
        const B: u128 = 0xB;
        // Newest first: two partial (A only), then two complete (A and B).
        let items = vec![
            item(1, 1, &[A]),
            item(2, 2, &[A]),
            item(3, 3, &[A, B]),
            item(4, 4, &[A, B]),
            item(5, 5, &[A, B]),
        ];
        let r = Retention {
            keep_last: 2,
            ..Retention::default()
        };
        let plan = plan_retention(&items, "UTC", &r).unwrap();
        let get = |id: u128| {
            plan.iter()
                .find(|(b, _)| *b == Uuid::from_u128(id))
                .map(|(_, d)| d.clone())
        };
        // On A the two partial ones are the newest: 3, 4, 5 go from A.
        // On B, 3 and 4 are the newest: only 5 goes from B.
        assert_eq!(get(1), None);
        assert_eq!(get(2), None);
        assert_eq!(get(3), Some(Some(vec![Uuid::from_u128(A)])));
        assert_eq!(get(4), Some(Some(vec![Uuid::from_u128(A)])));
        let mut five = get(5).unwrap().unwrap();
        five.sort();
        assert_eq!(five, vec![Uuid::from_u128(A), Uuid::from_u128(B)]);
        // B still holds two copies (3 and 4) after the prune.
        let on_b_kept = items
            .iter()
            .filter(|i| i.destinations.contains(&Uuid::from_u128(B)))
            .filter(|i| {
                get(i.id.as_u128())
                    .flatten()
                    .is_none_or(|d| !d.contains(&Uuid::from_u128(B)))
            })
            .count();
        assert_eq!(on_b_kept, 2);
        // Snapshots form their own group (whole backups).
        let mut snaps = vec![item(7, 1, &[]), item(8, 2, &[]), item(9, 3, &[])];
        for s in &mut snaps {
            s.method = "snapshot".into();
        }
        let plan = plan_retention(&snaps, "UTC", &r).unwrap();
        assert_eq!(plan, vec![(Uuid::from_u128(9), None)]);
    }

    #[test]
    fn next_slots_and_time_zones() {
        let p = policy("0 3 * * *", "Europe/Berlin");
        assert_eq!(
            next_of(&p, at("2026-12-02T10:00:00Z")),
            Some(at("2026-12-03T02:00:00Z"))
        );
        let mut manual = policy("0 3 * * *", "UTC");
        manual.schedule = None;
        assert_eq!(next_of(&manual, at("2026-12-02T10:00:00Z")), None);
        // Berlin's civil date of 23:30 UTC is the next day.
        let d = civil_in(at("2026-12-02T23:30:00Z"), "Europe/Berlin").unwrap();
        assert_eq!(d.day, 3);
        let d = civil_in(at("2026-12-02T23:30:00Z"), "UTC").unwrap();
        assert_eq!(d.day, 2);
    }

    /// Missed-run detection: after downtime only the latest slot within
    /// the deadline runs; earlier ones are counted missed.
    #[test]
    fn missed_slots() {
        let p = policy("0 * * * *", "UTC");
        let first = at("2026-12-02T01:00:00Z");
        let now = at("2026-12-02T05:10:00Z");
        let plan = core_cron::plan_due(
            first.unix_timestamp(),
            now.unix_timestamp(),
            i64::from(p.missed_after_seconds),
            |t| {
                OffsetDateTime::from_unix_timestamp(t)
                    .ok()
                    .and_then(|t| next_of(&p, t))
                    .map(OffsetDateTime::unix_timestamp)
            },
        );
        assert_eq!(plan.run, Some(at("2026-12-02T05:00:00Z").unix_timestamp()));
        assert_eq!(plan.missed, 4);
        assert_eq!(plan.next, Some(at("2026-12-02T06:00:00Z").unix_timestamp()));
        // Too late for every slot: nothing runs, all missed.
        let mut strict = p.clone();
        strict.missed_after_seconds = 60;
        let plan = core_cron::plan_due(
            first.unix_timestamp(),
            now.unix_timestamp(),
            i64::from(strict.missed_after_seconds),
            |t| {
                OffsetDateTime::from_unix_timestamp(t)
                    .ok()
                    .and_then(|t| next_of(&strict, t))
                    .map(OffsetDateTime::unix_timestamp)
            },
        );
        assert_eq!(plan.run, None);
        assert_eq!(plan.missed, 5);
    }
}
