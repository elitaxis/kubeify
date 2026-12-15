//! Pod logs into the log store (Kubernetes mode).
//!
//! The `k8s` leader polls every [`INTERVAL`]: for each pod of every
//! deployed resource it reads the log lines written since the last one it
//! stored (`sinceTime` with timestamps; strictly newer lines only), scrubs
//! secret values of the pod's release, classifies levels and inserts them
//! like agent batches — so search, filters and the live tail
//! (`/resources/{id}/logs`, `/logs/live`) work unchanged. A new leader
//! resumes from the newest stored line per pod. Lines carry the pod name as
//! `container`, `replica` 0, the role (`replica`, `hook`, `job`) and the
//! release; `server_id` holds the cluster ID (the column has no foreign
//! key). Kubernetes merges stdout and stderr, so every line is `stdout`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, LogParams};
use kubeify_core::DeploymentId;
use kubeify_core::ops::logs::{Secrets, level_of, scrub};
use kubeify_db::ops as db;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::labels as l;
use crate::state::AppState;

/// Poll interval.
pub const INTERVAL: Duration = Duration::from_secs(5);
/// Poll interval while no cluster runs workloads (one cheap query).
pub const IDLE_INTERVAL: Duration = Duration::from_secs(60);
/// Most bytes read per pod and pass.
pub const MAX_BYTES: i64 = 1024 * 1024;

/// Where each pod's log was read up to. Only pods listed in the latest
/// pass are kept (a forgotten cursor is re-read from the store).
#[derive(Debug, Default)]
pub struct Cursors {
    at: HashMap<(Uuid, String), OffsetDateTime>,
    seen: HashSet<(Uuid, String)>,
}

impl Cursors {
    /// Forgets the cursors of pods not seen since the last call.
    fn retain_seen(&mut self) {
        let seen = std::mem::take(&mut self.seen);
        self.at.retain(|k, _| seen.contains(k));
    }

    /// Number of pods with a cursor.
    #[must_use]
    pub fn len(&self) -> usize {
        self.at.len()
    }

    /// Whether no pod has a cursor.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.at.is_empty()
    }
}

/// Splits `<RFC 3339 timestamp> <line>`.
#[must_use]
pub fn split_timestamp(line: &str) -> Option<(OffsetDateTime, &str)> {
    let (ts, rest) = line.split_once(' ').unwrap_or((line, ""));
    OffsetDateTime::parse(ts, &Rfc3339).ok().map(|t| (t, rest))
}

fn role_of(p: &Pod) -> &'static str {
    match p
        .metadata
        .labels
        .as_ref()
        .and_then(|lb| lb.get(l::ROLE))
        .map(String::as_str)
    {
        Some("hook") => "hook",
        Some("cron") => "job",
        _ => "replica",
    }
}

/// Collects new lines of one resource's pods.
pub async fn collect_resource(
    state: &AppState,
    client: &kube::Client,
    cluster: Uuid,
    ns: &str,
    resource: Uuid,
    cursors: &mut Cursors,
) -> Result<usize, String> {
    let pods = super::status::pods(client, ns, resource)
        .await
        .map_err(|e| e.to_string())?;
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let mut rows = db::NewLogLines::default();
    let mut secrets: BTreeMap<Uuid, std::sync::Arc<Secrets>> = BTreeMap::new();
    let now = OffsetDateTime::now_utc();
    for p in &pods {
        let Some(name) = p.metadata.name.clone() else {
            continue;
        };
        let phase = p
            .status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .unwrap_or("");
        if phase == "Pending" {
            continue;
        }
        let key = (resource, name.clone());
        cursors.seen.insert(key.clone());
        let since = match cursors.at.get(&key) {
            Some(t) => Some(*t),
            None => kubeify_db::k8s::last_log_at(&state.pool, resource, &name)
                .await
                .map_err(|e| e.to_string())?,
        };
        let lp = LogParams {
            container: Some(
                if role_of(p) == "replica" {
                    "app"
                } else {
                    role_of_container(p)
                }
                .to_owned(),
            ),
            timestamps: true,
            since_time: since.map(chrono_like),
            since_seconds: if since.is_none() { Some(3600) } else { None },
            limit_bytes: Some(MAX_BYTES),
            ..LogParams::default()
        };
        let Ok(text) = api.logs(&name, &lp).await else {
            continue;
        };
        let release = p
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(l::A_RELEASE))
            .and_then(|s| s.parse::<Uuid>().ok())
            .unwrap_or(Uuid::nil());
        if let std::collections::btree_map::Entry::Vacant(slot) = secrets.entry(release) {
            // Prepared once per snapshot and cached (built off the async
            // workers).
            let s = if release.is_nil() {
                std::sync::Arc::default()
            } else {
                crate::ops::logs::release_secrets(
                    &state.pool,
                    &state.keyring,
                    DeploymentId::from_uuid(release),
                )
                .await
            };
            slot.insert(s);
        }
        let mut last = since;
        for raw in text.lines() {
            let Some((at, line)) = split_timestamp(raw) else {
                continue;
            };
            if since.is_some_and(|s| at <= s) {
                continue;
            }
            let at = at.min(now);
            let clean = scrub(
                line,
                secrets.get(&release).map_or(Secrets::none(), AsRef::as_ref),
            )
            .into_owned();
            rows.at.push(at);
            rows.resource_id.push(resource);
            rows.container.push(name.clone());
            rows.replica.push(0);
            rows.deployment_id.push(release);
            rows.role.push(role_of(p).to_owned());
            rows.stream.push(1);
            rows.level.push(level_of(&clean).as_i16());
            rows.line.push(clean);
            last = Some(at);
        }
        if let Some(t) = last {
            cursors.at.insert(key, t);
        }
    }
    let n = rows.len();
    if n == 0 {
        return Ok(0);
    }
    let days: std::collections::BTreeSet<time::Date> = rows.at.iter().map(|t| t.date()).collect();
    for d in days {
        crate::ops::logs::ensure_partition(&state.pool, d)
            .await
            .map_err(|e| e.to_string())?;
    }
    let bytes: i64 = rows
        .line
        .iter()
        .map(|x| i64::try_from(x.len()).unwrap_or(0) + 64)
        .sum();
    let mut tx = state.pool.begin().await.map_err(|e| e.to_string())?;
    db::insert_log_lines(&mut tx, cluster, &rows)
        .await
        .map_err(|e| e.to_string())?;
    db::add_log_usage(
        &mut *tx,
        resource,
        now.date(),
        bytes,
        i64::try_from(n).unwrap_or(0),
        0,
    )
    .await
    .map_err(|e| e.to_string())?;
    kubeify_db::servers::notify(
        &mut *tx,
        crate::ops::logs::CHANNEL_LOGS,
        &resource.to_string(),
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(n)
}

fn role_of_container(p: &Pod) -> &'static str {
    match role_of(p) {
        "hook" => "hook",
        "job" => "cron",
        _ => "app",
    }
}

fn chrono_like(t: OffsetDateTime) -> k8s_openapi::jiff::Timestamp {
    k8s_openapi::jiff::Timestamp::from_nanosecond(t.unix_timestamp_nanos())
        .unwrap_or(k8s_openapi::jiff::Timestamp::UNIX_EPOCH)
}

/// One pass over every deployed resource. Returns whether any cluster runs
/// workloads (the caller polls less often while none does).
pub async fn pass(state: &AppState, cursors: &mut Cursors) -> bool {
    let Some(access) = state.k8s.access() else {
        return false;
    };
    let Ok(clusters) = access.clusters().await else {
        return true;
    };
    pass_over(state, cursors, &clusters).await
}

/// [`pass`] over `clusters` (those that run workloads, already listed).
pub(crate) async fn pass_over(
    state: &AppState,
    cursors: &mut Cursors,
    clusters: &[crate::k8s::access::ClusterTarget],
) -> bool {
    let Some(access) = state.k8s.access() else {
        return false;
    };
    let any = !clusters.is_empty();
    for c in clusters {
        let Ok(client) = access.client(c.cluster_id).await else {
            continue;
        };
        let Ok(workloads) = kubeify_db::k8s::list_for_cluster(&state.pool, c.cluster_id).await
        else {
            continue;
        };
        for w in workloads {
            if let Err(e) = collect_resource(
                state,
                &client,
                c.cluster_id,
                &w.namespace,
                w.resource_id.as_uuid(),
                cursors,
            )
            .await
            {
                tracing::debug!(resource = %w.resource_id, error = %e, "k8s logs");
            }
        }
    }
    cursors.retain_seen();
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        let (t, l) = split_timestamp("2026-12-03T10:00:00.123456789Z hello world").unwrap();
        assert_eq!(l, "hello world");
        assert_eq!(t.nanosecond(), 123_456_789);
        assert!(split_timestamp("no timestamp").is_none());
        let (_, empty) = split_timestamp("2026-12-03T10:00:00Z").unwrap();
        assert_eq!(empty, "");
    }
}
