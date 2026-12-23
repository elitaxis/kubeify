//! What a resource's pods are doing, in plain language (spec §7
//! "Visibility: events, pod status, restarts, node pressure, and resource
//! usage surfaced in plain language").

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{Event, Node, Pod};
use kube::api::{Api, ListParams};
use kubeify_db::deploy::Resource;
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::labels as l;

/// One pod, summarized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[schema(as = KubernetesPod)]
pub struct PodSummary {
    /// Pod name.
    pub name: String,
    /// Workload (`web`, `web-blue`, `web-canary`; empty for hooks/cron).
    pub workload: String,
    /// `app`, `hook`, `cron`.
    pub role: String,
    /// Release (deployment ID) it runs.
    pub release_id: Option<String>,
    /// `Pending` / `Running` / `Succeeded` / `Failed` / `Unknown`.
    pub phase: String,
    /// Ready (readiness probe passing).
    pub ready: bool,
    /// Container restarts.
    pub restarts: i32,
    /// Node it runs on.
    pub node: Option<String>,
    /// Started (RFC 3339).
    pub started_at: Option<String>,
    /// Plain-language state ("Running", "Keeps crashing (exit code 1)").
    pub state: String,
    /// Severity of `state`: `ok`, `progress`, `warning`, `error`.
    pub level: String,
}

/// A container state in plain language: `(text, level)`.
#[must_use]
pub fn describe(p: &Pod) -> (String, &'static str) {
    let st = p.status.clone().unwrap_or_default();
    let phase = st.phase.clone().unwrap_or_else(|| "Unknown".into());
    if p.metadata.deletion_timestamp.is_some() {
        return ("Stopping".into(), "progress");
    }
    for c in st.container_statuses.iter().flatten() {
        if let Some(w) = c.state.as_ref().and_then(|s| s.waiting.as_ref()) {
            let reason = w.reason.as_deref().unwrap_or_default();
            let last_exit = c
                .last_state
                .as_ref()
                .and_then(|s| s.terminated.as_ref())
                .map(|t| (t.exit_code, t.reason.clone().unwrap_or_default()));
            return match reason {
                "CrashLoopBackOff" => match last_exit {
                    Some((_, r)) if r == "OOMKilled" => (
                        format!(
                            "Keeps running out of memory (restarts: {})",
                            c.restart_count
                        ),
                        "error",
                    ),
                    Some((code, _)) => (
                        format!(
                            "Keeps crashing (error code {code}, restarts: {})",
                            c.restart_count
                        ),
                        "error",
                    ),
                    None => ("Keeps crashing".into(), "error"),
                },
                "ImagePullBackOff" | "ErrImagePull" => (
                    "Image download failed, check the image name and access".into(),
                    "error",
                ),
                "InvalidImageName" => ("Check the image name".into(), "error"),
                "CreateContainerConfigError" => (
                    format!(
                        "Cannot start: {}",
                        w.message
                            .clone()
                            .unwrap_or_else(|| "configuration error".into())
                            .trim_end()
                            .trim_end_matches('.')
                    ),
                    "error",
                ),
                "ContainerCreating" | "PodInitializing" => ("Starting".into(), "progress"),
                other if !other.is_empty() => (other.to_owned(), "warning"),
                _ => ("Waiting".into(), "progress"),
            };
        }
    }
    if phase == "Pending" {
        let unschedulable = st
            .conditions
            .iter()
            .flatten()
            .find(|c| c.type_ == "PodScheduled" && c.status == "False");
        if let Some(c) = unschedulable {
            return (
                format!(
                    "Waiting for a server: {}",
                    c.message
                        .clone()
                        .unwrap_or_else(|| "no server meets the requirements".into())
                        .trim_end()
                        .trim_end_matches('.')
                ),
                "warning",
            );
        }
        return ("Starting".into(), "progress");
    }
    match phase.as_str() {
        "Running" => {
            let ready = st
                .conditions
                .iter()
                .flatten()
                .any(|c| c.type_ == "Ready" && c.status == "True");
            if ready {
                ("Running".into(), "ok")
            } else {
                (
                    "Running and waiting for the health check".into(),
                    "progress",
                )
            }
        }
        "Succeeded" => ("Finished".into(), "ok"),
        "Failed" => (
            format!(
                "Failed{}",
                st.reason.map(|r| format!(" ({r})")).unwrap_or_default()
            ),
            "error",
        ),
        other => (other.to_owned(), "warning"),
    }
}

/// Summarizes a pod.
#[must_use]
pub fn summarize(p: &Pod) -> PodSummary {
    let labels = p.metadata.labels.clone().unwrap_or_default();
    let st = p.status.clone().unwrap_or_default();
    let (state, level) = describe(p);
    PodSummary {
        name: p.metadata.name.clone().unwrap_or_default(),
        workload: labels.get(l::WORKLOAD).cloned().unwrap_or_default(),
        role: labels.get(l::ROLE).cloned().unwrap_or_else(|| "app".into()),
        release_id: p
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(l::A_RELEASE).cloned()),
        phase: st.phase.clone().unwrap_or_else(|| "Unknown".into()),
        ready: st
            .conditions
            .iter()
            .flatten()
            .any(|c| c.type_ == "Ready" && c.status == "True"),
        restarts: st
            .container_statuses
            .iter()
            .flatten()
            .map(|c| c.restart_count)
            .sum(),
        node: p.spec.as_ref().and_then(|s| s.node_name.clone()),
        started_at: st.start_time.as_ref().map(|t| t.0.to_string()),
        state,
        level: level.into(),
    }
}

/// The app pods that count toward a resource's health: those of the
/// serving release (`release`, the `kubeify.dev/release-id` annotation),
/// so a rollout's draining pods, or a blue-green standby color, do not
/// read as "2 of 1". Without a known release, or when no pod carries the
/// annotation, every app pod counts.
#[must_use]
pub fn serving<'a>(pods: &'a [PodSummary], release: Option<&str>) -> Vec<&'a PodSummary> {
    let app = pods.iter().filter(|p| p.role == "app");
    match release {
        Some(r)
            if pods
                .iter()
                .any(|p| p.role == "app" && p.release_id.is_some()) =>
        {
            app.filter(|p| p.release_id.as_deref() == Some(r)).collect()
        }
        _ => app.collect(),
    }
}

/// The one-line summary of a resource's serving app pods ("Running, 3 of
/// 3 ready"); see [`serving`].
#[must_use]
pub fn headline(
    pods: &[PodSummary],
    desired: Option<i64>,
    release: Option<&str>,
) -> (String, &'static str) {
    let app = serving(pods, release);
    let ready = app.iter().filter(|p| p.ready).count();
    let total = desired.map_or(app.len(), |d| usize::try_from(d).unwrap_or(0));
    if total == 0 && app.is_empty() {
        return ("Stopped".into(), "neutral");
    }
    if let Some(bad) = app.iter().find(|p| p.level == "error") {
        return (format!("{ready} of {total} ready: {}", bad.state), "error");
    }
    if ready >= total && total > 0 {
        (format!("Running, {ready} of {total} ready"), "ok")
    } else {
        (format!("Starting, {ready} of {total} ready"), "progress")
    }
}

/// The pods of a resource.
pub async fn pods(
    client: &kube::Client,
    ns: &str,
    resource: Uuid,
) -> Result<Vec<Pod>, kube::Error> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    Ok(api
        .list(&ListParams::default().labels(&l::resource_selector(resource)))
        .await?
        .items)
}

/// Restarts of a workload's live pods, by pod UID. Terminating pods (an
/// earlier workload's of the same name, say) are left out.
pub async fn restarts(
    client: &kube::Client,
    ns: &str,
    resource: Uuid,
    workload: &str,
) -> BTreeMap<String, i64> {
    let api: Api<Pod> = Api::namespaced(client.clone(), ns);
    let sel = format!("{}={resource},{}={workload}", l::RESOURCE, l::WORKLOAD);
    api.list(&ListParams::default().labels(&sel))
        .await
        .map(|l| restarts_by_pod(&l.items))
        .unwrap_or_default()
}

fn restarts_by_pod(pods: &[Pod]) -> BTreeMap<String, i64> {
    pods.iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .filter_map(|p| {
            let uid = p.metadata.uid.clone()?;
            let n = p
                .status
                .iter()
                .flat_map(|s| s.container_statuses.iter().flatten())
                .map(|c| i64::from(c.restart_count))
                .sum();
            Some((uid, n))
        })
        .collect()
}

/// Restarts between two [`restarts`] readings: a pod's growth since the
/// first, and every restart of a pod that appeared since. Pods that went
/// away take their count with them instead of hiding new restarts.
#[must_use]
pub fn restarts_since(before: &BTreeMap<String, i64>, now: &BTreeMap<String, i64>) -> i64 {
    now.iter()
        .map(|(uid, n)| (n - before.get(uid).copied().unwrap_or(0)).max(0))
        .sum()
}

/// The objects events of a resource may be about: the UIDs of its labelled
/// objects (pods, workloads, ReplicaSets, jobs, claims, autoscaler) and the
/// name prefixes of the pods its controllers create (`<replicaset>-…`,
/// `<job>-…`, `<statefulset>-…`), so events of pods already gone still
/// count. Matching by owner, not by slug prefix: resource `web` never shows
/// `web-admin`'s events.
#[derive(Debug, Default, Clone)]
pub struct Owned {
    /// UIDs.
    pub uids: std::collections::BTreeSet<String>,
    /// Pod name prefixes (with the trailing `-`).
    pub pod_prefixes: Vec<String>,
}

impl Owned {
    /// Whether an event is about one of these objects.
    #[must_use]
    pub fn matches(&self, e: &Event) -> bool {
        let o = &e.involved_object;
        if o.uid.as_deref().is_some_and(|u| self.uids.contains(u)) {
            return true;
        }
        o.kind.as_deref() == Some("Pod")
            && o.name
                .as_deref()
                .is_some_and(|n| self.pod_prefixes.iter().any(|p| n.starts_with(p.as_str())))
    }
}

async fn owned(client: &kube::Client, ns: &str, resource: Uuid) -> Owned {
    use super::render::Kind;
    let sel = l::resource_selector(resource);
    let mut out = Owned::default();
    let rs = kube::discovery::ApiResource::erase::<k8s_openapi::api::apps::v1::ReplicaSet>(&());
    let mut apis: Vec<(Api<kube::api::DynamicObject>, bool)> = vec![
        (Api::namespaced_with(client.clone(), ns, &rs), true),
        (super::apply::api_for(client, Kind::Job, Some(ns)), true),
        (
            super::apply::api_for(client, Kind::StatefulSet, Some(ns)),
            true,
        ),
    ];
    for k in [
        Kind::Deployment,
        Kind::CronJob,
        Kind::PersistentVolumeClaim,
        Kind::HorizontalPodAutoscaler,
        Kind::Service,
    ] {
        apis.push((super::apply::api_for(client, k, Some(ns)), false));
    }
    let pods: Api<Pod> = Api::namespaced(client.clone(), ns);
    if let Ok(list) = pods
        .list_metadata(&ListParams::default().labels(&sel))
        .await
    {
        out.uids
            .extend(list.items.into_iter().filter_map(|p| p.metadata.uid));
    }
    for (api, creates_pods) in apis {
        let Ok(list) = api.list_metadata(&ListParams::default().labels(&sel)).await else {
            continue;
        };
        for o in list.items {
            if let Some(u) = o.metadata.uid {
                out.uids.insert(u);
            }
            if creates_pods && let Some(n) = o.metadata.name {
                out.pod_prefixes.push(format!("{n}-"));
            }
        }
    }
    out
}

/// Recent events about a resource's objects (pods, workloads, jobs),
/// newest first, in the cluster's words.
pub async fn events(client: &kube::Client, ns: &str, resource: Uuid, limit: usize) -> Vec<Value> {
    let api: Api<Event> = Api::namespaced(client.clone(), ns);
    let Ok(list) = api.list(&ListParams::default()).await else {
        return Vec::new();
    };
    let owned = owned(client, ns, resource).await;
    let mut items: Vec<Event> = list
        .items
        .into_iter()
        .filter(|e| owned.matches(e))
        .collect();
    let when = |e: &Event| {
        e.last_timestamp
            .as_ref()
            .map(|t| t.0)
            .or_else(|| e.event_time.as_ref().map(|t| t.0))
            .or_else(|| e.metadata.creation_timestamp.as_ref().map(|t| t.0))
    };
    items.sort_by_key(|e| std::cmp::Reverse(when(e)));
    items
        .into_iter()
        .take(limit)
        .map(|e| {
            json!({
                "type": e.type_.clone().unwrap_or_else(|| "Normal".into()),
                "reason": e.reason,
                "message": e.message,
                "object": format!("{}/{}", e.involved_object.kind.clone().unwrap_or_default(),
                                  e.involved_object.name.clone().unwrap_or_default()),
                "count": e.count.unwrap_or(1),
                "at": when(&e).map(|t| t.to_string()),
            })
        })
        .collect()
}

/// Pressure conditions of the nodes the pods run on (`node → ["memory"]`).
pub async fn node_pressure(
    client: &kube::Client,
    nodes: &[String],
) -> BTreeMap<String, Vec<String>> {
    let api: Api<Node> = Api::all(client.clone());
    let mut out = BTreeMap::new();
    for n in nodes {
        let Ok(node) = api.get(n).await else { continue };
        let mut p = Vec::new();
        for c in node
            .status
            .iter()
            .flat_map(|s| s.conditions.iter().flatten())
        {
            let what = match c.type_.as_str() {
                "MemoryPressure" => "memory",
                "DiskPressure" => "disk",
                "PIDPressure" => "processes",
                "Ready" if c.status != "True" => "not ready",
                _ => continue,
            };
            if c.type_ == "Ready" || c.status == "True" {
                p.push(what.to_owned());
            }
        }
        if !p.is_empty() {
            out.insert(n.clone(), p);
        }
    }
    out
}

/// Observes a resource: pods, restarts, headline, node pressure and recent
/// warning events (stored as `k8s_workloads.status`).
pub async fn observe(
    client: &kube::Client,
    ns: &str,
    resource: &Resource,
    release: Option<&str>,
) -> Result<Value, kube::Error> {
    let pods = pods(client, ns, resource.id.as_uuid()).await?;
    let summaries: Vec<PodSummary> = pods.iter().map(summarize).collect();
    let desired = None;
    let (headline, level) = headline(&summaries, desired, release);
    let app = serving(&summaries, release);
    let mut nodes: Vec<String> = summaries.iter().filter_map(|p| p.node.clone()).collect();
    nodes.sort();
    nodes.dedup();
    let pressure = node_pressure(client, &nodes).await;
    let warnings: Vec<Value> = events(client, ns, resource.id.as_uuid(), 20)
        .await
        .into_iter()
        .filter(|e| e["type"] == "Warning")
        .take(5)
        .collect();
    Ok(json!({
        "summary": headline,
        "level": level,
        "ready": app.iter().filter(|p| p.ready).count(),
        "pods": app.len(),
        "restarts": summaries.iter().map(|p| i64::from(p.restarts)).sum::<i64>(),
        "node_pressure": pressure,
        "warnings": warnings,
    }))
}

/// The resource's status in the shape the Docker status poller stores
/// (`resources.status`: `state`, `desired`, `running`, `healthy`,
/// `summary`), so lists and page heads read the same in both modes. Only
/// the serving release's pods count (see [`serving`]).
#[must_use]
pub fn resource_status(pods: &[PodSummary], desired: i64, release: Option<&str>) -> Value {
    let app = serving(pods, release);
    let running = app.iter().filter(|p| p.phase == "Running").count();
    let healthy = app.iter().filter(|p| p.ready).count();
    let desired_n = usize::try_from(desired.max(0)).unwrap_or(0);
    let state = if desired_n == 0 {
        if running == 0 { "stopped" } else { "degraded" }
    } else if healthy >= desired_n {
        "running"
    } else if running == 0 {
        "failed"
    } else {
        "degraded"
    };
    json!({
        "state": state,
        "desired": desired_n,
        "running": running,
        "healthy": healthy,
        "summary": match state {
            "running" => format!("Running, {healthy} of {desired_n} healthy"),
            "stopped" => "Stopped".to_owned(),
            "failed" => format!("No copies running (0 of {desired_n})"),
            _ => format!("Needs attention, {healthy} of {desired_n} healthy"),
        },
        "containers": [],
    })
}

/// Observes a resource and stores both views: the Kubernetes status
/// (`k8s_workloads.status`) and the resource status (`resources.status`).
pub async fn record(
    state: &crate::state::AppState,
    client: &kube::Client,
    ns: &str,
    resource: &Resource,
) {
    let workload = kubeify_db::k8s::get(&state.pool, resource.id)
        .await
        .ok()
        .flatten();
    let release = workload
        .as_ref()
        .and_then(|w| w.release_id)
        .map(|d| d.to_string());
    let Ok(k8s) = observe(client, ns, resource, release.as_deref()).await else {
        return;
    };
    let _ = kubeify_db::k8s::set_status(&state.pool, resource.id, &k8s).await;
    let desired = workload.map_or(0, |w| if w.stopped { 0 } else { i64::from(w.replicas) });
    if let Ok(list) = pods(client, ns, resource.id.as_uuid()).await {
        let summaries: Vec<PodSummary> = list.iter().map(summarize).collect();
        let _ = kubeify_db::deploy::set_status(
            &state.pool,
            resource.id,
            &resource_status(&summaries, desired, release.as_deref()),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {

    /// Events match by owner: `web`'s pods and ReplicaSets, never
    /// `web-admin`'s (DS nit: slug prefixes).
    #[test]
    fn events_match_by_owner() {
        let owned = Owned {
            uids: ["uid-web-deploy".to_owned()].into_iter().collect(),
            pod_prefixes: vec!["web-7d9c-".into()],
        };
        let ev = |kind: &str, name: &str, uid: &str| Event {
            involved_object: k8s_openapi::api::core::v1::ObjectReference {
                kind: Some(kind.into()),
                name: Some(name.into()),
                uid: Some(uid.into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(owned.matches(&ev("Deployment", "web", "uid-web-deploy")));
        assert!(owned.matches(&ev("Pod", "web-7d9c-abcde", "gone")));
        assert!(!owned.matches(&ev("Pod", "web-admin-5f6-xyz", "other")));
        assert!(!owned.matches(&ev("Deployment", "web-admin", "other")));
    }
    use super::*;
    use k8s_openapi::api::core::v1::{
        ContainerState, ContainerStateTerminated, ContainerStateWaiting, ContainerStatus,
        PodCondition, PodStatus,
    };

    fn pod(phase: &str, ready: bool, waiting: Option<&str>, last: Option<(i32, &str)>) -> Pod {
        Pod {
            status: Some(PodStatus {
                phase: Some(phase.into()),
                conditions: Some(vec![PodCondition {
                    type_: "Ready".into(),
                    status: if ready { "True" } else { "False" }.into(),
                    ..PodCondition::default()
                }]),
                container_statuses: Some(vec![ContainerStatus {
                    name: "app".into(),
                    restart_count: 5,
                    state: waiting.map(|r| ContainerState {
                        waiting: Some(ContainerStateWaiting {
                            reason: Some(r.into()),
                            message: None,
                        }),
                        ..ContainerState::default()
                    }),
                    last_state: last.map(|(code, reason)| ContainerState {
                        terminated: Some(ContainerStateTerminated {
                            exit_code: code,
                            reason: Some(reason.into()),
                            ..ContainerStateTerminated::default()
                        }),
                        ..ContainerState::default()
                    }),
                    ..ContainerStatus::default()
                }]),
                ..PodStatus::default()
            }),
            ..Pod::default()
        }
    }

    #[test]
    fn plain_language_states() {
        assert_eq!(describe(&pod("Running", true, None, None)).0, "Running");
        assert_eq!(
            describe(&pod("Running", false, None, None)).0,
            "Running and waiting for the health check"
        );
        assert_eq!(
            describe(&pod(
                "Running",
                false,
                Some("CrashLoopBackOff"),
                Some((1, "Error"))
            )),
            ("Keeps crashing (error code 1, restarts: 5)".into(), "error")
        );
        assert_eq!(
            describe(&pod(
                "Running",
                false,
                Some("CrashLoopBackOff"),
                Some((137, "OOMKilled"))
            ))
            .0,
            "Keeps running out of memory (restarts: 5)"
        );
        assert_eq!(
            describe(&pod("Pending", false, Some("ErrImagePull"), None)).0,
            "Image download failed, check the image name and access"
        );
        let mut unsched = pod("Pending", false, None, None);
        if let Some(s) = unsched.status.as_mut() {
            s.container_statuses = None;
            s.conditions = Some(vec![PodCondition {
                type_: "PodScheduled".into(),
                status: "False".into(),
                message: Some("0/3 nodes are available: 3 Insufficient memory.".into()),
                ..PodCondition::default()
            }]);
        }
        assert_eq!(
            describe(&unsched),
            (
                "Waiting for a server: 0/3 nodes are available: 3 Insufficient memory".into(),
                "warning"
            )
        );
    }

    #[test]
    fn resource_status_matches_docker_mode() {
        let ok = summarize(&pod("Running", true, None, None));
        let bad = summarize(&pod(
            "Running",
            false,
            Some("CrashLoopBackOff"),
            Some((2, "Error")),
        ));
        assert_eq!(
            resource_status(&[ok.clone(), ok.clone()], 2, None)["summary"],
            "Running, 2 of 2 healthy"
        );
        let degraded = resource_status(&[ok, bad], 2, None);
        assert_eq!(degraded["state"], "degraded");
        assert_eq!(degraded["summary"], "Needs attention, 1 of 2 healthy");
        assert_eq!(resource_status(&[], 0, None)["summary"], "Stopped");
        assert_eq!(resource_status(&[], 3, None)["state"], "failed");
        assert_eq!(
            resource_status(&[], 3, None)["summary"],
            "No copies running (0 of 3)"
        );
    }

    /// During a rollout (or a blue-green standby) the other release's pods
    /// do not count: one desired replica never reads "2 of 1 healthy".
    #[test]
    fn only_the_serving_release_counts() {
        let at = |release: Option<&str>, ready: bool| {
            let mut p = summarize(&pod("Running", ready, None, None));
            p.release_id = release.map(str::to_owned);
            p
        };
        let pods = [at(Some("old"), true), at(Some("new"), true)];
        assert_eq!(
            resource_status(&pods, 1, Some("new"))["summary"],
            "Running, 1 of 1 healthy"
        );
        assert_eq!(resource_status(&pods, 1, Some("new"))["running"], 1);
        assert_eq!(
            headline(&pods, Some(1), Some("new")),
            ("Running, 1 of 1 ready".into(), "ok")
        );
        // Still rolling: the serving (old) release's pod is what serves.
        let rolling = [at(Some("old"), true), at(Some("new"), false)];
        assert_eq!(
            resource_status(&rolling, 1, Some("old"))["summary"],
            "Running, 1 of 1 healthy"
        );
        // The new release serving but not ready yet is not hidden by the
        // old one's ready pod.
        assert_eq!(
            resource_status(&rolling, 1, Some("new"))["state"],
            "degraded"
        );
        // Unknown release, or pods without the annotation: all count.
        assert_eq!(resource_status(&pods, 2, None)["healthy"], 2);
        let bare = [at(None, true), at(None, true)];
        assert_eq!(resource_status(&bare, 2, Some("new"))["healthy"], 2);
    }

    #[test]
    fn headlines() {
        let ok = summarize(&pod("Running", true, None, None));
        let bad = summarize(&pod(
            "Running",
            false,
            Some("CrashLoopBackOff"),
            Some((2, "Error")),
        ));
        assert_eq!(
            headline(&[ok.clone(), ok.clone()], None, None),
            ("Running, 2 of 2 ready".into(), "ok")
        );
        assert_eq!(
            headline(std::slice::from_ref(&ok), Some(3), None),
            ("Starting, 1 of 3 ready".into(), "progress")
        );
        assert_eq!(headline(&[], Some(0), None), ("Stopped".into(), "neutral"));
        assert_eq!(
            headline(&[ok, bad], None, None),
            (
                "1 of 2 ready: Keeps crashing (error code 2, restarts: 5)".into(),
                "error"
            )
        );
    }

    #[test]
    fn canary_restarts_count_per_pod() {
        let p = |uid: &str, restarts: i32, terminating: bool| {
            let mut p = pod("Running", true, None, None);
            p.metadata.uid = Some(uid.into());
            if terminating {
                p.metadata.deletion_timestamp = Some(
                    k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(Default::default()),
                );
            }
            if let Some(cs) = p
                .status
                .as_mut()
                .and_then(|s| s.container_statuses.as_mut())
            {
                cs[0].restart_count = restarts;
            }
            p
        };
        // An aborted canary's pod still terminating with its crash count.
        let before = restarts_by_pod(&[p("old", 3, true), p("a", 0, false)]);
        assert_eq!(before, [("a".to_owned(), 0)].into_iter().collect());
        let now = restarts_by_pod(&[p("a", 2, false), p("b", 1, false)]);
        assert_eq!(restarts_since(&before, &now), 3, "growth plus a new pod's");
        // A pod that went away does not hide another's restarts.
        let before = restarts_by_pod(&[p("a", 5, false), p("b", 0, false)]);
        let now = restarts_by_pod(&[p("b", 1, false)]);
        assert_eq!(restarts_since(&before, &now), 1);
        assert_eq!(restarts_since(&now, &now), 0);
    }
}
