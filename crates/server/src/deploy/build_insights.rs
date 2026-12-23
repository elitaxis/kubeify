//! Build insights (decision n87): one `build_runs` row per build a
//! deployment runs, its steps as the agent parsed them from BuildKit, and
//! the time cached steps saved (the last uncached duration of the same
//! step of the same resource and component).

use std::collections::BTreeMap;

use kubeify_core::DeploymentId;
use kubeify_core::deploy::build_cache as bc;
use kubeify_db::build_insights as idb;
use kubeify_db::deploy::Resource;
use kubeify_proto::agent::v1 as pb;
use serde_json::{Value, json};

use crate::state::AppState;

/// Records that a deployment's build started (logged, never fatal).
pub async fn start(
    state: &AppState,
    d: DeploymentId,
    resource: &Resource,
    builder: kubeify_core::ServerId,
    git_ref: &str,
    arch: &str,
    cache_backend: &str,
) {
    if let Err(e) = idb::start_run(
        &state.pool,
        &idb::NewRun {
            deployment_id: d.as_uuid(),
            org_id: resource.org_id.as_uuid(),
            resource_id: resource.id.as_uuid(),
            server_id: builder.as_uuid(),
            git_ref,
            arch,
            cache_backend,
        },
    )
    .await
    {
        tracing::warn!(error = %e, deployment = %d, "cannot record the build");
    }
}

/// Forgets the build row of a deployment that built nothing.
pub async fn nothing_built(state: &AppState, d: DeploymentId) {
    if let Err(e) = idb::forget_running(&state.pool, d.as_uuid()).await {
        tracing::warn!(error = %e, deployment = %d, "cannot forget the build");
    }
}

/// What [`summarize`] made of a build's steps.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    /// Steps with `saved_ms` for cached ones.
    pub steps: Value,
    pub total_steps: i32,
    pub cached_steps: i32,
    pub time_saved_ms: i64,
    /// Uncached durations to remember: `(component, platform, step, ms)`.
    pub durations: Vec<(String, String, String, i64)>,
}

/// Steps with time saved. `known`: the last uncached duration of each
/// `(component, platform, step key)`. BuildKit's own steps (loading the
/// definition, exporting) count neither as steps nor as saved time.
#[must_use]
pub fn summarize(
    steps: &[pb::BuildStep],
    known: &BTreeMap<(String, String, String), i64>,
) -> Summary {
    let mut out = Vec::with_capacity(steps.len());
    let (mut total, mut cached, mut saved) = (0_i32, 0_i32, 0_i64);
    let mut durations: BTreeMap<(String, String, String), i64> = BTreeMap::new();
    for s in steps {
        let internal = bc::is_internal_step(&s.name);
        let key = (
            s.component.clone(),
            s.platform.clone(),
            bc::step_key(&s.name),
        );
        let mut saved_ms = Value::Null;
        if !internal {
            total += 1;
            if s.cached {
                cached += 1;
                if let Some(ms) = known.get(&key) {
                    saved += *ms;
                    saved_ms = json!(ms);
                }
            } else if s.state == "done" {
                durations.insert(key, i64::try_from(s.duration_ms).unwrap_or(i64::MAX));
            }
        }
        out.push(json!({
            "component": s.component,
            "platform": s.platform,
            "name": s.name,
            "duration_ms": s.duration_ms,
            "cached": s.cached,
            "state": s.state,
            "index": s.index,
            "internal": internal,
            "saved_ms": saved_ms,
        }));
    }
    Summary {
        steps: Value::Array(out),
        total_steps: total,
        cached_steps: cached,
        time_saved_ms: saved,
        durations: durations
            .into_iter()
            .map(|((c, p, s), d)| (c, p, s, d))
            .collect(),
    }
}

/// Records a build that succeeded: its steps, time saved, and the step
/// durations later builds compare with. Returns the log line.
pub async fn finish(
    state: &AppState,
    d: DeploymentId,
    resource: &Resource,
    result: &pb::BuildImageResult,
) -> Option<String> {
    // Only the steps this build ran (never the resource's whole table).
    let mut keys: Vec<(String, String, String)> = result
        .steps
        .iter()
        .filter(|s| !bc::is_internal_step(&s.name))
        .map(|s| {
            (
                s.component.clone(),
                s.platform.clone(),
                bc::step_key(&s.name),
            )
        })
        .collect();
    keys.sort();
    keys.dedup();
    let known: BTreeMap<(String, String, String), i64> =
        match idb::step_durations(&state.pool, resource.id.as_uuid(), &keys).await {
            Ok(rows) => rows
                .into_iter()
                .map(|(c, p, s, d)| ((c, p, s), d))
                .collect(),
            Err(e) => {
                tracing::warn!(error = %e, deployment = %d, "cannot read step durations");
                BTreeMap::new()
            }
        };
    let sum = summarize(&result.steps, &known);
    let saved = async {
        idb::finish_run(
            &state.pool,
            d.as_uuid(),
            &idb::RunResult {
                commit_sha: Some(result.commit.as_str()).filter(|c| !c.is_empty()),
                total_steps: sum.total_steps,
                cached_steps: sum.cached_steps,
                time_saved_ms: sum.time_saved_ms,
                steps: &sum.steps,
                steps_truncated: result.steps_truncated,
            },
        )
        .await?;
        idb::record_step_durations(&state.pool, resource.id.as_uuid(), &sum.durations).await?;
        idb::trim_step_durations(&state.pool, resource.id.as_uuid())
            .await
            .map(|_| ())
    }
    .await;
    if let Err(e) = saved {
        tracing::warn!(error = %e, deployment = %d, "cannot record build insights");
    }
    (sum.total_steps > 0).then(|| {
        format!(
            "Steps reused from earlier builds: {} of {}{}",
            sum.cached_steps,
            sum.total_steps,
            if sum.time_saved_ms > 0 {
                format!(", about {} saved", human_ms(sum.time_saved_ms))
            } else {
                String::new()
            }
        )
    })
}

/// `850ms`, `12.4s`, `3m 05s`.
#[must_use]
pub fn human_ms(ms: i64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{}m {:02}s", ms / 60_000, (ms % 60_000) / 1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(component: &str, name: &str, ms: u64, cached: bool, state: &str) -> pb::BuildStep {
        pb::BuildStep {
            component: component.into(),
            platform: "linux/amd64".into(),
            name: name.into(),
            duration_ms: ms,
            cached,
            state: state.into(),
            index: 0,
        }
    }

    #[test]
    fn time_saved_uses_the_last_uncached_duration() {
        let first = [
            step(
                "",
                "[internal] load build definition from Dockerfile",
                30,
                false,
                "done",
            ),
            step("", "[1/3] FROM busybox", 900, false, "done"),
            step("", "[2/3] RUN npm ci", 40_000, false, "done"),
            step("", "[3/3] RUN make", 5_000, false, "error"),
        ];
        let s = summarize(&first, &BTreeMap::new());
        assert_eq!((s.total_steps, s.cached_steps, s.time_saved_ms), (3, 0, 0));
        // Only finished uncached steps are remembered; internal ones never.
        let keys: Vec<&str> = s.durations.iter().map(|d| d.2.as_str()).collect();
        assert_eq!(keys, vec!["FROM busybox", "RUN npm ci"]);
        let known: BTreeMap<_, _> = s
            .durations
            .iter()
            .map(|(c, p, k, d)| ((c.clone(), p.clone(), k.clone()), *d))
            .collect();
        // A step moved ([2/3] → [3/4]) still matches; another component or
        // an unknown step saves nothing.
        let second = [
            step("", "[1/4] FROM busybox", 0, true, "cached"),
            step("", "[3/4] RUN npm ci", 0, true, "cached"),
            step("web", "[2/3] RUN npm ci", 0, true, "cached"),
            step("", "[4/4] RUN new", 0, true, "cached"),
            step("", "exporting to image", 1_000, false, "done"),
        ];
        let s = summarize(&second, &known);
        assert_eq!(s.total_steps, 4);
        assert_eq!(s.cached_steps, 4);
        assert_eq!(s.time_saved_ms, 40_900);
        assert_eq!(s.steps[1]["saved_ms"], 40_000);
        assert_eq!(s.steps[2]["saved_ms"], Value::Null);
        assert_eq!(s.steps[4]["internal"], true);
        assert!(s.durations.is_empty());
        // No steps at all (an agent of an earlier release).
        let s = summarize(&[], &known);
        assert_eq!((s.total_steps, s.time_saved_ms), (0, 0));
        assert_eq!(s.steps, json!([]));
    }

    #[test]
    fn human_durations() {
        assert_eq!(human_ms(850), "850ms");
        assert_eq!(human_ms(12_400), "12.4s");
        assert_eq!(human_ms(185_000), "3m 05s");
    }
}
