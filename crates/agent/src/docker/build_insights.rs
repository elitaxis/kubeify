//! Build insights and the shared build cache on the agent (decision n87).
//!
//! - [`StepParser`]: BuildKit's plain progress (`#5 [2/4] RUN ...`,
//!   `#5 DONE 1.2s`, `#5 CACHED`) into steps with durations, bounded and
//!   scrubbed, whatever the build prints.
//! - [`cache_args`]: the `--import-cache` / `--export-cache` arguments of
//!   one image (registry refs from the control plane, or the local cache
//!   directory with the default branch's as a fallback).
//! - [`registry_cache_size`]: what an exported registry cache holds.

use std::collections::HashMap;
use std::time::Duration;

use kubeify_core::deploy::build::Scrubber;
use kubeify_proto::agent::v1 as pb;

/// Most steps one build reports (all its images together).
pub(super) const MAX_STEPS: usize = 1000;
/// Most BuildKit vertices tracked per image (output naming more is
/// ignored and reported as truncated).
const MAX_VERTICES: usize = 4096;
/// Longest step name kept (characters).
pub(super) const MAX_NAME: usize = 256;
/// Longest cache warning kept (characters).
const MAX_WARNING: usize = 300;
/// Longest a single step may report (BuildKit's own timeout is far below).
const MAX_DURATION_MS: u64 = 7 * 24 * 3600 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Incomplete,
    Done,
    Cached,
    Error,
    Canceled,
}

impl State {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Incomplete => "incomplete",
            Self::Done => "done",
            Self::Cached => "cached",
            Self::Error => "error",
            Self::Canceled => "canceled",
        }
    }
}

#[derive(Debug)]
struct Vertex {
    name: String,
    state: State,
    duration_ms: u64,
    /// The first error line (cache import/export failures).
    error: Option<String>,
}

/// Parses one image's BuildKit plain progress into steps.
#[derive(Debug, Default)]
pub(super) struct StepParser {
    order: Vec<u32>,
    vertices: HashMap<u32, Vertex>,
    overflow: bool,
}

/// Removes control characters (a hostile build can print anything).
fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

/// At most `max` characters of `s`.
fn cap(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// `1.2s`, `0.0s`, `1m2.5s` → milliseconds.
fn parse_duration(s: &str) -> Option<u64> {
    let s = s.trim().strip_suffix('s')?;
    let (min, sec) = match s.split_once('m') {
        Some((m, rest)) => (m.parse::<u64>().ok()?, rest),
        None => (0, s),
    };
    let secs: f64 = sec.parse().ok()?;
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    // Truncation to whole milliseconds is intended.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let ms = (secs * 1000.0).min(MAX_DURATION_MS as f64) as u64;
    Some(
        min.saturating_mul(60_000)
            .saturating_add(ms)
            .min(MAX_DURATION_MS),
    )
}

/// The platform a multi-platform step names (`[linux/arm64 2/4] ...`).
fn platform_of(name: &str) -> Option<&str> {
    let inside = name.strip_prefix('[')?.split_once(']')?.0;
    let first = inside.split_whitespace().next()?;
    let parts: Vec<&str> = first.split('/').collect();
    let named = (2..=3).contains(&parts.len())
        && parts.iter().all(|p| {
            !p.is_empty() && p.len() <= 16 && p.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        && !parts[0].bytes().all(|b| b.is_ascii_digit());
    named.then_some(first)
}

impl StepParser {
    /// Feeds one output line (already scrubbed by the caller).
    pub(super) fn line(&mut self, line: &str) {
        let Some(rest) = line.strip_prefix('#') else {
            return;
        };
        let (num, tail) = rest.split_once(' ').unwrap_or((rest, ""));
        if num.is_empty() || num.len() > 6 || !num.bytes().all(|b| b.is_ascii_digit()) {
            return;
        }
        let Ok(n) = num.parse::<u32>() else { return };
        let tail = tail.trim_end();
        if !self.vertices.contains_key(&n) {
            if self.vertices.len() >= MAX_VERTICES {
                self.overflow = true;
                return;
            }
            // The first line of a vertex names it; a vertex first seen
            // through a status line keeps an empty name.
            let status = Self::status(tail).is_some();
            self.order.push(n);
            self.vertices.insert(
                n,
                Vertex {
                    name: if status {
                        String::new()
                    } else {
                        cap(&clean(tail), MAX_NAME * 4)
                    },
                    state: State::Incomplete,
                    duration_ms: 0,
                    error: None,
                },
            );
        }
        let Some(v) = self.vertices.get_mut(&n) else {
            return;
        };
        match Self::status(tail) {
            Some((State::Done, rest)) => {
                if v.state != State::Cached && v.state != State::Error {
                    v.state = State::Done;
                }
                if let Some(ms) = parse_duration(rest) {
                    v.duration_ms = ms;
                }
            }
            Some((State::Error, rest)) => {
                v.state = State::Error;
                if v.error.is_none() {
                    v.error = Some(cap(&clean(rest.trim_start_matches(':')), MAX_WARNING));
                }
            }
            Some((s, _)) => {
                if v.state != State::Error {
                    v.state = s;
                }
                if s == State::Cached {
                    v.duration_ms = 0;
                }
            }
            None => {}
        }
    }

    /// `DONE 1.2s`, `CACHED`, `ERROR: ...`, `CANCELED`.
    fn status(tail: &str) -> Option<(State, &str)> {
        if let Some(r) = tail.strip_prefix("DONE") {
            return (r.is_empty() || r.starts_with(' ')).then_some((State::Done, r));
        }
        if tail == "CACHED" {
            return Some((State::Cached, ""));
        }
        if let Some(r) = tail.strip_prefix("ERROR") {
            return (r.is_empty() || r.starts_with([':', ' '])).then_some((State::Error, r));
        }
        if tail == "CANCELED" || tail == "CANCELLED" {
            return Some((State::Canceled, ""));
        }
        None
    }

    /// Why importing or exporting the registry cache failed (first error
    /// of BuildKit's `importing cache manifest from ...` or `exporting
    /// cache ...` steps), scrubbed.
    pub(super) fn cache_errors(&self, scrub: &Scrubber) -> (Option<String>, Option<String>) {
        let mut import = None;
        let mut export = None;
        for n in &self.order {
            let Some(v) = self.vertices.get(n) else {
                continue;
            };
            if v.state != State::Error {
                continue;
            }
            let msg = || {
                cap(
                    &scrub.scrub(v.error.as_deref().unwrap_or("failed")),
                    MAX_WARNING,
                )
            };
            if v.name.starts_with("importing cache manifest") && import.is_none() {
                import = Some(msg());
            } else if v.name.starts_with("exporting cache") && export.is_none() {
                export = Some(msg());
            }
        }
        (import, export)
    }

    /// Whether an import step of the cache ran and succeeded.
    pub(super) fn imported(&self) -> bool {
        self.order.iter().any(|n| {
            self.vertices.get(n).is_some_and(|v| {
                v.name.starts_with("importing cache manifest") && v.state == State::Done
            })
        })
    }

    /// Appends this image's steps to `out` (at most [`MAX_STEPS`] in all).
    /// Returns whether any were left out.
    pub(super) fn finish(
        self,
        component: &str,
        default_platform: &str,
        scrub: &Scrubber,
        out: &mut Vec<pb::BuildStep>,
    ) -> bool {
        let mut truncated = self.overflow;
        let mut index = 0_u32;
        for n in &self.order {
            let Some(v) = self.vertices.get(n) else {
                continue;
            };
            if v.name.is_empty() {
                continue;
            }
            if out.len() >= MAX_STEPS {
                truncated = true;
                break;
            }
            // Scrubbed before it is cut, so no prefix of a secret survives.
            let name = cap(&scrub.scrub(&v.name), MAX_NAME);
            out.push(pb::BuildStep {
                component: component.to_owned(),
                platform: platform_of(&name).unwrap_or(default_platform).to_owned(),
                name,
                duration_ms: v.duration_ms,
                cached: v.state == State::Cached,
                state: v.state.as_str().to_owned(),
                index,
            });
            index += 1;
        }
        truncated
    }
}

/// The platform this agent builds for natively (`linux/amd64`, ...).
#[must_use]
pub(super) fn native_platform() -> String {
    format!(
        "linux/{}",
        kubeify_core::deploy::build_cache::docker_arch(std::env::consts::ARCH).replace('-', "/")
    )
}

/// The cache of one image.
#[derive(Debug, Default)]
pub(super) struct CachePlan {
    /// Backend (`local`, `registry`; empty: no cache).
    pub(super) backend: &'static str,
    /// The registry ref exported to.
    pub(super) export: Option<String>,
}

/// Checks a registry cache ref: a valid reference (tag, no digest) on the
/// registry the build pushes to, so credentials go nowhere else.
pub(super) fn check_cache_ref(
    r: &str,
    registry: &pb::BuildRegistry,
) -> Result<(), super::RuntimeError> {
    let bad = |m: &str| super::RuntimeError::new("invalid_command", format!("cache ref: {m}"));
    let parsed = kubeify_core::validate::ImageRef::parse(r).map_err(|e| bad(&e.to_string()))?;
    if parsed.registry() != registry.address {
        return Err(bad("not on the registry the build pushes to"));
    }
    if parsed.digest().is_some() || r.contains('@') {
        return Err(bad("pinned by digest"));
    }
    Ok(())
}

/// The registry cache arguments of an image, when it has registry refs.
pub(super) fn registry_args(
    img: &pb::BuildImageSpec,
    registry: &pb::BuildRegistry,
    refresh_base: bool,
    args: &mut Vec<String>,
) -> Result<Option<CachePlan>, super::RuntimeError> {
    if img.cache_imports.is_empty() && img.cache_export.is_empty() {
        return Ok(None);
    }
    for r in img
        .cache_imports
        .iter()
        .chain(std::iter::once(&img.cache_export).filter(|e| !e.is_empty()))
    {
        check_cache_ref(r, registry)?;
    }
    if !refresh_base {
        for r in img.cache_imports.iter().take(4) {
            args.extend(["--import-cache".into(), format!("type=registry,ref={r}")]);
        }
    }
    if !img.cache_export.is_empty() {
        // An export that fails (registry refusing the cache manifest, a
        // missing scope) must not fail the build: BuildKit then only
        // reports it, and the build log says the cache was not saved.
        args.extend([
            "--export-cache".into(),
            format!(
                "type=registry,ref={},mode=max,image-manifest=true,oci-mediatypes=true,ignore-error=true",
                img.cache_export
            ),
        ]);
    }
    Ok(Some(CachePlan {
        backend: "registry",
        export: (!img.cache_export.is_empty()).then(|| img.cache_export.clone()),
    }))
}

/// The local fallback directory (the default branch's) for a build whose
/// cache key is `key`: only one of the same resource.
#[must_use]
pub(super) fn local_fallback(key: &str, fallback: &str) -> Option<String> {
    let (res, own) = key.split_once('/')?;
    let (fres, dir) = fallback.split_once('/')?;
    (res == fres && dir != own && super::valid_cache_key(fallback)).then(|| dir.to_owned())
}

/// The cache directory of an image in the resource's cache volume.
#[must_use]
pub(super) fn local_dir(key: &str, component: &str) -> String {
    let comp = if component.is_empty() { "_" } else { component };
    format!("/cache/{key}/{comp}")
}

/// The local cache arguments of an image: import its branch's directory,
/// else the default branch's (`fallback`), and export to its branch's.
/// Returns whether a directory was imported.
#[allow(clippy::too_many_arguments)]
pub(super) async fn local_args(
    docker: &bollard::Docker,
    ws: &super::Workspace,
    cmd: &pb::BuildImage,
    key: &str,
    component: &str,
    args: &mut Vec<String>,
    cancel: &tokio_util::sync::CancellationToken,
    scrub: &Scrubber,
    report: &dyn super::Report,
) -> Result<bool, super::RuntimeError> {
    let dir = local_dir(key, component);
    let has = |d: String| async move {
        super::quiet(
            docker,
            &ws.container,
            &["test", "-f", &format!("{d}/index.json")],
            cancel,
            scrub,
        )
        .await
        .map(|r| r.code == 0)
    };
    let mut imported = false;
    if !cmd.refresh_base {
        if has(dir.clone()).await? {
            args.extend(["--import-cache".into(), format!("type=local,src={dir}")]);
            imported = true;
        } else if let Some(fb) = local_fallback(&cmd.cache_key, &cmd.cache_fallback_key) {
            let fdir = local_dir(&fb, component);
            if has(fdir.clone()).await? {
                args.extend(["--import-cache".into(), format!("type=local,src={fdir}")]);
                report.log(
                    pb::log_chunk::Stream::System,
                    "[cache] no cache for this branch yet: starting from the default branch's",
                );
                imported = true;
            }
        }
    }
    args.extend([
        "--export-cache".into(),
        format!("type=local,dest={dir},mode=max"),
    ]);
    Ok(imported)
}

/// After an image built: its steps into the result, and how it used its
/// cache (a cache that could not be read or written is a warning in the
/// build log, never a failed build).
#[allow(clippy::too_many_arguments)]
pub(super) async fn finish_image(
    docker: &bollard::Docker,
    ws: &super::Workspace,
    parser: StepParser,
    img: &pb::BuildImageSpec,
    cmd: &pb::BuildImage,
    registry_plan: Option<CachePlan>,
    local: Option<(&str, bool)>,
    registry: &pb::BuildRegistry,
    scrub: &Scrubber,
    report: &dyn super::Report,
    result: &mut pb::BuildImageResult,
) {
    let (import_err, export_err) = parser.cache_errors(scrub);
    let imported = parser.imported();
    let platform = match cmd.platforms.as_slice() {
        [one] => one.clone(),
        _ => native_platform(),
    };
    if parser.finish(&img.component, &platform, scrub, &mut result.steps) {
        result.steps_truncated = true;
    }
    let label = if img.component.is_empty() {
        String::new()
    } else {
        format!(" ({})", img.component)
    };
    let warn = |what: &str, why: &str| {
        report.log(
            pb::log_chunk::Stream::System,
            &format!("[cache] warning{label}: {what}: {why}; the build went on without it"),
        );
    };
    if let Some(plan) = registry_plan {
        if let Some(e) = &import_err {
            warn("the shared build cache could not be read", e);
        }
        if let Some(e) = &export_err {
            warn("the shared build cache could not be saved", e);
        }
        let exported = plan.export.is_some() && export_err.is_none();
        let size = match (&plan.export, exported) {
            (Some(r), true) => registry_cache_size(registry, r).await,
            _ => 0,
        };
        result.cache.push(pb::BuildCacheUse {
            component: img.component.clone(),
            backend: plan.backend.to_owned(),
            imported: imported && import_err.is_none(),
            exported,
            size_bytes: size,
            warning: import_err.or(export_err).unwrap_or_default(),
        });
    } else if let Some((key, imported)) = local {
        let dir = local_dir(key, &img.component);
        let never = tokio_util::sync::CancellationToken::new();
        let size = super::quiet(docker, &ws.container, &["du", "-sk", &dir], &never, scrub)
            .await
            .ok()
            .filter(|r| r.code == 0)
            .and_then(|r| r.stdout.split_whitespace().next()?.parse::<u64>().ok())
            .map_or(0, |k| k * 1024);
        result.cache.push(pb::BuildCacheUse {
            component: img.component.clone(),
            backend: "local".to_owned(),
            imported,
            exported: size > 0,
            size_bytes: size,
            warning: String::new(),
        });
    }
}

/// The total size (config and layers) of the OCI manifest `r` points at, in
/// the registry the build pushed to. Best effort: 0 when the registry
/// cannot be asked (an external registry's token dance, plain HTTP).
pub(super) async fn registry_cache_size(registry: &pb::BuildRegistry, r: &str) -> u64 {
    let Ok(parsed) = kubeify_core::validate::ImageRef::parse(r) else {
        return 0;
    };
    let Some(tag) = parsed.tag().map(str::to_owned) else {
        return 0;
    };
    let url = format!(
        "https://{}/v2/{}/manifests/{tag}",
        registry.address,
        parsed.repository()
    );
    let reg = registry.clone();
    let work = tokio::task::spawn_blocking(move || -> Option<u64> {
        let mut cfg = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .user_agent(format!("kubeify-agent/{}", crate::VERSION));
        if !reg.ca_pem.is_empty() {
            let certs: Vec<ureq::tls::Certificate<'static>> = ureq::tls::parse_pem(&reg.ca_pem)
                .filter_map(|i| match i {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                    _ => None,
                })
                .collect();
            cfg = cfg.tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
                    .build(),
            );
        }
        let agent: ureq::Agent = cfg.build().into();
        let mut req = agent.get(&url).header(
            "Accept",
            "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        );
        if !reg.token.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", reg.token));
        } else if !reg.username.is_empty() {
            use base64::Engine as _;
            let basic = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", reg.username, reg.password));
            req = req.header("Authorization", format!("Basic {basic}"));
        }
        let mut resp = req.call().ok()?;
        if resp.status().as_u16() != 200 {
            return None;
        }
        let body = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_string()
            .ok()?;
        Some(manifest_size(&body))
    });
    match tokio::time::timeout(Duration::from_secs(30), work).await {
        Ok(Ok(Some(n))) => n,
        _ => 0,
    }
}

/// Config plus layer sizes of an OCI image manifest (0: not one).
#[must_use]
pub(super) fn manifest_size(body: &str) -> u64 {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return 0;
    };
    let config = v["config"]["size"].as_u64().unwrap_or(0);
    v["layers"]
        .as_array()
        .map_or(0, |l| {
            l.iter().filter_map(|x| x["size"].as_u64()).sum::<u64>()
        })
        .saturating_add(config)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    struct Parsed {
        steps: Vec<pb::BuildStep>,
        truncated: bool,
        import_error: Option<String>,
        export_error: Option<String>,
        imported: bool,
    }

    fn parse(text: &str) -> Parsed {
        let mut p = StepParser::default();
        for l in text.lines() {
            p.line(l);
        }
        let scrub = Scrubber::new(vec!["hunter2-secret".to_owned()]);
        let (import_error, export_error) = p.cache_errors(&scrub);
        let imported = p.imported();
        let mut steps = Vec::new();
        let truncated = p.finish("web", "linux/amd64", &scrub, &mut steps);
        Parsed {
            steps,
            truncated,
            import_error,
            export_error,
            imported,
        }
    }

    const SAMPLE: &str = "\
#0 building with \"default\" instance using docker driver

#1 [internal] load build definition from Dockerfile
#1 transferring dockerfile: 312B done
#1 DONE 0.0s

#2 [internal] load metadata for mirror.gcr.io/library/busybox:1.37
#2 DONE 1.2s

#3 importing cache manifest from 10.0.0.2:8447/o/r/cache:abc-amd64
#3 inferred cache manifest type: application/vnd.oci.image.manifest.v1+json done
#3 DONE 0.3s

#4 [base 1/3] FROM mirror.gcr.io/library/busybox:1.37@sha256:abc
#4 resolve mirror.gcr.io/library/busybox:1.37@sha256:abc 0.0s done
#4 CACHED

#5 [base 2/3] RUN echo hi
#5 0.211 hi
#5 DONE 0.4s

#6 [base 3/3] RUN sleep 61
#6 DONE 1m2.5s

#7 exporting to image
#7 exporting layers 0.1s done
#7 pushing layers
#7 DONE 2.0s

#8 exporting cache to registry
#8 preparing build cache for export
#8 ERROR: failed to authorize: hunter2-secret insufficient_scope
";

    #[test]
    fn parses_steps() {
        let p = parse(SAMPLE);
        assert!(!p.truncated);
        let steps = &p.steps;
        let names: Vec<&str> = steps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names[0],
            "building with \"default\" instance using docker driver"
        );
        assert_eq!(steps.len(), 9);
        let s = |n: &str| steps.iter().find(|s| s.name.starts_with(n)).unwrap();
        assert_eq!(s("[internal] load metadata").duration_ms, 1200);
        assert!(s("[base 1/3]").cached);
        assert_eq!(s("[base 1/3]").state, "cached");
        assert_eq!(s("[base 1/3]").duration_ms, 0);
        assert_eq!(s("[base 2/3]").duration_ms, 400);
        assert_eq!(s("[base 2/3]").state, "done");
        assert_eq!(s("[base 3/3]").duration_ms, 62_500);
        assert_eq!(s("exporting cache").state, "error");
        assert_eq!(s("[base 2/3]").component, "web");
        assert_eq!(s("[base 2/3]").platform, "linux/amd64");
        let idx: Vec<u32> = steps.iter().map(|s| s.index).collect();
        assert_eq!(idx, (0..9).collect::<Vec<u32>>());
        // The failed cache export is reported, scrubbed.
        assert!(p.import_error.is_none());
        let export = p.export_error.unwrap();
        assert!(export.contains("insufficient_scope"), "{export}");
        assert!(!export.contains("hunter2"), "{export}");
        assert!(p.imported);
    }

    #[test]
    fn errors_and_cancellation() {
        let text = "\
#5 [linux/arm64 build 2/4] RUN make
#5 0.100 cc main.c
#5 ERROR: process \"/bin/sh -c make\" did not complete successfully: exit code: 2
#6 [linux/amd64 build 2/4] RUN make
#6 CANCELED
#7 [3/4] RUN long
#3 importing cache manifest from r:1/x/cache:t
#3 ERROR: not found
#5 DONE 3.0s
";
        let p = parse(text);
        let s = |n: &str| p.steps.iter().find(|s| s.name.starts_with(n)).unwrap();
        // An error stays an error even if a DONE follows.
        assert_eq!(s("[linux/arm64").state, "error");
        assert_eq!(s("[linux/arm64").platform, "linux/arm64");
        assert_eq!(s("[linux/amd64").state, "canceled");
        assert_eq!(s("[linux/amd64").platform, "linux/amd64");
        assert_eq!(s("[3/4]").state, "incomplete");
        assert_eq!(s("[3/4]").platform, "linux/amd64");
        assert_eq!(p.import_error.as_deref(), Some("not found"));
        assert!(!p.imported);
    }

    #[test]
    fn hostile_output() {
        // Huge names are capped (after scrubbing), control characters go,
        // absurd vertex numbers and junk are ignored, and the number of
        // vertices is bounded.
        let secret = "hunter2-secret";
        let long = format!(
            "#1 [1/2] RUN echo {}{secret}\u{1b}[31m\u{7}",
            "x".repeat(250)
        );
        let mut text = vec![
            long,
            "#1 DONE 99999999999999s".to_owned(),
            "#12345678 [x] too many digits".to_owned(),
            "#-1 [x] negative".to_owned(),
            "# 2 [x] space".to_owned(),
            "#2".to_owned(),
            "#3 DONE NaNs".to_owned(),
            "plain text".to_owned(),
            String::new(),
        ];
        for i in 10..(10 + MAX_VERTICES + 50) {
            text.push(format!("#{i} [{i}] RUN step"));
        }
        let Parsed {
            steps, truncated, ..
        } = parse(&text.join("\n"));
        assert!(truncated);
        assert_eq!(steps.len(), MAX_STEPS);
        let first = &steps[0];
        assert!(first.name.chars().count() <= MAX_NAME, "{}", first.name);
        assert!(!first.name.contains("hunter2"));
        assert!(!first.name.chars().any(char::is_control));
        assert_eq!(first.duration_ms, MAX_DURATION_MS);
        // `#3 DONE NaNs` first named the vertex by its status: skipped.
        assert!(!steps.iter().any(|s| s.name.contains("NaN")));
    }

    #[test]
    fn steps_across_images_are_capped() {
        let mut out = Vec::new();
        let scrub = Scrubber::default();
        for c in ["a", "b"] {
            let mut p = StepParser::default();
            for i in 0..700 {
                p.line(&format!("#{i} [{i}/700] RUN x"));
                p.line(&format!("#{i} CACHED"));
            }
            let t = p.finish(c, "linux/arm64", &scrub, &mut out);
            assert_eq!(t, c == "b");
        }
        assert_eq!(out.len(), MAX_STEPS);
        assert_eq!(out[700].component, "b");
        assert_eq!(out[700].index, 0);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("0.0s"), Some(0));
        assert_eq!(parse_duration(" 1.25s"), Some(1250));
        assert_eq!(parse_duration("2m0.5s"), Some(120_500));
        assert_eq!(parse_duration("1.2"), None);
        assert_eq!(parse_duration("-1s"), None);
        assert_eq!(parse_duration("infs"), None);
    }

    #[test]
    fn cache_refs() {
        let reg = pb::BuildRegistry {
            address: "10.0.0.2:8447".into(),
            ..Default::default()
        };
        assert!(check_cache_ref("10.0.0.2:8447/o/r/cache:k-amd64", &reg).is_ok());
        assert!(check_cache_ref("evil.example/o/r/cache:k", &reg).is_err());
        assert!(check_cache_ref("10.0.0.2:8447/o/r/cache@sha256:0000000000000000000000000000000000000000000000000000000000000000", &reg).is_err());
        let img = pb::BuildImageSpec {
            cache_imports: vec![
                "10.0.0.2:8447/o/r/cache:dev-amd64".into(),
                "10.0.0.2:8447/o/r/cache:main-amd64".into(),
            ],
            cache_export: "10.0.0.2:8447/o/r/cache:dev-amd64".into(),
            ..Default::default()
        };
        let mut args = Vec::new();
        let plan = registry_args(&img, &reg, false, &mut args)
            .unwrap()
            .unwrap();
        assert_eq!(plan.backend, "registry");
        assert_eq!(args.len(), 6);
        assert!(args[5].contains("ignore-error=true"));
        assert!(args[5].contains("image-manifest=true"));
        // Refreshing base images imports nothing but still exports.
        let mut args = Vec::new();
        registry_args(&img, &reg, true, &mut args).unwrap();
        assert_eq!(args.len(), 2);
        // No refs: the local cache.
        let mut args = Vec::new();
        assert!(
            registry_args(&pb::BuildImageSpec::default(), &reg, false, &mut args)
                .unwrap()
                .is_none()
        );
        let foreign = pb::BuildImageSpec {
            cache_export: "elsewhere.example/x:y".into(),
            ..Default::default()
        };
        assert!(registry_args(&foreign, &reg, false, &mut args).is_err());
    }

    #[test]
    fn fallback_dirs() {
        let r = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            local_fallback(&format!("{r}/aaaa"), &format!("{r}/bbbb")).as_deref(),
            Some("bbbb")
        );
        assert_eq!(
            local_fallback(&format!("{r}/aaaa"), &format!("{r}/aaaa")),
            None
        );
        assert_eq!(local_fallback(&format!("{r}/aaaa"), "other/bbbb"), None);
        assert_eq!(
            local_fallback(&format!("{r}/aaaa"), &format!("{r}/../x")),
            None
        );
        assert_eq!(local_fallback(&format!("{r}/aaaa"), ""), None);
    }

    #[test]
    fn manifest_sizes() {
        assert_eq!(
            manifest_size(r#"{"config":{"size":10},"layers":[{"size":100},{"size":5}]}"#),
            115
        );
        assert_eq!(manifest_size("not json"), 0);
        assert_eq!(manifest_size("{}"), 0);
    }

    #[test]
    fn native() {
        assert!(native_platform().starts_with("linux/"));
    }
}
