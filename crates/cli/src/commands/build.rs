//! `kubeify build` (decision n88): pack a local directory (honouring
//! `.dockerignore`), upload it to the control plane, build it on the
//! resource's build server through the usual build pipeline, stream the
//! build log, and report the image digest; with `--deploy`, the image
//! rolls out as a new release. Ctrl-C cancels the build.
//!
//! Exit codes: [`ExitCode`] (0 success, 1 build or deploy failed, 2 usage,
//! 3 authentication or permission, 4 network, 5 refused, 130 interrupted).

#![allow(clippy::print_stderr)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::cli::{BuildArgs, RemoteArgs};
use crate::remote::client::Client;
use crate::remote::config::{self, Env};
use crate::remote::context;
use crate::remote::{ExitCode, RemoteError, Result};
use crate::ui;

/// Runs a remote command on a blocking thread, printing its error.
pub async fn run_remote<F>(f: F) -> std::process::ExitCode
where
    F: FnOnce() -> Result<ExitCode> + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(code)) => code.code(),
        Ok(Err(e)) => {
            ui::error(&e.message, None);
            e.exit.code()
        }
        Err(e) => {
            ui::error(&format!("the command stopped: {e}"), None);
            ExitCode::Refused.code()
        }
    }
}

/// `kubeify build`, with Ctrl-C cancelling the build it started.
pub async fn run(args: &BuildArgs) -> std::process::ExitCode {
    let started: Arc<Mutex<Option<(Client, String)>>> = Arc::new(Mutex::new(None));
    let stop = Arc::new(AtomicBool::new(false));
    let job = {
        let args = clone_args(args);
        let started = started.clone();
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || build(&args, &Env::from_process(), &started, &stop))
    };
    tokio::select! {
        r = job => match r {
            Ok(Ok(code)) => code.code(),
            Ok(Err(e)) => {
                ui::error(&e.message, None);
                e.exit.code()
            }
            Err(e) => {
                ui::error(&format!("the build command stopped: {e}"), None);
                ExitCode::Refused.code()
            }
        },
        _ = tokio::signal::ctrl_c() => {
            stop.store(true, Ordering::SeqCst);
            let taken = started.lock().ok().and_then(|mut g| g.take());
            if let Some((client, id)) = taken {
                eprintln!("\ninterrupted: cancelling the build");
                let _ = tokio::task::spawn_blocking(move || {
                    client.post(&format!("/api/v1/deployments/{id}/cancel"), &json!({}))
                })
                .await;
            } else {
                eprintln!("\ninterrupted");
            }
            ExitCode::Interrupted.code()
        }
    }
}

fn clone_args(a: &BuildArgs) -> BuildArgs {
    BuildArgs {
        path: a.path.clone(),
        resource: a.resource.clone(),
        deploy: a.deploy,
        file: a.file.clone(),
        target: a.target.clone(),
        build_args: a.build_args.clone(),
        secret: a.secret.clone(),
        platform: a.platform.clone(),
        no_cache: a.no_cache,
        json: a.json,
        quiet: a.quiet,
        override_freeze: a.override_freeze,
        reason: a.reason.clone(),
        remote: RemoteArgs {
            url: a.remote.url.clone(),
            ca_file: a.remote.ca_file.clone(),
        },
    }
}

/// `NAME=VALUE`, or `NAME` (the variable's value; `None` when unset, as
/// `docker build` leaves it out).
///
/// # Errors
/// An invalid name.
pub fn parse_build_arg(
    s: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<(String, String)>> {
    let (name, value) = match s.split_once('=') {
        Some((n, v)) => (n, Some(v.to_owned())),
        None => (s, None),
    };
    if !kubeify_core::deploy::build::valid_arg_name(name) {
        return Err(RemoteError::usage(format!(
            "--build-arg {name:?}: names are letters, digits and '_' (not starting with a digit)"
        )));
    }
    Ok(match value {
        Some(v) => Some((name.to_owned(), v)),
        None => env(name).map(|v| (name.to_owned(), v)),
    })
}

/// A `--secret` spec, parsed once: `id=NAME[,src=FILE|,env=VAR][,type=file|env]`
/// (`source` is `src`). Every key at most once (also `src` and `source`
/// together): the file left out of the context is always the one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSpec {
    /// The BuildKit secret id.
    pub id: String,
    /// The file it is read from.
    pub src: Option<String>,
    /// The variable it is read from.
    pub env: Option<String>,
    /// `file` or `env`, when given.
    pub kind: Option<String>,
}

impl SecretSpec {
    /// Parses a spec (nothing is read yet).
    ///
    /// # Errors
    /// A malformed spec, a repeated key, an invalid id.
    pub fn parse(s: &str) -> Result<Self> {
        let mut id = None;
        let mut src = None;
        let mut var = None;
        let mut kind = None;
        for part in s.split(',') {
            let (k, v) = part.split_once('=').ok_or_else(|| {
                RemoteError::usage(format!(
                    "--secret {part:?}: expected key=value (id=NAME,src=FILE or id=NAME,env=VAR)"
                ))
            })?;
            let key = k.trim();
            let slot = match key {
                "id" => &mut id,
                "src" | "source" => &mut src,
                "env" => &mut var,
                "type" => &mut kind,
                other => {
                    return Err(RemoteError::usage(format!(
                        "--secret: unknown key {other:?} (id, src, env, type)"
                    )));
                }
            };
            if slot.is_some() {
                return Err(RemoteError::usage(format!(
                    "--secret: {} given twice",
                    if matches!(key, "src" | "source") {
                        "src/source"
                    } else {
                        key
                    }
                )));
            }
            *slot = Some(if key == "src" || key == "source" {
                v.to_owned()
            } else {
                v.trim().to_owned()
            });
        }
        let id = id.ok_or_else(|| RemoteError::usage("--secret needs id=NAME"))?;
        if !kubeify_core::deploy::build::valid_arg_name(&id) {
            return Err(RemoteError::usage(format!(
                "--secret id {id:?}: ids are letters, digits and '_' (not starting with a digit)"
            )));
        }
        if src.is_some() && var.is_some() {
            return Err(RemoteError::usage(format!(
                "--secret {id}: give src or env, not both"
            )));
        }
        Ok(Self {
            id,
            src,
            env: var,
            kind,
        })
    }

    /// Reads the value.
    ///
    /// # Errors
    /// An unreadable file or unset variable, a mismatching type, too long.
    pub fn value(
        &self,
        env: &dyn Fn(&str) -> Option<String>,
        read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
    ) -> Result<Zeroizing<String>> {
        let id = &self.id;
        let (src, var, kind) = (self.src.clone(), self.env.clone(), self.kind.clone());
        let value = match (src, var, kind.as_deref()) {
            (Some(path), None, None | Some("file")) => {
                let bytes = Zeroizing::new(read(&path).map_err(|e| {
                    RemoteError::usage(format!("--secret {id}: cannot read {path}: {e}"))
                })?);
                String::from_utf8(bytes.to_vec()).map_err(|_| {
                    RemoteError::usage(format!("--secret {id}: {path} is not UTF-8 text"))
                })?
            }
            (None, v, None | Some("env")) => {
                let name = v.unwrap_or_else(|| id.clone());
                env(&name).ok_or_else(|| {
                    RemoteError::usage(format!("--secret {id}: the variable {name} is not set"))
                })?
            }
            _ => {
                return Err(RemoteError::usage(format!(
                    "--secret {id}: type must match src (file) or env"
                )));
            }
        };
        if value.len() > 500 * 1024 {
            return Err(RemoteError::usage(format!(
                "--secret {id}: at most 500 KiB"
            )));
        }
        Ok(Zeroizing::new(value))
    }
}

/// A secret's id and value from `id=NAME[,src=FILE|,env=VAR][,type=file|env]`.
///
/// # Errors
/// A malformed spec, an invalid id, an unreadable file or unset variable.
pub fn parse_secret(
    s: &str,
    env: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&str) -> std::io::Result<Vec<u8>>,
) -> Result<(String, Zeroizing<String>)> {
    let spec = SecretSpec::parse(s)?;
    let value = spec.value(env, read)?;
    Ok((spec.id, value))
}

/// Which resource to build for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceRef {
    /// By ID.
    Id(uuid::Uuid),
    /// By name: `[project/][environment/]name` (names or slugs).
    Name(Vec<String>),
}

impl ResourceRef {
    /// Parses an ID or a name path.
    ///
    /// # Errors
    /// An empty name or more than three parts.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Ok(id) = uuid::Uuid::parse_str(s) {
            return Ok(Self::Id(id));
        }
        let parts: Vec<String> = s.split('/').map(|p| p.trim().to_owned()).collect();
        if parts.iter().any(String::is_empty) || parts.len() > 3 {
            return Err(RemoteError::usage(format!(
                "--resource {s:?}: an ID, or name, environment/name or project/environment/name"
            )));
        }
        Ok(Self::Name(parts))
    }
}

fn matches(v: &Value, want: &str) -> bool {
    v["slug"].as_str() == Some(want)
        || v["name"]
            .as_str()
            .is_some_and(|n| n.eq_ignore_ascii_case(want))
}

fn items(client: &Client, path: &str) -> Result<Vec<Value>> {
    let v = client.expect(client.get(path)?)?;
    Ok(v["items"].as_array().cloned().unwrap_or_default())
}

/// Finds a resource by name in every org, project and environment the
/// token can see.
fn find(client: &Client, parts: &[String]) -> Result<uuid::Uuid> {
    let (project, env, name) = match parts {
        [n] => (None, None, n),
        [e, n] => (None, Some(e), n),
        [p, e, n] => (Some(p), Some(e), n),
        _ => return Err(RemoteError::usage("invalid resource name")),
    };
    let mut found: Vec<(String, uuid::Uuid)> = Vec::new();
    for org in items(client, "/api/v1/orgs")? {
        let org_id = org["id"].as_str().unwrap_or_default();
        for p in items(client, &format!("/api/v1/orgs/{org_id}/projects"))? {
            if project.is_some_and(|w| !matches(&p, w)) {
                continue;
            }
            let pid = p["id"].as_str().unwrap_or_default();
            for e in items(client, &format!("/api/v1/projects/{pid}/environments"))? {
                if env.is_some_and(|w| !matches(&e, w)) {
                    continue;
                }
                let eid = e["id"].as_str().unwrap_or_default();
                for r in items(client, &format!("/api/v1/environments/{eid}/resources"))? {
                    if matches(&r, name)
                        && let Some(id) =
                            r["id"].as_str().and_then(|i| uuid::Uuid::parse_str(i).ok())
                    {
                        found.push((
                            format!(
                                "{}/{}/{}",
                                p["slug"].as_str().unwrap_or("?"),
                                e["slug"].as_str().unwrap_or("?"),
                                r["slug"].as_str().unwrap_or("?")
                            ),
                            id,
                        ));
                    }
                }
            }
        }
    }
    match found.as_slice() {
        [(_, id)] => Ok(*id),
        [] => Err(RemoteError::new(
            ExitCode::Refused,
            format!(
                "no resource named {:?} that this token can see (resource-scoped tokens: pass the resource ID)",
                parts.join("/")
            ),
        )),
        many => Err(RemoteError::usage(format!(
            "{:?} names several resources; use project/environment/name or the ID:\n{}",
            parts.join("/"),
            many.iter()
                .map(|(n, id)| format!("  {n}  {id}"))
                .collect::<Vec<_>>()
                .join("\n")
        ))),
    }
}

fn log_line(json_mode: bool, stream: &str, line: &str) {
    // Build output on stderr: stdout stays the result (and valid JSON).
    let _ = json_mode;
    if stream == "system" {
        eprintln!("=> {line}");
    } else {
        eprintln!("{line}");
    }
}

fn human_bytes(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    if n >= 1024 * 1024 {
        format!("{:.1} MiB", f / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KiB", f / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// `kubeify build` with an explicit environment (`KUBEIFY_URL`,
/// `KUBEIFY_TOKEN`, ...) and no Ctrl-C handling (tests and embedding).
///
/// # Errors
/// What [`run`] reports.
pub fn execute(args: &BuildArgs, env: &Env) -> Result<ExitCode> {
    build(args, env, &Mutex::new(None), &AtomicBool::new(false))
}

#[allow(clippy::too_many_lines)]
fn build(
    args: &BuildArgs,
    env: &Env,
    started: &Mutex<Option<(Client, String)>>,
    stop: &AtomicBool,
) -> Result<ExitCode> {
    let lookup = |k: &str| std::env::var(k).ok();
    let read = |p: &str| std::fs::read(p);
    // Everything local first: no upload for a typo.
    let mut build_args = BTreeMap::new();
    for a in &args.build_args {
        if let Some((k, v)) = parse_build_arg(a, &lookup)? {
            build_args.insert(k, v);
        }
    }
    // Each spec parsed once: the file read is the file left out of the
    // context.
    let specs: Vec<SecretSpec> = args
        .secret
        .iter()
        .map(|s| SecretSpec::parse(s))
        .collect::<Result<_>>()?;
    let mut secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for spec in &specs {
        secrets.insert(spec.id.clone(), spec.value(&lookup, &read)?);
    }
    let platforms: Vec<String> = args
        .platform
        .iter()
        .map(|p| p.trim().to_owned())
        .filter(|p| !p.is_empty())
        .collect();
    // The stored spec's rules (unknown, listed twice, too many).
    if let Some((field, _, message)) = kubeify_core::deploy::build::check_platforms(&platforms)
        .into_iter()
        .next()
    {
        let which = field
            .strip_prefix("platforms/")
            .and_then(|i| i.parse::<usize>().ok())
            .and_then(|i| platforms.get(i))
            .map_or_else(String::new, |p| format!(" {p}"));
        return Err(RemoteError::usage(format!("--platform{which}: {message}")));
    }
    let resource = args.resource.as_deref().ok_or_else(|| {
        RemoteError::usage("which resource? --resource <id|name> (or KUBEIFY_RESOURCE)")
    })?;
    let resource = ResourceRef::parse(resource)?;
    let dockerfile = context::dockerfile_in(&args.path, args.file.as_deref())?;
    let profile = config::resolve(
        args.remote.url.as_deref(),
        args.remote.ca_file.as_deref(),
        env,
    )?;
    let client = Client::new(&profile)?;
    let resource_id = match resource {
        ResourceRef::Id(id) => id,
        ResourceRef::Name(parts) => find(&client, &parts)?,
    };

    // Pack (never the `--secret` files: they travel sealed, apart).
    let secret_files: Vec<std::path::PathBuf> = specs
        .iter()
        .filter_map(|s| s.src.clone())
        .map(std::path::PathBuf::from)
        .collect();
    let packed = context::pack(&args.path, &dockerfile, &secret_files)?;
    for s in &packed.skipped {
        ui::warn(&format!("{s} is not a file, directory or link: left out"));
    }
    for s in &packed.secrets_left_out {
        ui::warn(&format!(
            "{s} is a --secret file: left out of the uploaded context (the build gets it only as that secret)"
        ));
    }
    eprintln!(
        "=> context {}: {} files, {} ({} compressed)",
        args.path.display(),
        packed.files,
        human_bytes(packed.content_bytes),
        human_bytes(packed.size)
    );
    if stop.load(Ordering::SeqCst) {
        return Ok(ExitCode::Interrupted);
    }

    // Upload.
    let file = std::fs::File::open(packed.file.path())
        .map_err(|e| RemoteError::usage(format!("cannot read the packed context: {e}")))?;
    let uploaded = client.upload(
        &format!("/api/v1/resources/{resource_id}/build-contexts"),
        &file,
        kubeify_core::deploy::context::TAR_GZIP,
    )?;
    let uploaded = client.expect(uploaded)?;
    let context_id = uploaded["id"]
        .as_str()
        .ok_or_else(|| RemoteError::new(ExitCode::Refused, "the upload answer has no context ID"))?
        .to_owned();
    if uploaded["sha256"].as_str() != Some(packed.sha256.as_str()) {
        return Err(RemoteError::new(
            ExitCode::Network,
            "the control plane stored different bytes than were sent; try again",
        ));
    }
    eprintln!("=> uploaded context {context_id}");
    if stop.load(Ordering::SeqCst) {
        return Ok(ExitCode::Interrupted);
    }

    // Build.
    let mut req = json!({
        "context_id": context_id,
        "deploy": args.deploy,
        "dockerfile": dockerfile,
        "build_args": build_args,
        "no_cache": args.no_cache,
        "idempotency_key": format!("cli:{context_id}"),
    });
    if !secrets.is_empty() {
        req["secrets"] = Value::Object(
            secrets
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.as_str().to_owned())))
                .collect(),
        );
    }
    if let Some(t) = &args.target {
        req["target"] = json!(t);
    }
    if !platforms.is_empty() {
        req["platforms"] = json!(platforms);
    }
    if let Some(r) = &args.reason {
        req["reason"] = json!(r);
    }
    if args.override_freeze {
        req["override_freeze"] = json!(true);
    }
    let answer = client.post(&format!("/api/v1/resources/{resource_id}/builds"), &req);
    // The request held the secret values: drop them now.
    drop(req);
    drop(secrets);
    let d = client.expect(answer?)?;
    let id = d["id"]
        .as_str()
        .ok_or_else(|| {
            RemoteError::new(ExitCode::Refused, "the build answer has no deployment ID")
        })?
        .to_owned();
    let number = d["number"].as_i64().unwrap_or(0);
    eprintln!(
        "=> deployment #{number} ({}) {id}",
        if args.deploy {
            "build and deploy"
        } else {
            "build only"
        }
    );
    if let Ok(mut g) = started.lock() {
        *g = Some((Client::new(&profile)?, id.clone()));
    }

    // Follow.
    let mut after = 0_i64;
    let mut logs_ok = !args.quiet;
    let mut failures = 0;
    let final_view = loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(ExitCode::Interrupted);
        }
        if logs_ok {
            match client.get(&format!(
                "/api/v1/deployments/{id}/logs?after={after}&limit=1000"
            )) {
                Ok(a) if a.status == 200 => {
                    for l in a.body["items"].as_array().into_iter().flatten() {
                        log_line(
                            args.json,
                            l["stream"].as_str().unwrap_or(""),
                            l["line"].as_str().unwrap_or(""),
                        );
                    }
                    after = a.body["next_after"].as_i64().unwrap_or(after);
                }
                Ok(a) if a.status == 403 => {
                    ui::warn("this token cannot read logs (log:read): not streaming the build log");
                    logs_ok = false;
                }
                _ => {}
            }
        }
        match client.get(&format!("/api/v1/deployments/{id}")) {
            Ok(a) if a.status == 200 => {
                failures = 0;
                let state = a.body["deployment"]["state"].as_str().unwrap_or("");
                if matches!(state, "succeeded" | "failed" | "cancelled") {
                    break a.body["deployment"].clone();
                }
            }
            Ok(a) => {
                return Err(client
                    .expect(a)
                    .err()
                    .unwrap_or_else(|| RemoteError::new(ExitCode::Refused, "unexpected answer")));
            }
            Err(e) => {
                failures += 1;
                if failures > 30 {
                    return Err(RemoteError::new(
                        e.exit,
                        format!(
                            "{}; the build (deployment {id}) may still be running",
                            e.message
                        ),
                    ));
                }
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    // The rest of the log (when following it worked).
    if logs_ok {
        loop {
            match client.get(&format!(
                "/api/v1/deployments/{id}/logs?after={after}&limit=1000"
            )) {
                Ok(a) if a.status == 200 => {
                    let lines = a.body["items"].as_array().cloned().unwrap_or_default();
                    if lines.is_empty() {
                        break;
                    }
                    for l in &lines {
                        log_line(
                            args.json,
                            l["stream"].as_str().unwrap_or(""),
                            l["line"].as_str().unwrap_or(""),
                        );
                    }
                    after = a.body["next_after"].as_i64().unwrap_or(after);
                }
                _ => break,
            }
        }
    }
    if let Ok(mut g) = started.lock() {
        *g = None;
    }
    report(args, &final_view, &context_id, &packed)
}

fn report(
    args: &BuildArgs,
    d: &Value,
    context_id: &str,
    packed: &context::Packed,
) -> Result<ExitCode> {
    let state = d["state"].as_str().unwrap_or("");
    let image = d["image_digest"].as_str().map(str::to_owned);
    let digest = image
        .as_deref()
        .and_then(|i| i.rsplit_once('@').map(|(_, d)| d.to_owned()));
    let ok = state == "succeeded";
    if args.json {
        let out = json!({
            "deployment_id": d["id"],
            "number": d["number"],
            "resource_id": d["resource_id"],
            "trigger": d["trigger"],
            "state": state,
            "deployed": ok && args.deploy,
            "image": image,
            "digest": digest,
            "error_code": d["error_code"],
            "error_message": d["error_message"],
            "context": {"id": context_id, "sha256": packed.sha256, "size_bytes": packed.size, "files": packed.files},
        });
        ui::out(&out.to_string());
    } else if ok {
        if let Some(i) = &image {
            ui::out(i);
        }
        eprintln!(
            "=> {} #{}",
            if args.deploy {
                "deployed as release"
            } else {
                "built (not deployed):"
            },
            d["number"]
        );
    } else {
        eprintln!(
            "=> deployment #{} {state}: {} ({})",
            d["number"],
            d["error_message"].as_str().unwrap_or("no details"),
            d["error_code"].as_str().unwrap_or("")
        );
    }
    Ok(if ok {
        ExitCode::Success
    } else {
        ExitCode::BuildFailed
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn env(k: &str) -> Option<String> {
        match k {
            "NPM_TOKEN" => Some("from-env".into()),
            "HOME_DIR" => Some("/home/x".into()),
            _ => None,
        }
    }

    fn read(p: &str) -> std::io::Result<Vec<u8>> {
        if p == "/run/secret" {
            Ok(b"file-secret".to_vec())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such file",
            ))
        }
    }

    #[test]
    fn build_args() {
        assert_eq!(
            parse_build_arg("A=b=c", &env).unwrap(),
            Some(("A".into(), "b=c".into()))
        );
        assert_eq!(
            parse_build_arg("HOME_DIR", &env).unwrap(),
            Some(("HOME_DIR".into(), "/home/x".into()))
        );
        assert_eq!(parse_build_arg("UNSET", &env).unwrap(), None);
        assert!(parse_build_arg("1BAD=x", &env).is_err());
        assert!(parse_build_arg("a-b=x", &env).is_err());
    }

    #[test]
    fn secret_specs_are_parsed_once_without_repeated_keys() {
        let s = SecretSpec::parse("id=NPM,src=/run/npmrc").unwrap();
        assert_eq!(s.src.as_deref(), Some("/run/npmrc"));
        let s = SecretSpec::parse("type=file,source=./x,id=A").unwrap();
        assert_eq!(s.src.as_deref(), Some("./x"));
        assert_eq!(SecretSpec::parse("id=T,env=TOKEN").unwrap().src, None);
        // The file read is the file left out of the context: a second
        // source (either spelling) is refused, not silently preferred.
        for bad in [
            "id=NPM,src=old,source=.npmrc",
            "id=NPM,src=a,src=b",
            "id=A,id=B,env=X",
            "id=A,env=X,env=Y",
            "id=A,type=file,type=env,src=f",
        ] {
            let e = SecretSpec::parse(bad).unwrap_err();
            assert_eq!(e.exit, ExitCode::Usage, "{bad}");
            assert!(e.message.contains("twice"), "{bad}: {}", e.message);
        }
    }

    #[test]
    fn secrets() {
        let (k, v) = parse_secret("id=NPM,src=/run/secret", &env, &read).unwrap();
        assert_eq!((k.as_str(), v.as_str()), ("NPM", "file-secret"));
        let (_, v) = parse_secret("id=T,env=NPM_TOKEN", &env, &read).unwrap();
        assert_eq!(v.as_str(), "from-env");
        let (_, v) = parse_secret("id=NPM_TOKEN", &env, &read).unwrap();
        assert_eq!(v.as_str(), "from-env");
        let (_, v) = parse_secret("type=file,id=X,source=/run/secret", &env, &read).unwrap();
        assert_eq!(v.as_str(), "file-secret");
        for bad in [
            "src=/run/secret",
            "id=X,src=/missing",
            "id=X,env=UNSET",
            "id=X,src=/run/secret,env=NPM_TOKEN",
            "id=bad-id,env=NPM_TOKEN",
            "id=X,type=env,src=/run/secret",
            "id=X,what=1",
            "nonsense",
        ] {
            let e = parse_secret(bad, &env, &read).unwrap_err();
            assert_eq!(e.exit, ExitCode::Usage, "{bad}");
            assert!(!e.message.contains("file-secret") && !e.message.contains("from-env"));
        }
    }

    #[test]
    fn resource_refs() {
        let id = "0190c0de-0000-7000-8000-000000000001";
        assert_eq!(
            ResourceRef::parse(id).unwrap(),
            ResourceRef::Id(uuid::Uuid::parse_str(id).unwrap())
        );
        assert_eq!(
            ResourceRef::parse("shop/production/web").unwrap(),
            ResourceRef::Name(vec!["shop".into(), "production".into(), "web".into()])
        );
        assert!(ResourceRef::parse("a//b").is_err());
        assert!(ResourceRef::parse("a/b/c/d").is_err());
    }

    #[test]
    fn exit_codes_are_distinct() {
        let codes = [
            ExitCode::Success,
            ExitCode::BuildFailed,
            ExitCode::Usage,
            ExitCode::Auth,
            ExitCode::Network,
            ExitCode::Refused,
            ExitCode::Interrupted,
        ];
        let mut v: Vec<u8> = codes.iter().map(|c| *c as u8).collect();
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), codes.len());
        assert_eq!(ExitCode::Auth as u8, 3);
        assert_eq!(ExitCode::Network as u8, 4);
    }
}
