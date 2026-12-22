//! Railpack builds and source detection (see
//! `kubeify_core::deploy::railpack`).
//!
//! ```text
//!  agent state dir  tools/<sha256>.tar.gz   pinned archives, checked on every use
//!  build container  /usr/local/bin/railpack the CLI (from the archive)
//!                   /tmp/railpack/mise/     the mise binary it shells out to
//!                   /run/kubeify/railpack-vars/<NAME>  build variable values (tmpfs)
//!                   /run/kubeify/railpack-env/<NAME>   the ones the planner may see
//!                   /tmp/kubeify-railpack/<n>/         plan and info of image n
//! ```
//!
//! `railpack prepare` reads the checkout (no repository code runs: mise runs
//! in safe mode). It runs by absolute path under `env -i` with a fixed
//! environment ([`PLANNER_ENV`]); build variables reach it by name. Only
//! Railpack's own settings (`RAILPACK_*`, see
//! `kubeify_core::deploy::railpack::reaches_planner`) get their real value
//! (`--env NAME`, the value in its process environment only); every other
//! variable is declared with a placeholder value (`--env NAME=…`), so none
//! can change how it runs. The build itself runs through the pinned BuildKit
//! frontend with every variable (real value) as a BuildKit secret.
//! Secrets are scrubbed from what is logged or reported, never from the
//! plan BuildKit receives.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use bollard::Docker;
use kubeify_core::deploy::build::Scrubber;
use kubeify_core::deploy::railpack as core_rp;
use kubeify_proto::agent::v1 as pb;
use sha2::{Digest as _, Sha256};
use tokio_util::sync::CancellationToken;

use super::{Ran, RuntimeError, Workspace, quiet, run, write_secrets};

/// Where build variable values are written (tmpfs, relative to
/// `/run/kubeify`).
const VARS_SUBDIR: &str = "railpack-vars";
/// Where the values `railpack prepare` may see are written.
const ENV_SUBDIR: &str = "railpack-env";
/// The whole environment `railpack prepare` starts with (plus the build
/// variables [`write_vars`] lets it see).
const PLANNER_ENV: &[&str] = &[
    "PATH=/usr/local/bin:/usr/bin:/bin",
    "HOME=/root",
    "NO_COLOR=1",
];
/// Where a source detection writes the plan and info: inside its
/// size-limited tmpfs workspace (outside the root directory Railpack
/// reads only when that is a subdirectory; an empty directory otherwise).
pub(super) const DETECT_PLAN_DIR: &str = "/workspace/.kubeify-railpack";
/// Where plans and info files are written in the build container.
pub(super) const PLAN_ROOT: &str = "/tmp/kubeify-railpack";
/// Most bytes of a tool archive.
const MAX_ARCHIVE: u64 = 256 * 1024 * 1024;
/// `railpack prepare` attempts after a transient failure (exit 75).
const PREPARE_ATTEMPTS: u32 = 3;

/// Docker's name of this host's architecture.
fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    }
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_member(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('/')
        && !s.split('/').any(|c| c.is_empty() || c == "." || c == "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn valid_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// The download of this host's architecture.
fn pick<'a>(
    list: &'a [pb::ToolDownload],
    what: &str,
) -> Result<&'a pb::ToolDownload, RuntimeError> {
    let arch = host_arch();
    let d = list.iter().find(|d| d.arch == arch).ok_or_else(|| {
        RuntimeError::new(
            "railpack_unavailable",
            format!("no pinned {what} download for this build server's architecture ({arch})"),
        )
    })?;
    if !valid_sha256(&d.sha256) || !valid_member(&d.member) {
        return Err(RuntimeError::new(
            "invalid_command",
            format!("the {what} download is not pinned correctly"),
        ));
    }
    if !d.url.starts_with("https://") && !d.url.starts_with("file://") {
        return Err(RuntimeError::new(
            "invalid_command",
            format!("{what} downloads must use https:// (or file:// for a local mirror)"),
        ));
    }
    Ok(d)
}

#[cfg(test)]
fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Copies at most [`MAX_ARCHIVE`] bytes from `from` to the file `to`,
/// hashing them (SHA-256, hex); stops early when `stop` is set.
fn copy_capped(
    from: impl std::io::Read,
    to: &Path,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<String, String> {
    use std::io::{Read as _, Write as _};
    let mut from = from.take(MAX_ARCHIVE + 1);
    let mut out = std::fs::File::create(to).map_err(|e| format!("cannot write the cache: {e}"))?;
    let mut hash = Sha256::new();
    let mut buf = vec![0_u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let n = from
            .read(&mut buf)
            .map_err(|e| format!("download interrupted: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_ARCHIVE {
            return Err("the download is larger than any tool archive".into());
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])
            .map_err(|e| format!("cannot write the cache: {e}"))?;
    }
    out.sync_all()
        .map_err(|e| format!("cannot write the cache: {e}"))?;
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// SHA-256 (hex) of a file, read in pieces.
async fn file_sha(path: &Path) -> std::io::Result<String> {
    let mut f = tokio::fs::File::open(path).await?;
    super::copy_hashed(&mut f, &mut tokio::io::sink()).await
}

/// A pinned archive in the agent's cache (`<state>/tools/<sha256>.tar.gz`):
/// the cached file when its checksum still matches, else downloaded
/// (streamed to disk while hashed, never held in memory), checked and
/// cached.
async fn archive(
    state_dir: &Path,
    d: &pb::ToolDownload,
    what: &str,
    cancel: &CancellationToken,
) -> Result<std::path::PathBuf, RuntimeError> {
    let dir = state_dir.join("tools");
    let path = dir.join(format!("{}.tar.gz", d.sha256));
    if let Ok(sha) = file_sha(&path).await {
        if sha == d.sha256 {
            return Ok(path);
        }
        let _ = tokio::fs::remove_file(&path).await;
    }
    tokio::fs::create_dir_all(&dir).await.map_err(|e| {
        RuntimeError::new(
            "railpack_unavailable",
            format!("{what}: cannot create {}: {e}", dir.display()),
        )
    })?;
    // Unique: concurrent builds may fetch the same archive.
    let tmp = dir.join(format!("{}.tmp-{}", d.sha256, uuid::Uuid::now_v7()));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let url = d.url.clone();
    let (to, flag) = (tmp.clone(), stop.clone());
    let work = tokio::task::spawn_blocking(move || -> Result<String, String> {
        if let Some(p) = url.strip_prefix("file://") {
            let f = std::fs::File::open(p).map_err(|e| format!("cannot open {p}: {e}"))?;
            return copy_capped(f, &to, &flag);
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(600)))
            .user_agent(format!("kubeify-agent/{}", crate::VERSION))
            .build()
            .into();
        let resp = agent
            .get(&url)
            .call()
            .map_err(|e| format!("download failed: {e}"))?;
        copy_capped(resp.into_body().into_reader(), &to, &flag)
    });
    let got = tokio::select! {
        r = work => r.map_err(|e| RuntimeError::new("railpack_unavailable", e.to_string())),
        () = cancel.cancelled() => {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            Err(super::cancelled())
        }
    };
    let got = match got {
        Ok(Ok(sha)) => sha,
        Ok(Err(m)) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(RuntimeError::new(
                "railpack_unavailable",
                format!("{what}: {m}"),
            ));
        }
        Err(e) => {
            // (A cancelled copy stops at its next piece; the file is
            // removed here or, if it is still open, left as a stray tmp.)
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
    };
    if got != d.sha256 {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(RuntimeError::new(
            "railpack_checksum_mismatch",
            format!(
                "the {what} archive from {} has SHA-256 {got}, not the pinned {}; it was not used",
                d.url, d.sha256
            ),
        ));
    }
    tokio::fs::rename(&tmp, &path).await.map_err(|e| {
        RuntimeError::new(
            "railpack_unavailable",
            format!("{what}: cannot cache {}: {e}", path.display()),
        )
    })?;
    Ok(path)
}

/// Writes `data` to `path` in the build container (through exec stdin).
async fn put_file(
    docker: &Docker,
    ws: &Workspace,
    path: &str,
    data: super::Stdin,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let r = run(
        docker,
        &ws.container,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "mkdir -p \"$(dirname \"$1\")\" && cat > \"$1\"".into(),
            "put".into(),
            path.to_owned(),
        ],
        Vec::new(),
        Some(data),
        cancel,
        &Scrubber::default(),
        &mut |_, _| {},
    )
    .await?;
    if r.code != 0 {
        return Err(RuntimeError::new(
            "build_failed",
            format!(
                "cannot write {path} in the build container: {}",
                r.stderr.trim()
            ),
        ));
    }
    Ok(())
}

const INSTALL_SCRIPT: &str = r#"set -eu
d=/opt/kubeify-railpack
tar -xzf "$d/railpack.tar.gz" -O "$1" > /usr/local/bin/railpack
chmod 0755 /usr/local/bin/railpack
mkdir -p "$3"
tar -xzf "$d/mise.tar.gz" -O "$2" > "$3/mise-$4"
chmod 0755 "$3/mise-$4"
rm -rf "$d"
/usr/local/bin/railpack --version
"#;

/// Installs the pinned Railpack CLI and mise into the build container.
pub(super) async fn install(
    docker: &Docker,
    ws: &Workspace,
    state_dir: &Path,
    tools: &pb::RailpackTools,
    cancel: &CancellationToken,
    report: &dyn super::Report,
) -> Result<(), RuntimeError> {
    if !valid_version(&tools.mise_version) || !valid_version(&tools.version) {
        return Err(RuntimeError::new(
            "invalid_command",
            "the Railpack tools are not pinned correctly",
        ));
    }
    let rp = pick(&tools.railpack, "Railpack")?;
    let mise = pick(&tools.mise, "mise")?;
    // Streamed from the cache one at a time (checked again while copied).
    for (d, what, to) in [
        (rp, "Railpack", "/opt/kubeify-railpack/railpack.tar.gz"),
        (mise, "mise", "/opt/kubeify-railpack/mise.tar.gz"),
    ] {
        let path = archive(state_dir, d, what, cancel).await?;
        let data = super::Stdin::File {
            path,
            sha256: d.sha256.clone(),
        };
        put_file(docker, ws, to, data, cancel).await?;
    }
    let r = run(
        docker,
        &ws.container,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            INSTALL_SCRIPT.into(),
            "install".into(),
            rp.member.clone(),
            mise.member.clone(),
            core_rp::MISE_INSTALL_DIR.into(),
            tools.mise_version.clone(),
        ],
        Vec::new(),
        None,
        cancel,
        &Scrubber::default(),
        &mut |_, _| {},
    )
    .await?;
    if r.code != 0 {
        return Err(RuntimeError::new(
            "railpack_unavailable",
            format!(
                "cannot install Railpack in the build container: {}",
                r.stderr.trim().chars().take(300).collect::<String>()
            ),
        ));
    }
    report.log(
        pb::log_chunk::Stream::System,
        &format!(
            "[railpack] {} (verified using its SHA-256 fingerprint)",
            r.stdout.trim()
        ),
    );
    Ok(())
}

/// What `railpack prepare` left behind.
#[derive(Debug, Default)]
pub(super) struct Prepared {
    pub(super) exit_code: i64,
    pub(super) info: Vec<u8>,
    pub(super) plan: Vec<u8>,
    /// Last lines of its output (already scrubbed).
    pub(super) tail: String,
    /// The plan exceeded [`core_rp::MAX_OUTPUT_BYTES`] (`plan` is empty).
    pub(super) plan_too_large: bool,
}

/// Runs under `env -i` ([`PLANNER_ENV`]): exports the values the planner
/// may see (never `PATH` and the like, see [`write_vars`]) and starts the
/// pinned CLI by absolute path.
const PREPARE_SCRIPT: &str = r#"set -eu
out=$1; ctx=$2; shift 2
/bin/rm -rf "$out"; /bin/mkdir -p "$out"
for f in /run/kubeify/railpack-env/*; do
  [ -f "$f" ] || continue
  export "${f##*/}=$(/bin/cat "$f")"
done
exec /usr/local/bin/railpack prepare "$ctx" --plan-out "$out/railpack-plan.json" --info-out "$out/railpack-info.json" "$@"
"#;

/// The `--env` arguments of `railpack prepare` for build variables
/// `names`: `--env NAME` (value from its environment) when the value may
/// reach the planner, else `--env NAME=<placeholder>` (declared in the
/// plan; the build gets the real value as a secret).
fn env_args(names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for n in names {
        out.push("--env".to_owned());
        if core_rp::reaches_planner(n) {
            out.push(n.clone());
        } else {
            out.push(format!("{n}={}", core_rp::PLACEHOLDER_VALUE));
        }
    }
    out
}

/// Writes build variable values to the tmpfs (one file per name): all of
/// them as BuildKit secret sources, the ones that may reach the planner
/// ([`core_rp::reaches_planner`]) once more for its environment.
pub(super) async fn write_vars(
    docker: &Docker,
    ws: &Workspace,
    vars: &BTreeMap<String, String>,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let _ = quiet(
        docker,
        &ws.container,
        &[
            "rm",
            "-rf",
            &format!("{}/{VARS_SUBDIR}", super::SECRETS_DIR),
            &format!("{}/{ENV_SUBDIR}", super::SECRETS_DIR),
        ],
        cancel,
        &Scrubber::default(),
    )
    .await;
    let mut files: Vec<(String, Vec<u8>)> = vars
        .iter()
        .map(|(k, v)| (format!("{VARS_SUBDIR}/{k}"), v.clone().into_bytes()))
        .collect();
    files.extend(
        vars.iter()
            .filter(|(k, _)| core_rp::reaches_planner(k))
            .map(|(k, v)| (format!("{ENV_SUBDIR}/{k}"), v.clone().into_bytes())),
    );
    write_secrets(docker, ws, &files, cancel).await
}

/// `check_config`'s test: `$1` root directory, `$2` config path, `$3` most
/// bytes, `$4` the checkout. Exit 3 with the reason on stdout.
const CONFIG_SCRIPT: &str = r#"p="$1/$2"
[ -e "$p" ] || [ -L "$p" ] || exit 0
[ -e "$p" ] || { echo "it is a symbolic link that leads nowhere"; exit 3; }
r=$(realpath "$p" 2>/dev/null) || { echo "its path cannot be resolved"; exit 3; }
case "$r" in "$4"/*) ;; *) echo "it resolves outside the repository (a symbolic link?)"; exit 3;; esac
[ -f "$r" ] || { echo "it is not a regular file"; exit 3; }
n=$(wc -c < "$r")
[ "$n" -le "$3" ] || { echo "it is larger than $3 bytes"; exit 3; }
"#;

/// Refuses a Railpack config file `railpack prepare` must not read: one
/// that resolves outside the checkout (a symbolic link to `/dev/zero`, to
/// the credentials in `/run/kubeify`, ...), is not a regular file, or is
/// larger than [`core_rp::MAX_CONFIG_BYTES`]. `config` is the path
/// relative to the root directory `ctx` (default `railpack.json`, or the
/// `RAILPACK_CONFIG_FILE` build variable).
pub(super) async fn check_config(
    docker: &Docker,
    ws: &Workspace,
    ctx: &str,
    config: &str,
    cancel: &CancellationToken,
) -> Result<(), RuntimeError> {
    let invalid = |why: &str| {
        RuntimeError::new(
            "railpack_config_invalid",
            format!("Railpack's config file {config} cannot be used: {why}"),
        )
    };
    if kubeify_core::deploy::build::check_repo_path(config).is_err() {
        return Err(invalid(
            "it must be a path inside the repository, relative to the root directory",
        ));
    }
    let r = quiet(
        docker,
        &ws.container,
        &[
            "/bin/sh",
            "-c",
            CONFIG_SCRIPT,
            "config",
            ctx,
            config,
            &core_rp::MAX_CONFIG_BYTES.to_string(),
            "/workspace",
        ],
        cancel,
        &Scrubber::default(),
    )
    .await?;
    match r.code {
        0 => Ok(()),
        3 => Err(invalid(
            &r.stdout.trim().chars().take(200).collect::<String>(),
        )),
        _ => Err(invalid("it cannot be read")),
    }
}

/// The path of a build variable's value (a BuildKit secret source).
pub(super) fn var_path(name: &str) -> String {
    format!("{}/{VARS_SUBDIR}/{name}", super::SECRETS_DIR)
}

/// A file `railpack prepare` wrote.
#[derive(Debug, PartialEq, Eq)]
enum Output {
    /// Missing or unreadable.
    Missing,
    /// Larger than [`core_rp::MAX_OUTPUT_BYTES`].
    TooLarge,
    /// Its bytes.
    Data(Vec<u8>),
}

impl Output {
    fn of(code: i64, stdout: String) -> Self {
        match code {
            0 if stdout.len() > core_rp::MAX_OUTPUT_BYTES => Self::TooLarge,
            0 => Self::Data(stdout.into_bytes()),
            _ => Self::Missing,
        }
    }

    fn bytes(self) -> Vec<u8> {
        match self {
            Self::Data(d) => d,
            Self::Missing | Self::TooLarge => Vec::new(),
        }
    }
}

/// Reads a file of at most [`core_rp::MAX_OUTPUT_BYTES`]. `scrub` masks
/// secrets: pass an empty scrubber for what goes to BuildKit (the plan),
/// whose content must not change.
async fn read_output(
    docker: &Docker,
    ws: &Workspace,
    path: &str,
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> Output {
    let cap = (core_rp::MAX_OUTPUT_BYTES + 1).to_string();
    match quiet(
        docker,
        &ws.container,
        &[
            "/bin/sh",
            "-c",
            "test -f \"$1\" && head -c \"$2\" \"$1\"",
            "read",
            path,
            &cap,
        ],
        cancel,
        scrub,
    )
    .await
    {
        Ok(Ran { code, stdout, .. }) => Output::of(code, stdout),
        Err(_) => Output::Missing,
    }
}

/// Runs `railpack prepare` on `ctx` (an absolute path in the checkout),
/// writing into `out`. Variable values must already be written
/// ([`write_vars`]); `names` are passed with `--env`. Output lines go to
/// `on_line` unless `quiet_output`.
#[expect(
    clippy::too_many_arguments,
    reason = "the prepare context (container, paths, variables, overrides, cancellation, scrubbing, output)"
)]
pub(super) async fn prepare(
    docker: &Docker,
    ws: &Workspace,
    ctx: &str,
    out: &str,
    names: &[String],
    build_command: &str,
    start_command: &str,
    quiet_output: bool,
    cancel: &CancellationToken,
    scrub: &Scrubber,
    on_line: &mut (dyn FnMut(pb::log_chunk::Stream, &str) + Send),
) -> Result<Prepared, RuntimeError> {
    let mut args: Vec<String> = vec!["/usr/bin/env".into(), "-i".into()];
    args.extend(PLANNER_ENV.iter().map(|e| (*e).to_owned()));
    args.extend([
        "/bin/sh".into(),
        "-c".into(),
        PREPARE_SCRIPT.into(),
        "prepare".into(),
        out.to_owned(),
        ctx.to_owned(),
    ]);
    args.extend(env_args(names));
    if !build_command.is_empty() {
        args.extend(["--build-cmd".into(), build_command.to_owned()]);
    }
    if !start_command.is_empty() {
        args.extend(["--start-cmd".into(), start_command.to_owned()]);
    }
    if quiet_output {
        args.push("--hide-pretty-plan".into());
    }
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut tail: Vec<String> = Vec::new();
        let r = run(
            docker,
            &ws.container,
            args.clone(),
            Vec::new(),
            None,
            cancel,
            scrub,
            &mut |stream, line| {
                if tail.len() >= 20 {
                    tail.remove(0);
                }
                tail.push(line.to_owned());
                if !quiet_output {
                    on_line(stream, line);
                }
            },
        )
        .await?;
        // EX_TEMPFAIL: a transient failure (e.g. a network error).
        if r.code == 75 && attempt < PREPARE_ATTEMPTS {
            on_line(
                pb::log_chunk::Stream::System,
                "[railpack] The build hit a temporary problem. Kubeify will try again.",
            );
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        let info = read_output(
            docker,
            ws,
            &format!("{out}/railpack-info.json"),
            cancel,
            scrub,
        )
        .await
        .bytes();
        // Unscrubbed: BuildKit builds exactly this plan. A secret whose
        // value also appears in it (`node`, a version) must not rewrite it.
        let plan = if r.code == 0 {
            read_output(
                docker,
                ws,
                &format!("{out}/railpack-plan.json"),
                cancel,
                &Scrubber::default(),
            )
            .await
        } else {
            Output::Missing
        };
        return Ok(Prepared {
            exit_code: r.code,
            info,
            plan_too_large: plan == Output::TooLarge,
            plan: plan.bytes(),
            tail: tail.join("\n"),
        });
    }
}

/// Pins the plan's base images and writes it back. Returns the images it
/// left as they were.
pub(super) async fn pin_plan(
    docker: &Docker,
    ws: &Workspace,
    out: &str,
    plan: &[u8],
    pins: &std::collections::HashMap<String, String>,
    cancel: &CancellationToken,
) -> Result<Vec<String>, RuntimeError> {
    let mut v = parse_plan(plan)?;
    let left = rewrite_images(&mut v, pins);
    let text = serde_json::to_vec_pretty(&v)
        .map_err(|e| RuntimeError::new("railpack_failed", e.to_string()))?;
    put_file(
        docker,
        ws,
        &format!("{out}/railpack-plan.json"),
        super::Stdin::Bytes(text),
        cancel,
    )
    .await?;
    Ok(left)
}

/// Reads a plan `railpack prepare` wrote.
pub(super) fn parse_plan(plan: &[u8]) -> Result<serde_json::Value, RuntimeError> {
    serde_json::from_slice(plan).map_err(|e| {
        RuntimeError::new(
            "railpack_failed",
            format!("Railpack wrote a plan Kubeify cannot read: {e}"),
        )
    })
}

/// The error of a plan over [`core_rp::MAX_OUTPUT_BYTES`].
pub(super) fn plan_too_large() -> RuntimeError {
    RuntimeError::new(
        "railpack_plan_too_large",
        format!(
            "Railpack's plan is too large (over {} KiB); simplify the build configuration (railpack.json, build variables)",
            core_rp::MAX_OUTPUT_BYTES / 1024
        ),
    )
}

/// [`core_rp::rewrite_plan_images`] with the pins the control plane sent.
fn rewrite_images(
    plan: &mut serde_json::Value,
    pins: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    fn walk(
        v: &mut serde_json::Value,
        pins: &std::collections::HashMap<String, String>,
        left: &mut Vec<String>,
    ) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    if k == "image"
                        && let serde_json::Value::String(s) = x
                    {
                        match pins.get(s.as_str()) {
                            Some(p) => *s = p.clone(),
                            None if s.contains("@sha256:") => {}
                            None => left.push(s.clone()),
                        }
                    } else {
                        walk(x, pins, left);
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(|x| walk(x, pins, left)),
            _ => {}
        }
    }
    let mut left = Vec::new();
    walk(plan, pins, &mut left);
    left.sort();
    left.dedup();
    left
}

/// The error a failed `railpack prepare` ends a build with.
pub(super) fn prepare_error(
    p: &Prepared,
    builder: kubeify_core::deploy::spec::Builder,
    dockerfile: &str,
) -> RuntimeError {
    let outcome = core_rp::parse_prepare(&p.info, None).ok();
    let (_, problems) = core_rp::summarize(builder, dockerfile, false, outcome.as_ref());
    match problems.first() {
        Some(pr) if outcome.is_some() => {
            RuntimeError::new(pr.code, format!("{} {}", pr.message, pr.hint))
        }
        _ => RuntimeError::new(
            "railpack_failed",
            format!(
                "railpack prepare failed (exit {}): {}",
                p.exit_code,
                p.tail
                    .lines()
                    .rev()
                    .filter(|l| !l.trim().is_empty())
                    .take(3)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" / ")
                    .chars()
                    .take(600)
                    .collect::<String>()
            ),
        ),
    }
}

/// The plan directory of image `i`.
pub(super) fn plan_dir(i: usize) -> String {
    format!("{PLAN_ROOT}/{i}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_checked() {
        assert!(valid_sha256(&"a".repeat(64)));
        assert!(!valid_sha256(&"A".repeat(64)));
        assert!(!valid_sha256("abc"));
        assert!(valid_member("railpack"));
        assert!(valid_member("mise/bin/mise"));
        for bad in ["", "/etc/passwd", "../x", "a//b", "a/./b", "a b", "$(x)"] {
            assert!(!valid_member(bad), "{bad}");
        }
        assert!(valid_version("2026.11.12"));
        assert!(!valid_version("1.0; rm -rf /"));
        let list = vec![pb::ToolDownload {
            arch: host_arch().into(),
            url: "http://example.com/x.tgz".into(),
            sha256: "a".repeat(64),
            member: "x".into(),
        }];
        assert!(pick(&list, "x").is_err(), "plain http is refused");
        let mut ok = list.clone();
        ok[0].url = "https://example.com/x.tgz".into();
        assert!(pick(&ok, "x").is_ok());
        ok[0].arch = "riscv-none".into();
        assert_eq!(pick(&ok, "x").unwrap_err().code, "railpack_unavailable");
    }

    #[test]
    fn planner_env_and_arguments() {
        // A fixed environment: nothing of the container's or the build's.
        assert_eq!(PLANNER_ENV.len(), 3);
        assert!(PLANNER_ENV.iter().all(|e| !e.contains("/workspace")));
        assert!(PREPARE_SCRIPT.contains("exec /usr/local/bin/railpack prepare"));
        assert!(PREPARE_SCRIPT.contains("/run/kubeify/railpack-env/"));
        assert!(!PREPARE_SCRIPT.contains("railpack-vars"));
        assert!(INSTALL_SCRIPT.contains("\n/usr/local/bin/railpack --version"));
        let names: Vec<String> = ["PATH", "RAILPACK_NODE_VERSION", "LD_PRELOAD", "API_TOKEN"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(
            env_args(&names),
            [
                "--env",
                "PATH=kubeify-build-variable",
                "--env",
                "RAILPACK_NODE_VERSION",
                "--env",
                "LD_PRELOAD=kubeify-build-variable",
                "--env",
                "API_TOKEN=kubeify-build-variable"
            ]
        );
    }

    #[test]
    fn config_files_leading_outside_are_refused() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        let app = root.join("app");
        std::fs::create_dir_all(&app).unwrap();
        let check = |cfg: &str| {
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", CONFIG_SCRIPT, "config"])
                .arg(&app)
                .arg(cfg)
                .arg("64")
                .arg(&root)
                .output()
                .unwrap();
            (
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            )
        };
        // None at all, or a small regular file: fine.
        assert_eq!(check("railpack.json").0, 0);
        std::fs::write(app.join("railpack.json"), "{}").unwrap();
        assert_eq!(check("railpack.json").0, 0);
        // A link inside the checkout is fine too.
        std::fs::write(root.join("shared.json"), "{}").unwrap();
        symlink(root.join("shared.json"), app.join("inside.json")).unwrap();
        assert_eq!(check("inside.json").0, 0);
        // Out of the checkout, a device, a directory, too large, nowhere.
        symlink("/dev/zero", app.join("zero.json")).unwrap();
        let (code, why) = check("zero.json");
        assert_eq!(code, 3);
        assert!(why.contains("outside the repository"), "{why}");
        symlink(dir.path(), app.join("up.json")).unwrap();
        assert_eq!(check("up.json").0, 3);
        std::fs::create_dir(app.join("dir.json")).unwrap();
        assert!(check("dir.json").1.contains("not a regular file"));
        std::fs::write(app.join("big.json"), "x".repeat(65)).unwrap();
        assert!(check("big.json").1.contains("larger than 64 bytes"));
        symlink(root.join("missing"), app.join("dangling.json")).unwrap();
        assert!(check("dangling.json").1.contains("leads nowhere"));
    }

    #[test]
    fn outputs_over_the_cap_are_too_large() {
        let big = "x".repeat(core_rp::MAX_OUTPUT_BYTES + 1);
        assert_eq!(Output::of(0, big), Output::TooLarge);
        assert_eq!(Output::of(1, String::new()), Output::Missing);
        assert_eq!(Output::of(0, "{}".into()), Output::Data(b"{}".to_vec()));
        let e = plan_too_large();
        assert_eq!(e.code, "railpack_plan_too_large");
        assert!(e.message.starts_with("Railpack's plan is too large"));
        assert_eq!(parse_plan(b"{").unwrap_err().code, "railpack_failed");
    }

    #[test]
    fn plan_images_follow_the_sent_pins() {
        let pins: std::collections::HashMap<String, String> = core_rp::IMAGE_PINS
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect();
        let mut plan = serde_json::json!({"steps": [{"inputs": [{"image": core_rp::IMAGE_PINS[0].0}]},
            {"commands": [{"image": "composer:latest"}]}], "deploy": {"base": {"image": "x@sha256:abc"}}});
        assert_eq!(rewrite_images(&mut plan, &pins), ["composer:latest"]);
        assert_eq!(
            plan["steps"][0]["inputs"][0]["image"],
            core_rp::IMAGE_PINS[0].1
        );
    }

    #[tokio::test]
    async fn archives_are_verified_and_cached() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("tool.tar.gz");
        std::fs::write(&src, b"archive bytes").unwrap();
        let good = pb::ToolDownload {
            arch: host_arch().into(),
            url: format!("file://{}", src.display()),
            sha256: sha_hex(b"archive bytes"),
            member: "tool".into(),
        };
        let never = CancellationToken::new();
        let state = dir.path().join("state");
        let read = |p: std::path::PathBuf| std::fs::read(p).unwrap();
        assert_eq!(
            read(archive(&state, &good, "tool", &never).await.unwrap()),
            b"archive bytes"
        );
        // Cached: served even when the source is gone.
        std::fs::remove_file(&src).unwrap();
        assert_eq!(
            read(archive(&state, &good, "tool", &never).await.unwrap()),
            b"archive bytes"
        );
        // A tampered cache entry is dropped and fetched again (fails here).
        std::fs::write(
            state.join("tools").join(format!("{}.tar.gz", good.sha256)),
            b"evil",
        )
        .unwrap();
        assert!(archive(&state, &good, "tool", &never).await.is_err());
        // A checksum mismatch is refused.
        std::fs::write(&src, b"other bytes").unwrap();
        let e = archive(&state, &good, "tool", &never).await.unwrap_err();
        assert_eq!(e.code, "railpack_checksum_mismatch");
        // No temporary files are left behind.
        let left: Vec<_> = std::fs::read_dir(state.join("tools"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Streaming a file into an exec hashes what was copied.
    #[tokio::test]
    async fn copies_are_hashed() {
        let data = vec![7_u8; 200 * 1024 + 3];
        let mut out = Vec::new();
        let sha = super::super::copy_hashed(&mut data.as_slice(), &mut out)
            .await
            .unwrap();
        assert_eq!(out, data);
        assert_eq!(sha, sha_hex(&data));
    }
}
