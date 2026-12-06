//! Railpack builds and source detection (see
//! `kubeify_core::deploy::railpack`).
//!
//! ```text
//!  agent state dir  tools/<sha256>.tar.gz   pinned archives, checked on every use
//!  build container  /usr/local/bin/railpack the CLI (from the archive)
//!                   /tmp/railpack/mise/     the mise binary it shells out to
//!                   /run/kubeify/railpack-vars/<NAME>  build variable values (tmpfs)
//!                   /tmp/kubeify-railpack/<n>/         plan and info of image n
//! ```
//!
//! `railpack prepare` reads the checkout (no repository code runs: mise runs
//! in safe mode) and receives build variables by name, their values in its
//! process environment only. The build itself runs through the pinned
//! BuildKit frontend with every variable as a BuildKit secret.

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

fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Reads at most [`MAX_ARCHIVE`] bytes.
fn read_capped(from: impl std::io::Read) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut out = Vec::new();
    from.take(MAX_ARCHIVE + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("download interrupted: {e}"))?;
    if out.len() as u64 > MAX_ARCHIVE {
        return Err("the download is larger than any tool archive".into());
    }
    Ok(out)
}

/// A pinned archive: from the agent's cache when its checksum still
/// matches, else downloaded, checked and cached.
async fn archive(
    state_dir: &Path,
    d: &pb::ToolDownload,
    what: &str,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, RuntimeError> {
    let dir = state_dir.join("tools");
    let path = dir.join(format!("{}.tar.gz", d.sha256));
    if let Ok(data) = tokio::fs::read(&path).await {
        if sha_hex(&data) == d.sha256 {
            return Ok(data);
        }
        let _ = tokio::fs::remove_file(&path).await;
    }
    let url = d.url.clone();
    let work = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        if let Some(p) = url.strip_prefix("file://") {
            let f = std::fs::File::open(p).map_err(|e| format!("cannot open {p}: {e}"))?;
            return read_capped(f);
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
        read_capped(resp.into_body().into_reader())
    });
    let data = tokio::select! {
        r = work => r.map_err(|e| RuntimeError::new("railpack_unavailable", e.to_string()))?,
        () = cancel.cancelled() => return Err(super::cancelled()),
    }
    .map_err(|m| RuntimeError::new("railpack_unavailable", format!("{what}: {m}")))?;
    let got = sha_hex(&data);
    if got != d.sha256 {
        return Err(RuntimeError::new(
            "railpack_checksum_mismatch",
            format!(
                "the {what} archive from {} has SHA-256 {got}, not the pinned {}; it was not used",
                d.url, d.sha256
            ),
        ));
    }
    if tokio::fs::create_dir_all(&dir).await.is_ok() {
        let tmp = dir.join(format!("{}.tmp-{}", d.sha256, std::process::id()));
        if tokio::fs::write(&tmp, &data).await.is_ok() {
            let _ = tokio::fs::rename(&tmp, &path).await;
        }
    }
    Ok(data)
}

/// Writes `data` to `path` in the build container (through exec stdin).
async fn put_file(
    docker: &Docker,
    ws: &Workspace,
    path: &str,
    data: Vec<u8>,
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
railpack --version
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
    let rp_data = archive(state_dir, rp, "Railpack", cancel).await?;
    let mise_data = archive(state_dir, mise, "mise", cancel).await?;
    put_file(
        docker,
        ws,
        "/opt/kubeify-railpack/railpack.tar.gz",
        rp_data,
        cancel,
    )
    .await?;
    put_file(
        docker,
        ws,
        "/opt/kubeify-railpack/mise.tar.gz",
        mise_data,
        cancel,
    )
    .await?;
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
            "[railpack] {} (checked against its pinned SHA-256)",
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
}

const PREPARE_SCRIPT: &str = r#"set -eu
out=$1; ctx=$2; shift 2
rm -rf "$out"; mkdir -p "$out"
for f in /run/kubeify/railpack-vars/*; do
  [ -f "$f" ] || continue
  export "${f##*/}=$(cat "$f")"
done
exec railpack prepare "$ctx" --plan-out "$out/railpack-plan.json" --info-out "$out/railpack-info.json" "$@"
"#;

/// Writes build variable values to the tmpfs (one file per name).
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
        ],
        cancel,
        &Scrubber::default(),
    )
    .await;
    let files: Vec<(String, Vec<u8>)> = vars
        .iter()
        .map(|(k, v)| (format!("{VARS_SUBDIR}/{k}"), v.clone().into_bytes()))
        .collect();
    write_secrets(docker, ws, &files, cancel).await
}

/// The path of a build variable's value (a BuildKit secret source).
pub(super) fn var_path(name: &str) -> String {
    format!("{}/{VARS_SUBDIR}/{name}", super::SECRETS_DIR)
}

/// Reads a file of at most [`core_rp::MAX_OUTPUT_BYTES`] (empty when
/// missing or too large).
async fn read_small(
    docker: &Docker,
    ws: &Workspace,
    path: &str,
    cancel: &CancellationToken,
    scrub: &Scrubber,
) -> Vec<u8> {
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
        Ok(Ran {
            code: 0, stdout, ..
        }) if stdout.len() <= core_rp::MAX_OUTPUT_BYTES => stdout.into_bytes(),
        _ => Vec::new(),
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
    let mut args: Vec<String> = vec![
        "/bin/sh".into(),
        "-c".into(),
        PREPARE_SCRIPT.into(),
        "prepare".into(),
        out.to_owned(),
        ctx.to_owned(),
    ];
    for n in names {
        args.extend(["--env".into(), n.clone()]);
    }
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
            vec!["NO_COLOR=1".into()],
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
                "[railpack] a transient failure; trying again",
            );
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        return Ok(Prepared {
            exit_code: r.code,
            info: read_small(
                docker,
                ws,
                &format!("{out}/railpack-info.json"),
                cancel,
                scrub,
            )
            .await,
            plan: if r.code == 0 {
                read_small(
                    docker,
                    ws,
                    &format!("{out}/railpack-plan.json"),
                    cancel,
                    scrub,
                )
                .await
            } else {
                Vec::new()
            },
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
    let mut v: serde_json::Value = serde_json::from_slice(plan).map_err(|e| {
        RuntimeError::new(
            "railpack_failed",
            format!("Railpack wrote a plan Kubeify cannot read: {e}"),
        )
    })?;
    let left = rewrite_images(&mut v, pins);
    let text = serde_json::to_vec_pretty(&v)
        .map_err(|e| RuntimeError::new("railpack_failed", e.to_string()))?;
    put_file(
        docker,
        ws,
        &format!("{out}/railpack-plan.json"),
        text,
        cancel,
    )
    .await?;
    Ok(left)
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
        assert_eq!(
            archive(&state, &good, "tool", &never).await.unwrap(),
            b"archive bytes"
        );
        // Cached: served even when the source is gone.
        std::fs::remove_file(&src).unwrap();
        assert_eq!(
            archive(&state, &good, "tool", &never).await.unwrap(),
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
    }
}
