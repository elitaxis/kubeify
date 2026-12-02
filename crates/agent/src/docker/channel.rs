//! Interactive terminals (`OpenChannel`): a PTY in a managed container
//! (`docker exec` with a TTY) or a login shell on the host.
//!
//! Input arrives as `ChannelInput` frames (bytes, resize, close); output
//! leaves as `LogChunk` frames on stdout, binary-safe. The channel closes
//! when the process exits, after `idle_timeout_seconds` without input, on
//! cancellation, or when the control stream ends. Output is throttled to
//! `max_output_rate` bytes per second (reading the PTY pauses, so the
//! process blocks instead of flooding the control stream).

use std::time::{Duration, Instant};

use bollard::Docker;
use bollard::models::ExecConfig;
use futures::StreamExt;
use kubeify_core::deploy::naming;
use kubeify_proto::agent::v1 as pb;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::RuntimeError;

/// Default output rate limit (bytes per second).
pub const DEFAULT_RATE: u32 = 1024 * 1024;
/// Largest output frame.
pub const MAX_CHUNK: usize = 32 * 1024;

/// Where terminal output goes.
pub trait ChannelOut: Send + Sync {
    /// Raw output bytes.
    fn output(&self, data: &[u8]);
}

/// Paces output to a byte rate.
#[derive(Debug)]
struct Pacer {
    rate: f64,
    window_start: Instant,
    sent: f64,
}

impl Pacer {
    fn new(rate: u32) -> Self {
        Self {
            rate: f64::from(if rate == 0 { DEFAULT_RATE } else { rate }),
            window_start: Instant::now(),
            sent: 0.0,
        }
    }

    /// How long to wait before sending `n` more bytes.
    fn delay(&mut self, n: usize) -> Duration {
        let elapsed = self.window_start.elapsed().as_secs_f64();
        if elapsed > 1.0 {
            self.window_start = Instant::now();
            self.sent = 0.0;
        }
        #[allow(clippy::cast_precision_loss)]
        {
            self.sent += n as f64;
        }
        let allowed = self.rate * self.window_start.elapsed().as_secs_f64().max(0.0);
        if self.sent > self.rate && self.sent > allowed {
            Duration::from_secs_f64(((self.sent - allowed) / self.rate).min(1.0))
        } else {
            Duration::ZERO
        }
    }
}

fn closed(exit_code: i64, reason: &str) -> pb::ChannelClosed {
    pb::ChannelClosed {
        exit_code,
        reason: reason.to_owned(),
    }
}

fn idle_after(open: &pb::OpenChannel) -> Option<Duration> {
    (open.idle_timeout_seconds > 0)
        .then(|| Duration::from_secs(u64::from(open.idle_timeout_seconds)))
}

/// Runs a channel until it closes.
pub async fn run(
    docker: Option<Docker>,
    open: pb::OpenChannel,
    input: mpsc::Receiver<pb::ChannelInput>,
    out: &dyn ChannelOut,
    cancel: &CancellationToken,
) -> Result<pb::ChannelClosed, RuntimeError> {
    match pb::open_channel::Kind::try_from(open.kind) {
        Ok(pb::open_channel::Kind::Exec) => {
            let docker = docker.ok_or_else(|| {
                RuntimeError::new(
                    "docker_unavailable",
                    "Docker is not available on this agent",
                )
            })?;
            exec(&docker, open, input, out, cancel).await
        }
        Ok(pb::open_channel::Kind::HostShell) => host_shell(open, input, out, cancel).await,
        _ => Err(RuntimeError::new(
            "invalid_command",
            "unknown terminal kind",
        )),
    }
}

/// The default command: bash when the image has it, else sh.
fn default_shell() -> Vec<String> {
    vec![
        "/bin/sh".into(),
        "-c".into(),
        "if command -v bash >/dev/null 2>&1; then exec bash -l; else exec sh -l; fi".into(),
    ]
}

/// Checks that `container` is a running managed container of `resource`.
pub async fn check_container(
    docker: &Docker,
    container: &str,
    resource: &str,
) -> Result<(), RuntimeError> {
    let c = docker
        .inspect_container(
            container,
            None::<bollard::query_parameters::InspectContainerOptions>,
        )
        .await
        .map_err(|_| {
            RuntimeError::new("container_not_found", format!("no container {container}"))
        })?;
    let labels = c.config.and_then(|c| c.labels).unwrap_or_default();
    if labels.get(naming::LABEL_MANAGED).map(String::as_str) != Some("true")
        || labels.get(naming::LABEL_RESOURCE).map(String::as_str) != Some(resource)
    {
        return Err(RuntimeError::new(
            "container_not_managed",
            format!("{container} is not a container of this resource"),
        ));
    }
    if c.state.and_then(|s| s.running) != Some(true) {
        return Err(RuntimeError::new(
            "container_not_running",
            format!("{container} is not running"),
        ));
    }
    Ok(())
}

async fn exec(
    docker: &Docker,
    open: pb::OpenChannel,
    mut input: mpsc::Receiver<pb::ChannelInput>,
    out: &dyn ChannelOut,
    cancel: &CancellationToken,
) -> Result<pb::ChannelClosed, RuntimeError> {
    check_container(docker, &open.container, &open.resource_id).await?;
    let cmd = if open.command.is_empty() {
        default_shell()
    } else {
        open.command.clone()
    };
    let created = docker
        .create_exec(
            &open.container,
            ExecConfig {
                cmd: Some(cmd),
                attach_stdin: Some(true),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                tty: Some(true),
                env: Some(vec!["TERM=xterm-256color".into()]),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| RuntimeError::docker("exec_failed", "exec", &e))?;
    let started = docker
        .start_exec(
            &created.id,
            Some(bollard::exec::StartExecOptions {
                detach: false,
                tty: true,
                output_capacity: None,
            }),
        )
        .await
        .map_err(|e| RuntimeError::docker("exec_failed", "exec", &e))?;
    let bollard::exec::StartExecResults::Attached {
        mut output,
        input: mut stdin,
    } = started
    else {
        return Err(RuntimeError::new("exec_failed", "exec did not attach"));
    };
    let resize = |cols: u32, rows: u32| {
        let id = created.id.clone();
        let docker = docker.clone();
        async move {
            if cols > 0 && rows > 0 {
                let _ = docker
                    .resize_exec(
                        &id,
                        bollard::query_parameters::ResizeExecOptions {
                            h: i32::try_from(rows).unwrap_or(24),
                            w: i32::try_from(cols).unwrap_or(80),
                        },
                    )
                    .await;
            }
        }
    };
    resize(open.cols, open.rows).await;
    let idle = idle_after(&open);
    let mut last_input = Instant::now();
    let mut pacer = Pacer::new(open.max_output_rate);
    let reason = loop {
        let idle_wait = async {
            match idle {
                Some(d) => tokio::time::sleep_until((last_input + d).into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = cancel.cancelled() => break "cancelled",
            () = idle_wait => break "idle timeout",
            chunk = output.next() => match chunk {
                Some(Ok(o)) => {
                    let bytes = o.into_bytes();
                    for part in bytes.chunks(MAX_CHUNK) {
                        out.output(part);
                        let wait = pacer.delay(part.len());
                        if !wait.is_zero() {
                            tokio::time::sleep(wait).await;
                        }
                    }
                }
                Some(Err(_)) | None => break "exited",
            },
            msg = input.recv() => match msg {
                Some(i) => {
                    last_input = Instant::now();
                    if i.cols > 0 && i.rows > 0 {
                        resize(i.cols, i.rows).await;
                    }
                    if !i.data.is_empty() && stdin.write_all(&i.data).await.is_err() {
                        break "exited";
                    }
                    let _ = stdin.flush().await;
                    if i.close {
                        break "closed by the client";
                    }
                }
                None => break "closed by the client",
            },
        }
    };
    // Ending the session: closing stdin ends shells; anything still running
    // in the exec is not killed by Docker, so send an exit sequence first.
    let _ = stdin.write_all(b"\x03\x04exit\n").await;
    let _ = stdin.shutdown().await;
    drop(stdin);
    drop(output);
    let code = match docker.inspect_exec(&created.id).await {
        Ok(i) if i.running == Some(false) => i.exit_code.unwrap_or(-1),
        _ => -1,
    };
    Ok(closed(code, reason))
}

/// A login shell on the host in a new PTY.
#[allow(clippy::too_many_lines)]
async fn host_shell(
    open: pb::OpenChannel,
    mut input: mpsc::Receiver<pb::ChannelInput>,
    out: &dyn ChannelOut,
    cancel: &CancellationToken,
) -> Result<pb::ChannelClosed, RuntimeError> {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use tokio::io::AsyncReadExt;

    let io = |what: &str, e: std::io::Error| {
        RuntimeError::new("terminal_failed", format!("{what}: {e}"))
    };
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .map_err(|e| io("opening a PTY", e.into()))?;
    grantpt(&master).map_err(|e| io("grantpt", e.into()))?;
    unlockpt(&master).map_err(|e| io("unlockpt", e.into()))?;
    let name = ptsname(&master, Vec::new()).map_err(|e| io("ptsname", e.into()))?;
    let set_size = |fd: &std::os::fd::OwnedFd, cols: u32, rows: u32| {
        if cols > 0 && rows > 0 {
            let _ = rustix::termios::tcsetwinsize(
                fd,
                rustix::termios::Winsize {
                    ws_row: u16::try_from(rows).unwrap_or(24),
                    ws_col: u16::try_from(cols).unwrap_or(80),
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                },
            );
        }
    };
    set_size(
        &master,
        if open.cols > 0 { open.cols } else { 80 },
        if open.rows > 0 { open.rows } else { 24 },
    );
    let slave = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io("opening the PTY", e.into()))?;
    let stdio = |fd: &std::os::fd::OwnedFd| -> Result<std::process::Stdio, RuntimeError> {
        fd.try_clone()
            .map(std::process::Stdio::from)
            .map_err(|e| io("PTY", e))
    };
    let shell = if std::path::Path::new("/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    // `setsid --ctty` makes the PTY the shell's controlling terminal (job
    // control, signals on hang-up) without unsafe code in the agent.
    let (program, args): (&str, Vec<&str>) = if std::path::Path::new("/usr/bin/setsid").exists()
        || std::path::Path::new("/bin/setsid").exists()
    {
        ("setsid", vec!["--ctty", shell, "-l"])
    } else {
        (shell, vec!["-l"])
    };
    let mut child = tokio::process::Command::new(program)
        .args(&args)
        .env_clear()
        .env("TERM", "xterm-256color")
        .env(
            "HOME",
            std::env::var("HOME").unwrap_or_else(|_| "/root".into()),
        )
        .env("SHELL", shell)
        .env("LANG", "C.UTF-8")
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .current_dir("/")
        .stdin(stdio(&slave)?)
        .stdout(stdio(&slave)?)
        .stderr(stdio(&slave)?)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| io("starting the shell", e))?;
    drop(slave);
    // Blocking reads/writes on the PTY master run on tokio's blocking pool
    // (two handles: a pending read must not hold up writes).
    let to_file = |fd: &std::os::fd::OwnedFd| -> Result<tokio::fs::File, RuntimeError> {
        fd.try_clone()
            .map(|fd| tokio::fs::File::from_std(std::fs::File::from(fd)))
            .map_err(|e| io("PTY", e))
    };
    let mut reader = to_file(&master)?;
    let mut writer = to_file(&master)?;
    let idle = idle_after(&open);
    let mut last_input = Instant::now();
    let mut pacer = Pacer::new(open.max_output_rate);
    let mut buf = vec![0_u8; MAX_CHUNK];
    let mut exited: Option<std::process::ExitStatus> = None;
    let reason = loop {
        let idle_wait = async {
            match idle {
                Some(d) => tokio::time::sleep_until((last_input + d).into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = cancel.cancelled() => break "cancelled",
            () = idle_wait => break "idle timeout",
            r = reader.read(&mut buf) => match r {
                Ok(0) | Err(_) => break "exited",
                Ok(n) => {
                    out.output(&buf[..n]);
                    let wait = pacer.delay(n);
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
            },
            msg = input.recv() => match msg {
                Some(i) => {
                    last_input = Instant::now();
                    set_size(&master, i.cols, i.rows);
                    if !i.data.is_empty()
                        && (writer.write_all(&i.data).await.is_err() || writer.flush().await.is_err())
                    {
                        break "exited";
                    }
                    if i.close {
                        break "closed by the client";
                    }
                }
                None => break "closed by the client",
            },
            status = child.wait(), if exited.is_none() => {
                // Keep reading until the PTY reports EOF/EIO (output still
                // buffered in it), then stop.
                exited = status.ok();
            }
        }
    };
    if let Some(status) = exited
        && reason == "exited"
    {
        return Ok(closed(status.code().map_or(-1, i64::from), "exited"));
    }
    let _ = child.start_kill();
    let code = match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(Ok(s)) => s.code().map_or(-1, i64::from),
        _ => -1,
    };
    Ok(closed(code, reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_waits_beyond_the_rate() {
        let mut p = Pacer::new(1000);
        assert!(p.delay(500).is_zero());
        assert!(!p.delay(5000).is_zero());
    }

    struct Collect(std::sync::Mutex<Vec<u8>>);
    impl ChannelOut for Collect {
        fn output(&self, data: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(data);
        }
    }

    #[tokio::test]
    async fn host_shell_runs_commands_and_exits() {
        if !std::path::Path::new("/dev/ptmx").exists() {
            return;
        }
        let (tx, rx) = mpsc::channel(8);
        let out = Collect(std::sync::Mutex::new(Vec::new()));
        let open = pb::OpenChannel {
            kind: pb::open_channel::Kind::HostShell.into(),
            cols: 100,
            rows: 30,
            idle_timeout_seconds: 20,
            ..Default::default()
        };
        tx.send(pb::ChannelInput {
            data: b"stty size; echo kubeify-$((40+2)); exit 3\n".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let r = tokio::time::timeout(Duration::from_secs(20), run(None, open, rx, &out, &cancel))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&out.0.lock().unwrap()).to_string();
        assert!(text.contains("kubeify-42"), "{text}");
        assert!(text.contains("30 100"), "{text}");
        assert_eq!(r.exit_code, 3, "{text}");
        drop(tx);
    }
}
