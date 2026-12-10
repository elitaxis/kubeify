//! The host the maintenance commands act on: processes and files, behind a
//! trait so tests drive fake package managers.

use std::path::{Path, PathBuf};
use std::time::Duration;

/// Output of a finished process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// Exit status (`None`: killed by a signal).
    pub code: Option<i32>,
    /// Standard output (lossy UTF-8).
    pub stdout: String,
    /// Standard error (lossy UTF-8).
    pub stderr: String,
}

impl Output {
    /// Exited with status 0.
    #[must_use]
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// The last lines of stderr (or stdout), for error messages.
    #[must_use]
    pub fn tail(&self) -> String {
        let text = if self.stderr.trim().is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let start = lines.len().saturating_sub(6);
        lines[start..].join("\n")
    }
}

/// A process to run.
#[derive(Debug, Clone, Default)]
pub struct Cmd {
    /// Program and arguments (never through a shell).
    pub argv: Vec<String>,
    /// Extra environment.
    pub env: Vec<(String, String)>,
    /// Working directory.
    pub cwd: Option<PathBuf>,
    /// Kill it after this long.
    pub timeout: Duration,
}

impl Cmd {
    /// `argv` with a 10-minute timeout.
    #[must_use]
    pub fn new<S: AsRef<str>>(argv: &[S]) -> Self {
        Self {
            argv: argv.iter().map(|s| s.as_ref().to_owned()).collect(),
            env: Vec::new(),
            cwd: None,
            timeout: Duration::from_secs(600),
        }
    }

    /// Adds environment variables.
    #[must_use]
    pub fn env(mut self, vars: &[(&str, &str)]) -> Self {
        self.env
            .extend(vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
        self
    }

    /// Sets the working directory.
    #[must_use]
    pub fn cwd(mut self, dir: &Path) -> Self {
        self.cwd = Some(dir.to_path_buf());
        self
    }

    /// Sets the timeout.
    #[must_use]
    pub fn timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// The command line, for logs.
    #[must_use]
    pub fn display(&self) -> String {
        self.argv.join(" ")
    }
}

/// The package manager's lock, taken by the agent before its first package
/// write and held until the apply (and its rollback) ended; released when
/// dropped.
pub struct PkgLock {
    /// apt: the agent holds `/var/lib/dpkg/lock-frontend` itself, so its
    /// apt commands run with apt's own locking off (they would wait for the
    /// agent otherwise); dpkg is still told the frontend lock is held. dnf:
    /// rpm's lock cannot be held across dnf (dnf takes it itself), so it was
    /// only seen free right before the write.
    pub held: bool,
    _guard: Box<dyn Send + Sync>,
}

impl PkgLock {
    /// A lock kept alive by `guard`.
    #[must_use]
    pub fn new(held: bool, guard: impl Send + Sync + 'static) -> Self {
        Self {
            held,
            _guard: Box::new(guard),
        }
    }
}

impl std::fmt::Debug for PkgLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkgLock").field("held", &self.held).finish()
    }
}

/// apt's frontend lock (every apt and dpkg frontend takes it first).
const DPKG_FRONTEND_LOCK: &str = "/var/lib/dpkg/lock-frontend";
/// dpkg's own lock (taken by dpkg while it runs).
const DPKG_LOCK: &str = "/var/lib/dpkg/lock";
/// rpm's transaction lock (newer layouts first).
const RPM_LOCKS: [&str; 2] = ["/usr/lib/sysimage/rpm/.rpm.lock", "/var/lib/rpm/.rpm.lock"];

/// Tries an exclusive `fcntl` lock (the kind dpkg and rpm use) on `file`:
/// `Ok(false)` when another process holds it.
fn try_fcntl_lock(file: &std::fs::File) -> std::io::Result<bool> {
    use rustix::fs::{FlockOperation, fcntl_lock};
    match fcntl_lock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::ACCESS => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Whether nobody holds the lock of `path` now (a missing file: free).
/// Taken and released at once; the probe's descriptor is closed.
fn lock_is_free(path: &Path) -> std::io::Result<bool> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    let free = try_fcntl_lock(&file)?;
    if free {
        let _ = rustix::fs::fcntl_lock(&file, rustix::fs::FlockOperation::NonBlockingUnlock);
    }
    Ok(free)
}

/// How often a busy package-manager lock is tried again.
const LOCK_RETRY: Duration = Duration::from_millis(500);

/// Processes and files of the host.
#[async_trait::async_trait]
pub trait Host: Send + Sync + std::fmt::Debug {
    /// Runs a process to completion (an error: it could not start or timed
    /// out).
    async fn run(&self, cmd: &Cmd) -> Result<Output, String>;
    /// Reads a file (`None`: missing or unreadable).
    fn read(&self, path: &Path) -> Option<String>;
    /// Whether a path exists.
    fn exists(&self, path: &Path) -> bool;
    /// File names in a directory.
    fn list(&self, dir: &Path) -> Vec<String>;
    /// Reboots the machine (`systemctl reboot`).
    async fn reboot(&self) -> Result<(), String>;
    /// Takes the package manager's lock (`apt`: dpkg's frontend lock;
    /// otherwise rpm's, seen free), waiting at most `wait`. `Ok(None)`:
    /// another process still holds it.
    async fn lock_packages(&self, apt: bool, wait: Duration) -> Result<Option<PkgLock>, String>;
    /// A fault injected into health checks (simulated hosts in tests only;
    /// the real host never has one).
    fn injected_health_fault(&self) -> Option<String> {
        None
    }
}

/// The real host.
#[derive(Debug, Clone, Default)]
pub struct SystemHost;

#[async_trait::async_trait]
impl Host for SystemHost {
    async fn run(&self, cmd: &Cmd) -> Result<Output, String> {
        let Some((program, args)) = cmd.argv.split_first() else {
            return Err("empty command".into());
        };
        let mut c = tokio::process::Command::new(program);
        c.args(args)
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        for (k, v) in &cmd.env {
            c.env(k, v);
        }
        if let Some(d) = &cmd.cwd {
            c.current_dir(d);
        }
        let out = tokio::time::timeout(cmd.timeout, c.output())
            .await
            .map_err(|_| format!("{} did not finish in {:?}", cmd.display(), cmd.timeout))?
            .map_err(|e| format!("cannot run {program}: {e}"))?;
        Ok(Output {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn read(&self, path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn list(&self, dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn lock_packages(&self, apt: bool, wait: Duration) -> Result<Option<PkgLock>, String> {
        let until = tokio::time::Instant::now() + wait;
        if apt {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(DPKG_FRONTEND_LOCK)
                .map_err(|e| format!("cannot open {DPKG_FRONTEND_LOCK}: {e}"))?;
            loop {
                // The frontend lock first (every frontend takes it before
                // dpkg's), then dpkg's own lock must be free too (a dpkg run
                // started before frontends existed).
                if try_fcntl_lock(&file).map_err(|e| format!("{DPKG_FRONTEND_LOCK}: {e}"))? {
                    if lock_is_free(Path::new(DPKG_LOCK))
                        .map_err(|e| format!("{DPKG_LOCK}: {e}"))?
                    {
                        return Ok(Some(PkgLock::new(true, file)));
                    }
                    let _ = rustix::fs::fcntl_lock(
                        &file,
                        rustix::fs::FlockOperation::NonBlockingUnlock,
                    );
                }
                if tokio::time::Instant::now() + LOCK_RETRY > until {
                    return Ok(None);
                }
                tokio::time::sleep(LOCK_RETRY).await;
            }
        }
        loop {
            let mut free = true;
            for p in RPM_LOCKS {
                free &= lock_is_free(Path::new(p)).map_err(|e| format!("{p}: {e}"))?;
            }
            if free {
                return Ok(Some(PkgLock::new(false, ())));
            }
            if tokio::time::Instant::now() + LOCK_RETRY > until {
                return Ok(None);
            }
            tokio::time::sleep(LOCK_RETRY).await;
        }
    }

    async fn reboot(&self) -> Result<(), String> {
        let out = self
            .run(&Cmd::new(&["systemctl", "reboot"]).timeout(Duration::from_secs(60)))
            .await?;
        if out.success() {
            Ok(())
        } else {
            Err(format!("systemctl reboot failed: {}", out.tail()))
        }
    }
}
