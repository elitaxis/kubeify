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
