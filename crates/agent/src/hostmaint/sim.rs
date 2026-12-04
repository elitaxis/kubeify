//! A simulated host for tests: fake apt/dnf over a package database kept
//! in memory (and, for integration tests, in a JSON file both the agent and
//! the test read). Nothing on the real machine changes.
//!
//! Compiled for unit tests and with the `hostmaint-sim` feature only (the
//! server's integration tests enable it); an agent built that way uses it
//! when `<state dir>/hostmaint/simulate.json` exists. Release builds have
//! no way to select it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::host::{Cmd, Host, Output};

/// The simulated package database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimState {
    /// `apt` or `dnf`.
    pub manager: String,
    /// name → installed version.
    pub installed: BTreeMap<String, String>,
    /// name → (candidate, suite or repository; `security` marks dnf
    /// security advisories).
    pub candidates: BTreeMap<String, (String, String)>,
    /// Versions the repository serves (name → versions).
    pub repo: BTreeMap<String, BTreeSet<String>>,
    /// Files (path → contents).
    pub files: BTreeMap<PathBuf, String>,
    /// Commands run.
    pub calls: Vec<String>,
    /// Installing this package to its candidate fails half-way.
    pub fail_install: Option<String>,
    /// Reboots performed.
    pub reboots: u32,
    /// Current boot ID.
    pub boot_id: String,
    /// Health checks fail with this message (the agent "does not answer").
    #[serde(default)]
    pub fail_health: Option<String>,
}

/// A simulated host.
#[derive(Debug, Clone)]
pub struct SimHost {
    state: Arc<Mutex<SimState>>,
    file: Option<PathBuf>,
}

fn out(code: i32, stdout: String, stderr: &str) -> Output {
    Output {
        code: Some(code),
        stdout,
        stderr: stderr.to_owned(),
    }
}

impl SimHost {
    fn new(mut s: SimState, file: Option<PathBuf>) -> Self {
        if s.boot_id.is_empty() {
            s.boot_id = uuid::Uuid::now_v7().to_string();
        }
        let tools: &[&str] = if s.manager == "dnf" {
            &["/usr/bin/dnf"]
        } else {
            &["/usr/bin/apt-get", "/usr/bin/dpkg-query"]
        };
        for t in tools {
            s.files.insert(PathBuf::from(t), String::new());
        }
        Self {
            state: Arc::new(Mutex::new(s)),
            file,
        }
    }

    /// An apt host.
    #[must_use]
    pub fn apt() -> Self {
        Self::new(
            SimState {
                manager: "apt".into(),
                ..SimState::default()
            },
            None,
        )
    }

    /// A dnf host.
    #[must_use]
    pub fn dnf() -> Self {
        Self::new(
            SimState {
                manager: "dnf".into(),
                ..SimState::default()
            },
            None,
        )
    }

    /// The host described by a state file (kept in sync with it).
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let s: SimState = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let host = Self::new(s, Some(path.to_path_buf()));
        host.save();
        Ok(host)
    }

    /// Adds a package (installed version, optional candidate and suite).
    #[must_use]
    pub fn with(self, name: &str, installed: &str, candidate: Option<(&str, &str)>) -> Self {
        self.edit(|f| {
            f.installed.insert(name.into(), installed.into());
            f.repo
                .entry(name.into())
                .or_default()
                .insert(installed.into());
            if let Some((c, suite)) = candidate {
                f.candidates.insert(name.into(), (c.into(), suite.into()));
                f.repo.entry(name.into()).or_default().insert(c.into());
            }
        });
        self
    }

    /// Changes the state.
    pub fn edit(&self, f: impl FnOnce(&mut SimState)) {
        if let Ok(mut s) = self.state.lock() {
            f(&mut s);
        }
        self.save();
    }

    /// A copy of the state.
    #[must_use]
    pub fn snapshot(&self) -> SimState {
        self.load();
        self.state.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Commands run so far.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.snapshot().calls
    }

    /// Installed version of `name`.
    #[must_use]
    pub fn version(&self, name: &str) -> String {
        self.snapshot()
            .installed
            .get(name)
            .cloned()
            .unwrap_or_default()
    }

    fn load(&self) {
        let Some(path) = &self.file else {
            return;
        };
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(s) = serde_json::from_str::<SimState>(&text)
            && let Ok(mut cur) = self.state.lock()
        {
            *cur = s;
        }
    }

    fn save(&self) {
        let Some(path) = &self.file else {
            return;
        };
        if let Ok(s) = self.state.lock()
            && let Ok(json) = serde_json::to_vec_pretty(&*s)
        {
            let tmp = path.with_extension("tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn run_sync(f: &mut SimState, cmd: &Cmd) -> Output {
        let line = cmd.argv.join(" ");
        f.calls.push(line.clone());
        let argv: Vec<&str> = cmd.argv.iter().map(String::as_str).collect();
        if argv.contains(&"dist-upgrade") || argv.contains(&"full-upgrade") {
            return out(99, String::new(), "refused: full upgrades are never run");
        }
        match argv.as_slice() {
            ["dpkg-query", _, _, "--", names @ ..] => {
                let mut s = String::new();
                for n in names {
                    if let Some(v) = f.installed.get(*n) {
                        s.push_str(&format!("{n}\t{v}\tii \n"));
                    }
                }
                out(0, s, "")
            }
            ["rpm", "-q", "--qf", _, "--", names @ ..] => {
                let mut s = String::new();
                for n in names {
                    match f.installed.get(*n) {
                        Some(v) => s.push_str(&format!("{n}\t0:{v}\n")),
                        None => s.push_str(&format!("package {n} is not installed\n")),
                    }
                }
                out(0, s, "")
            }
            ["apt", "list", "--upgradable"] => {
                let mut s = String::from("Listing...\n");
                for (n, (c, suite)) in &f.candidates {
                    let cur = f.installed.get(n).cloned().unwrap_or_default();
                    if cur != *c {
                        s.push_str(&format!("{n}/{suite} {c} amd64 [upgradable from: {cur}]\n"));
                    }
                }
                out(0, s, "")
            }
            ["dnf", "-q", "check-update"] => {
                let mut s = String::new();
                for (n, (c, repo)) in &f.candidates {
                    if f.installed.get(n) != Some(c) {
                        s.push_str(&format!("{n}.x86_64   {c}   {repo}\n"));
                    }
                }
                let code = if s.is_empty() { 0 } else { 100 };
                out(code, s, "")
            }
            ["dnf", "-q", "updateinfo", "list", "--security"] => {
                let mut s = String::new();
                for (n, (c, repo)) in &f.candidates {
                    if repo == "security" {
                        s.push_str(&format!("RLSA-2026:1 Important/Sec. {n}-{c}.x86_64\n"));
                    }
                }
                out(0, s, "")
            }
            [.., "update"] | ["dnf", "-q", "-y", "makecache"] => out(0, String::new(), ""),
            ["dnf", "-q", "needs-restarting", "-r"] => out(0, String::new(), ""),
            ["apt-get", "-q", "download", spec] => {
                let Some((n, v)) = spec.split_once('=') else {
                    return out(100, String::new(), "E: bad spec");
                };
                if !f.repo.get(n).is_some_and(|r| r.contains(v)) {
                    return out(
                        100,
                        String::new(),
                        "E: Can't find a source to download version",
                    );
                }
                let Some(dir) = cmd.cwd.clone() else {
                    return out(100, String::new(), "E: no directory");
                };
                f.files
                    .insert(dir.join(format!("{n}_{v}_amd64.deb")), v.into());
                out(0, String::new(), "")
            }
            ["dnf", "-q", "download", "--destdir", dir, spec] => {
                let found = f
                    .installed
                    .iter()
                    .find(|(n, v)| *spec == format!("{n}-{v}"))
                    .map(|(n, v)| (n.clone(), v.clone()));
                let Some((n, v)) = found else {
                    return out(1, String::new(), "No package available");
                };
                f.files
                    .insert(Path::new(dir).join(format!("{n}-{v}.x86_64.rpm")), v);
                out(0, String::new(), "")
            }
            _ if argv.first() == Some(&"apt-get") && argv.contains(&"install") => {
                Self::apt_install(f, &argv)
            }
            [
                "dnf",
                "-y",
                verb @ ("upgrade" | "install" | "downgrade"),
                specs @ ..,
            ] => Self::dnf_install(f, verb, specs),
            _ => out(127, String::new(), &format!("unexpected command: {line}")),
        }
    }

    fn apt_install(f: &mut SimState, argv: &[&str]) -> Output {
        let allow_down = argv.contains(&"--allow-downgrades");
        let specs: Vec<&str> = argv
            .iter()
            .skip_while(|a| **a != "install")
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .copied()
            .collect();
        for spec in specs {
            if spec.starts_with('/') {
                let Some(v) = f.files.get(Path::new(spec)).cloned() else {
                    return out(100, String::new(), "E: no such file");
                };
                let name = Path::new(spec)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let name = name.split('_').next().unwrap_or_default().to_owned();
                f.installed.insert(name, v);
                continue;
            }
            let (n, v) = match spec.split_once('=') {
                Some((n, v)) => (n.to_owned(), v.to_owned()),
                None => match f.candidates.get(spec) {
                    Some(c) => (spec.to_owned(), c.0.clone()),
                    None => return out(100, String::new(), "E: no candidate"),
                },
            };
            if f.fail_install.as_deref() == Some(n.as_str()) && !allow_down {
                // Half-done: the version changed, then a maintainer script failed.
                f.installed.insert(n, v);
                return out(
                    100,
                    String::new(),
                    "E: Sub-process /usr/bin/dpkg returned an error code (1)",
                );
            }
            let cur = f.installed.get(&n).cloned().unwrap_or_default();
            if kubeify_core::hostmaint::version::compare_deb(&v, &cur).is_lt() && !allow_down {
                return out(
                    100,
                    String::new(),
                    "E: Packages were downgraded and -y was used without --allow-downgrades.",
                );
            }
            if !f.repo.get(&n).is_some_and(|r| r.contains(&v)) {
                return out(100, String::new(), "E: Version not found");
            }
            f.installed.insert(n, v);
        }
        out(0, "Setting up ...\n".into(), "")
    }

    fn dnf_install(f: &mut SimState, verb: &str, specs: &[&str]) -> Output {
        for spec in specs {
            if spec.starts_with('/') {
                let Some(v) = f.files.get(Path::new(spec)).cloned() else {
                    return out(1, String::new(), "no such file");
                };
                let file = Path::new(spec)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let Some(name) = f
                    .installed
                    .keys()
                    .filter(|n| file.starts_with(&format!("{n}-")))
                    .max_by_key(|n| n.len())
                    .cloned()
                else {
                    return out(1, String::new(), "unknown package file");
                };
                f.installed.insert(name, v);
                continue;
            }
            let (n, v) = if verb == "upgrade" {
                match f.candidates.get(*spec) {
                    Some(c) => ((*spec).to_owned(), c.0.clone()),
                    None => return out(1, String::new(), "no candidate"),
                }
            } else {
                let Some(n) = f
                    .repo
                    .keys()
                    .filter(|n| spec.starts_with(&format!("{n}-")))
                    .max_by_key(|n| n.len())
                    .cloned()
                else {
                    return out(1, String::new(), "No match for argument");
                };
                let v = spec[n.len() + 1..].to_owned();
                (n, v)
            };
            if f.fail_install.as_deref() == Some(n.as_str()) && verb != "downgrade" {
                f.installed.insert(n, v);
                return out(1, String::new(), "Error: Transaction failed");
            }
            f.installed.insert(n, v);
        }
        out(0, String::new(), "")
    }
}

#[async_trait::async_trait]
impl Host for SimHost {
    async fn run(&self, cmd: &Cmd) -> Result<Output, String> {
        self.load();
        let r = match self.state.lock() {
            Ok(mut f) => Self::run_sync(&mut f, cmd),
            Err(_) => return Err("simulated host poisoned".into()),
        };
        self.save();
        Ok(r)
    }

    fn read(&self, path: &Path) -> Option<String> {
        self.load();
        let s = self.state.lock().ok()?;
        if path == Path::new("/proc/sys/kernel/random/boot_id") {
            return Some(format!("{}\n", s.boot_id));
        }
        s.files.get(path).cloned()
    }

    fn injected_health_fault(&self) -> Option<String> {
        self.load();
        self.state.lock().ok()?.fail_health.clone()
    }

    fn exists(&self, path: &Path) -> bool {
        self.load();
        self.state
            .lock()
            .map(|s| s.files.contains_key(path))
            .unwrap_or(false)
    }

    fn list(&self, dir: &Path) -> Vec<String> {
        self.load();
        self.state
            .lock()
            .map(|s| {
                s.files
                    .keys()
                    .filter(|p| p.parent() == Some(dir))
                    .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn reboot(&self) -> Result<(), String> {
        self.edit(|s| {
            s.reboots += 1;
            s.boot_id = uuid::Uuid::now_v7().to_string();
            s.calls.push("systemctl reboot".into());
        });
        Ok(())
    }
}
