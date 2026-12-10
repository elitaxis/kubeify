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
    /// Packages upgrading a package pulls in (name → dependencies): shown
    /// by a simulated transaction and upgraded to their candidates with it.
    #[serde(default)]
    pub depends: BTreeMap<String, Vec<String>>,
    /// Packages the real install of a package also upgrades although the
    /// simulation did not show them (the repository changed in between).
    #[serde(default)]
    pub hidden_depends: BTreeMap<String, Vec<String>>,
    /// Packages upgrading a package removes (shown by a simulated
    /// transaction; apt needs removals allowed).
    #[serde(default)]
    pub removes: BTreeMap<String, Vec<String>>,
    /// Packages the real install of a package also removes although the
    /// simulation did not show them (dnf; apt refuses with `--no-remove`).
    #[serde(default)]
    pub hidden_removes: BTreeMap<String, Vec<String>>,
    /// Another program holds the package manager's lock.
    #[serde(default)]
    pub lock_busy: bool,
}

/// The simulated architecture of every package.
const SIM_ARCH: [&str; 2] = ["amd64", "x86_64"];

/// A simulated host.
#[derive(Debug, Clone)]
pub struct SimHost {
    state: Arc<Mutex<SimState>>,
    file: Option<PathBuf>,
}

const POISONED: &str = "simulated host poisoned";

/// Holds the state file's lock (a `.lock` file next to it) until dropped.
/// Every reader and writer of the file takes it, the agent's simulated host
/// and the test alike; writes replace the file atomically.
fn lock_file(path: &Path) -> Result<std::fs::File, String> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("lock"))
        .map_err(|e| format!("simulated host: {e}"))?;
    lock.lock().map_err(|e| format!("simulated host: {e}"))?;
    Ok(lock)
}

fn read_file_unlocked(path: &Path) -> Result<SimState, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("simulated host: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("simulated host: {e}"))
}

fn write_file_unlocked(path: &Path, s: &SimState) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(s).map_err(|e| format!("simulated host: {e}"))?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("simulated host: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("simulated host: {e}"))
}

/// Reads a state file (for tests sharing it with an agent).
pub fn read_file(path: &Path) -> Result<SimState, String> {
    let _lock = lock_file(path)?;
    read_file_unlocked(path)
}

/// Writes a state file (for tests sharing it with an agent).
pub fn write_file(path: &Path, s: &SimState) -> Result<(), String> {
    let _lock = lock_file(path)?;
    write_file_unlocked(path, s)
}

/// Changes a state file as one step, never interleaved with the agent's
/// commands (which would otherwise save over the change).
pub fn edit_file(path: &Path, f: impl FnOnce(&mut SimState)) -> Result<(), String> {
    let _lock = lock_file(path)?;
    let mut s = read_file_unlocked(path)?;
    f(&mut s);
    write_file_unlocked(path, &s)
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
        let _lock = lock_file(path)?;
        let s = read_file_unlocked(path)?;
        let host = Self::new(s, Some(path.to_path_buf()));
        let s = host.state.lock().map_err(|_| POISONED)?;
        write_file_unlocked(path, &s)?;
        drop(s);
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
        let _ = self.sync(true, f);
    }

    /// A copy of the state.
    #[must_use]
    pub fn snapshot(&self) -> SimState {
        self.sync(false, |s| s.clone()).unwrap_or_default()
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

    /// Runs `f` on the current state as one step: with a state file, under
    /// its lock, on what the file holds now, and (`write`) saved before the
    /// lock is released. The test edits the same file (`edit_file`); a
    /// load, change and save that another writer could interleave with
    /// would undo its change (a fault it injected or cleared).
    fn sync<R>(&self, write: bool, f: impl FnOnce(&mut SimState) -> R) -> Result<R, String> {
        let Some(path) = &self.file else {
            let mut s = self.state.lock().map_err(|_| POISONED)?;
            return Ok(f(&mut s));
        };
        let _lock = lock_file(path)?;
        let mut s = self.state.lock().map_err(|_| POISONED)?;
        *s = read_file_unlocked(path)?;
        let r = f(&mut s);
        if write {
            write_file_unlocked(path, &s)?;
        }
        Ok(r)
    }

    fn run_sync(f: &mut SimState, cmd: &Cmd) -> Output {
        let line = cmd.argv.join(" ");
        f.calls.push(line.clone());
        // dnf options that change nothing here.
        let argv: Vec<&str> = cmd
            .argv
            .iter()
            .map(String::as_str)
            .filter(|a| !a.starts_with("--setopt="))
            .collect();
        if argv.contains(&"dist-upgrade") || argv.contains(&"full-upgrade") {
            return out(99, String::new(), "refused: full upgrades are never run");
        }
        let arch = SIM_ARCH[usize::from(f.manager == "dnf")];
        match argv.as_slice() {
            ["dpkg-query", "-W", fmt] if fmt.contains("${Architecture}") => {
                let mut s = String::new();
                for (n, v) in &f.installed {
                    s.push_str(&format!("{n}\t{arch}\t{v}\tii \n"));
                }
                out(0, s, "")
            }
            ["rpm", "-qa", "--qf", _] => {
                let mut s = String::from("gpg-pubkey\t(none)\t0:1-1\n");
                for (n, v) in &f.installed {
                    s.push_str(&format!("{n}\t{arch}\t0:{v}\n"));
                }
                out(0, s, "")
            }
            ["dpkg", "--print-architecture"] => out(0, format!("{arch}\n"), ""),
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
            ["apt-mark", "auto", ..]
            | ["apt-mark", "-o", "Debug::NoLocking=true", "auto", ..]
            | ["dnf", "-q", "mark", "remove" | "dependency", ..] => out(0, String::new(), ""),
            ["dnf", "-q", "needs-restarting", "-r"] => out(0, String::new(), ""),
            ["apt-get", "-q", "download", spec] => {
                let Some((n, v)) = spec.split_once('=') else {
                    return out(100, String::new(), "E: bad spec");
                };
                let n = n.split_once(':').map_or(n, |(n, _)| n);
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
                let spec = spec.strip_suffix(".x86_64").unwrap_or(spec);
                let found = f
                    .installed
                    .iter()
                    .find(|(n, v)| {
                        spec == format!("{n}-{v}") && f.repo.get(*n).is_some_and(|r| r.contains(*v))
                    })
                    .map(|(n, v)| (n.clone(), v.clone()));
                let Some((n, v)) = found else {
                    return out(1, String::new(), "No package available");
                };
                f.files
                    .insert(Path::new(dir).join(format!("{n}-{v}.x86_64.rpm")), v);
                out(0, String::new(), "")
            }
            _ if argv.first() == Some(&"apt-get")
                && argv.get(1) == Some(&"-s")
                && argv.contains(&"install") =>
            {
                Self::simulate(f, &argv, false)
            }
            ["dnf", "--assumeno", "upgrade" | "install" | "downgrade", ..] => {
                Self::simulate(f, &argv, true)
            }
            ["dnf", "--assumeno", "remove", specs @ ..] => {
                let mut text = String::from("Dependencies resolved.\nRemoving:\n");
                for spec in specs {
                    let (n, v) = Self::spec(f, spec, true);
                    text.push_str(&format!(" {n}   x86_64   {v}   @System   1 M\n"));
                }
                text.push_str("\nTransaction Summary\n");
                out(1, text, "Operation aborted.\n")
            }
            ["dnf", "-y", "remove", specs @ ..] => {
                for spec in specs {
                    let (n, _) = Self::spec(f, spec, true);
                    f.installed.remove(&n);
                }
                out(0, String::new(), "")
            }
            _ if argv.first() == Some(&"apt-get") && argv.contains(&"install") => {
                Self::apt_install(f, &argv)
            }
            [
                "dnf",
                "-y",
                verb @ ("upgrade" | "install" | "downgrade"),
                ..,
            ] => Self::dnf_install(f, verb, &argv),
            _ => out(127, String::new(), &format!("unexpected command: {line}")),
        }
    }

    /// The package and version a spec names (`NAME=VER`, dnf
    /// `NAME-EVR[.ARCH]`, or a bare name: its candidate).
    fn spec(f: &SimState, spec: &str, dnf: bool) -> (String, String) {
        if let Some((n, v)) = spec.split_once('=') {
            let n = n.split_once(':').map_or(n, |(n, _)| n);
            return (n.to_owned(), v.to_owned());
        }
        if f.installed.contains_key(spec) || f.candidates.contains_key(spec) {
            let c = f
                .candidates
                .get(spec)
                .map(|c| c.0.clone())
                .unwrap_or_default();
            return (spec.to_owned(), c);
        }
        if dnf
            && let Some(n) = f
                .repo
                .keys()
                .filter(|n| spec.starts_with(&format!("{n}-")))
                .max_by_key(|n| n.len())
        {
            let v = &spec[n.len() + 1..];
            let v = v
                .strip_suffix(".x86_64")
                .or_else(|| v.strip_suffix(".noarch"))
                .unwrap_or(v);
            return (n.clone(), v.to_owned());
        }
        (spec.to_owned(), String::new())
    }

    /// The package and version of a saved package file (`name_ver_arch.deb`,
    /// `name-ver.arch.rpm`; the version is the file's contents).
    fn file_spec(f: &SimState, spec: &str) -> Option<(String, String)> {
        let v = f.files.get(Path::new(spec))?.clone();
        let file = Path::new(spec)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = if file.ends_with(".deb") {
            file.split('_').next().unwrap_or_default().to_owned()
        } else {
            f.installed
                .keys()
                .chain(f.repo.keys())
                .filter(|n| file.starts_with(&format!("{n}-")))
                .max_by_key(|n| n.len())?
                .clone()
        };
        Some((name, v))
    }

    /// The specs after the verb of a package command.
    fn specs<'a>(argv: &[&'a str]) -> Vec<&'a str> {
        argv.iter()
            .skip_while(|a| !matches!(**a, "install" | "upgrade" | "downgrade" | "remove"))
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .copied()
            .collect()
    }

    /// What a command changes: (name, version; `None`: removed).
    fn plan(f: &SimState, argv: &[&str], dnf: bool, real: bool) -> Vec<(String, Option<String>)> {
        let mut rows: Vec<(String, Option<String>)> = Vec::new();
        let push = |rows: &mut Vec<(String, Option<String>)>, n: String, v: Option<String>| {
            if f.installed.get(&n) != v.as_ref() && !rows.iter().any(|r| r.0 == n) {
                rows.push((n, v));
            }
        };
        for spec in Self::specs(argv) {
            if spec.starts_with('/') {
                if let Some((n, v)) = Self::file_spec(f, spec) {
                    push(&mut rows, n, Some(v));
                }
                continue;
            }
            if !dnf && let Some(n) = spec.strip_suffix('-').filter(|s| !s.contains('=')) {
                let n = n.split_once(':').map_or(n, |(n, _)| n);
                push(&mut rows, n.to_owned(), None);
                continue;
            }
            let (name, version) = Self::spec(f, spec, dnf);
            push(&mut rows, name.clone(), Some(version));
            if argv.contains(&"--allow-downgrades") || argv.contains(&"downgrade") {
                continue;
            }
            // Removals first: a failing dependency leaves them done.
            let mut gone = f.removes.get(&name).cloned().unwrap_or_default();
            if real {
                gone.extend(f.hidden_removes.get(&name).cloned().unwrap_or_default());
            }
            for d in gone {
                if f.installed.contains_key(&d) {
                    push(&mut rows, d, None);
                }
            }
            let mut deps = f.depends.get(&name).cloned().unwrap_or_default();
            if real {
                deps.extend(f.hidden_depends.get(&name).cloned().unwrap_or_default());
            }
            for d in deps {
                let cand = f.candidates.get(&d).map(|c| c.0.clone());
                if let Some(c) = cand {
                    push(&mut rows, d, Some(c));
                }
            }
        }
        rows
    }

    /// A simulated transaction: the named packages and their dependencies
    /// and removals that are not in that state already (apt with its
    /// summary line, dnf as a transaction table answered "no").
    fn simulate(f: &SimState, argv: &[&str], dnf: bool) -> Output {
        let rows = Self::plan(f, argv, dnf, false);
        let mut text = String::new();
        if dnf {
            if rows.is_empty() {
                return out(0, "Dependencies resolved.\nNothing to do.\n".into(), "");
            }
            text.push_str("Dependencies resolved.\n Package  Arch  Version  Repository  Size\n");
            let down = argv.contains(&"downgrade");
            let title = |n: &String, v: &Option<String>| match v {
                None => "Removing:",
                Some(_) if !f.installed.contains_key(n) => "Installing dependencies:",
                Some(_) if down => "Downgrading:",
                Some(_) => "Upgrading:",
            };
            for section in [
                "Upgrading:",
                "Downgrading:",
                "Installing dependencies:",
                "Removing:",
            ] {
                let list: Vec<&(String, Option<String>)> = rows
                    .iter()
                    .filter(|(n, v)| title(n, v) == section)
                    .collect();
                if list.is_empty() {
                    continue;
                }
                text.push_str(section);
                text.push('\n');
                for (n, v) in list {
                    let v = v
                        .clone()
                        .unwrap_or_else(|| f.installed.get(n).cloned().unwrap_or_default());
                    text.push_str(&format!(" {n}   x86_64   {v}   sim   1 M\n"));
                }
            }
            text.push_str("\nTransaction Summary\n");
            return out(1, text, "Operation aborted.\n");
        }
        let removed = rows.iter().filter(|r| r.1.is_none()).count();
        let new = rows
            .iter()
            .filter(|(n, v)| v.is_some() && !f.installed.contains_key(n))
            .count();
        let down = rows
            .iter()
            .filter(|(n, v)| {
                v.as_ref().zip(f.installed.get(n)).is_some_and(|(v, cur)| {
                    kubeify_core::hostmaint::version::compare_deb(v, cur).is_lt()
                })
            })
            .count();
        text.push_str(&format!(
            "{} upgraded, {new} newly installed, {down} downgraded, {removed} to remove and 0 not upgraded.\n",
            rows.len() - new - removed - down
        ));
        for (n, v) in &rows {
            match (f.installed.get(n), v) {
                (Some(cur), None) => text.push_str(&format!("Remv {n} [{cur}]\n")),
                (Some(cur), Some(v)) => {
                    text.push_str(&format!("Inst {n} [{cur}] ({v} Sim:13/stable [amd64])\n"));
                }
                (None, Some(v)) => {
                    text.push_str(&format!("Inst {n} ({v} Sim:13/stable [amd64])\n"))
                }
                (None, None) => {}
            }
        }
        out(0, text, "")
    }

    fn apt_install(f: &mut SimState, argv: &[&str]) -> Output {
        let allow_down = argv.contains(&"--allow-downgrades");
        let rows = Self::plan(f, argv, false, true);
        if argv.contains(&"--no-remove") && rows.iter().any(|r| r.1.is_none()) {
            return out(
                100,
                String::new(),
                "E: Packages need to be removed but remove is disabled.",
            );
        }
        for (n, v) in rows {
            let Some(v) = v else {
                f.installed.remove(&n);
                continue;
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
            let from_file = Self::specs(argv).iter().any(|s| {
                s.starts_with('/') && Self::file_spec(f, s).is_some_and(|(fnm, _)| fnm == n)
            });
            if !from_file && !f.repo.get(&n).is_some_and(|r| r.contains(&v)) {
                return out(100, String::new(), "E: Version not found");
            }
            f.installed.insert(n, v);
        }
        out(0, "Setting up ...\n".into(), "")
    }

    fn dnf_install(f: &mut SimState, verb: &str, argv: &[&str]) -> Output {
        let rows = Self::plan(f, argv, true, verb != "downgrade");
        for (n, v) in rows {
            let Some(v) = v else {
                f.installed.remove(&n);
                continue;
            };
            let from_file = Self::specs(argv).iter().any(|s| {
                s.starts_with('/') && Self::file_spec(f, s).is_some_and(|(fnm, _)| fnm == n)
            });
            if !from_file && !f.repo.get(&n).is_some_and(|r| r.contains(&v)) {
                return out(1, String::new(), "Error: No match for argument");
            }
            if f.fail_install.as_deref() == Some(n.as_str()) && verb != "downgrade" {
                f.installed.insert(n, v);
                return out(1, String::new(), "Error: Transaction failed");
            }
            f.installed.insert(n, v);
        }
        out(0, String::new(), "")
    }
}

/// Records the release of the simulated package lock.
struct Unlock(SimHost);

impl Drop for Unlock {
    fn drop(&mut self) {
        self.0.edit(|s| s.calls.push("unlock packages".into()));
    }
}

#[async_trait::async_trait]
impl Host for SimHost {
    async fn run(&self, cmd: &Cmd) -> Result<Output, String> {
        self.sync(true, |f| Self::run_sync(f, cmd))
    }

    fn read(&self, path: &Path) -> Option<String> {
        self.sync(false, |s| {
            if path == Path::new("/proc/sys/kernel/random/boot_id") {
                return Some(format!("{}\n", s.boot_id));
            }
            s.files.get(path).cloned()
        })
        .ok()?
    }

    fn injected_health_fault(&self) -> Option<String> {
        self.sync(false, |s| s.fail_health.clone()).ok()?
    }

    fn exists(&self, path: &Path) -> bool {
        self.sync(false, |s| s.files.contains_key(path))
            .unwrap_or(false)
    }

    fn list(&self, dir: &Path) -> Vec<String> {
        self.sync(false, |s| {
            s.files
                .keys()
                .filter(|p| p.parent() == Some(dir))
                .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .collect()
        })
        .unwrap_or_default()
    }

    async fn lock_packages(
        &self,
        apt: bool,
        _wait: std::time::Duration,
    ) -> Result<Option<super::host::PkgLock>, String> {
        let busy = self.sync(true, |s| {
            s.calls.push(if s.lock_busy {
                "lock packages (busy)".into()
            } else {
                "lock packages".into()
            });
            s.lock_busy
        })?;
        if busy {
            return Ok(None);
        }
        Ok(Some(super::host::PkgLock::new(apt, Unlock(self.clone()))))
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

#[cfg(test)]
mod file_tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A test's edit of the state file is never undone by commands the
    /// agent runs at the same moment (a host-maintenance run's follow-up
    /// detection saved over a cleared health fault in CI).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn edits_are_not_lost_to_concurrent_commands() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("simulate.json");
        let s = SimState {
            manager: "apt".into(),
            ..SimState::default()
        };
        write_file(&path, &s).unwrap();
        let host = SimHost::from_file(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (h, st) = (host.clone(), stop.clone());
        let busy = tokio::spawn(async move {
            while !st.load(Ordering::Relaxed) {
                h.run(&Cmd::new(&["apt", "list", "--upgradable"]))
                    .await
                    .unwrap();
            }
        });
        for i in 0..300 {
            edit_file(&path, |s| s.fail_health = Some(i.to_string())).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            assert_eq!(host.injected_health_fault(), Some(i.to_string()));
        }
        stop.store(true, Ordering::Relaxed);
        busy.await.unwrap();
        let s = read_file(&path).unwrap();
        assert_eq!(s.fail_health.as_deref(), Some("299"));
        assert!(!s.calls.is_empty());
    }
}
