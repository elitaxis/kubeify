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
    /// Install-only packages (dnf; name → (`installonly_limit`, installed
    /// versions)): installing one adds a version and prunes the oldest
    /// past the limit; `installed` does not list them.
    #[serde(default)]
    pub installonly: BTreeMap<String, (usize, BTreeSet<String>)>,
    /// dpkg states other than `ii ` (name → `db:Status-Abbrev`: `hi ` held,
    /// `iU ` unpacked, `iF ` half-configured).
    #[serde(default)]
    pub status: BTreeMap<String, String>,
    /// Restoring this package (apt `--allow-downgrades`) unpacks the
    /// version, then its configuration fails (left half-configured).
    #[serde(default)]
    pub fail_restore: Option<String>,
    /// Changes another program makes right before the agent gets the
    /// package lock, one entry per lock taken (name → version; empty:
    /// removed).
    #[serde(default)]
    pub on_lock: Vec<BTreeMap<String, String>>,
    /// Packages downloaded into the package manager's cache (`name=ver`).
    #[serde(default)]
    pub cached: BTreeSet<String>,
    /// The next dnf transactions that fail because another program took
    /// rpm's transaction lock right after the agent saw it free (each one
    /// counts down; nothing changes).
    #[serde(default)]
    pub rpm_lock_races: u32,
}

/// One package change of a simulated transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    /// To this version (installed, upgraded or downgraded).
    Set(String),
    /// Removed.
    Remove,
    /// An install-only package: this version added.
    Add(String),
    /// An install-only package: this version removed.
    Drop(String),
}

type Rows = Vec<(String, Op)>;

/// A package command's items: (remove, spec).
type Items<'a> = Vec<(bool, &'a str)>;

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

    /// Adds an install-only package (dnf) with its versions, limit and
    /// candidate.
    #[must_use]
    pub fn with_installonly(
        self,
        name: &str,
        limit: usize,
        versions: &[&str],
        candidate: Option<&str>,
    ) -> Self {
        self.edit(|f| {
            let set: BTreeSet<String> = versions.iter().map(|v| (*v).to_owned()).collect();
            f.repo.entry(name.into()).or_default().extend(set.clone());
            f.installonly.insert(name.into(), (limit, set));
            if let Some(c) = candidate {
                f.candidates
                    .insert(name.into(), (c.into(), "security".into()));
                f.repo.entry(name.into()).or_default().insert(c.into());
            }
        });
        self
    }

    /// Installed versions of an install-only package.
    #[must_use]
    pub fn versions(&self, name: &str) -> Vec<String> {
        self.snapshot()
            .installonly
            .get(name)
            .map(|(_, s)| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The installed version (an install-only package: its newest).
    fn current(f: &SimState, n: &str) -> Option<String> {
        f.installed.get(n).cloned().or_else(|| {
            f.installonly.get(n).and_then(|(_, s)| {
                s.iter()
                    .max_by(|a, b| kubeify_core::hostmaint::version::compare_rpm(a, b))
                    .cloned()
            })
        })
    }

    fn clean(f: &SimState, n: &str) -> bool {
        f.status
            .get(n)
            .is_none_or(|s| s.starts_with("ii") || s.starts_with("hi"))
    }

    fn run_sync(f: &mut SimState, cmd: &Cmd) -> Output {
        let line = cmd.argv.join(" ");
        f.calls.push(line.clone());
        if cmd
            .argv
            .iter()
            .any(|a| a == "dist-upgrade" || a == "full-upgrade")
        {
            return out(99, String::new(), "refused: full upgrades are never run");
        }
        let argv: Vec<&str> = cmd.argv.iter().map(String::as_str).collect();
        let arch = SIM_ARCH[usize::from(f.manager == "dnf")];
        match argv.as_slice() {
            ["dpkg-query", "-W", fmt] if fmt.contains("${Architecture}") => {
                let mut s = String::new();
                for (n, v) in &f.installed {
                    let st = f.status.get(n).map_or("ii ", String::as_str);
                    s.push_str(&format!("{n}\t{arch}\t{v}\t{st}\n"));
                }
                out(0, s, "")
            }
            ["rpm", "-qa", "--qf", _] => {
                let mut s = String::from("gpg-pubkey\t(none)\t0:1-1\n");
                for (n, v) in &f.installed {
                    s.push_str(&format!("{n}\t{arch}\t0:{v}\n"));
                }
                for (n, (_, vs)) in &f.installonly {
                    for v in vs {
                        s.push_str(&format!("{n}\t{arch}\t0:{v}\n"));
                    }
                }
                out(0, s, "")
            }
            ["dpkg", "--print-architecture"] => out(0, format!("{arch}\n"), ""),
            ["dpkg", "--audit"] => {
                let mut s = String::new();
                for (n, st) in &f.status {
                    if !(st.starts_with("ii") || st.starts_with("hi")) {
                        s.push_str(&format!(
                            "The following packages are only half configured:\n {n}\n"
                        ));
                    }
                }
                out(0, s, "")
            }
            ["dpkg-query", _, _, "--", names @ ..] => {
                let mut s = String::new();
                for n in names {
                    if let Some(v) = f.installed.get(*n) {
                        let st = f.status.get(*n).map_or("ii ", String::as_str);
                        s.push_str(&format!("{n}\t{v}\t{st}\n"));
                    }
                }
                out(0, s, "")
            }
            ["rpm", "-q", "--qf", _, "--", names @ ..] => {
                let mut s = String::new();
                for n in names {
                    if let Some((_, vs)) = f.installonly.get(*n) {
                        for v in vs {
                            s.push_str(&format!("{n}\t0:{v}\n"));
                        }
                        continue;
                    }
                    match f.installed.get(*n) {
                        Some(v) => s.push_str(&format!("{n}\t0:{v}\n")),
                        None => s.push_str(&format!("package {n} is not installed\n")),
                    }
                }
                out(0, s, "")
            }
            ["apt-get", "-s", "-q", "--with-new-pkgs", "upgrade"] => {
                let rows = f
                    .candidates
                    .iter()
                    .filter(|(n, (v, _))| {
                        f.installed.get(*n).is_some_and(|cur| cur != v)
                            && !f.status.get(*n).is_some_and(|st| st.starts_with('h'))
                    })
                    .map(|(n, (v, _))| (n.clone(), Op::Set(v.clone())))
                    .collect();
                Self::simulate(f, &rows, false)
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
                    if Self::current(f, n).as_ref() != Some(c) {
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
                let (n, v) = Self::spec(f, spec, true);
                let installed = f.installed.get(&n) == Some(&v)
                    || f.installonly.get(&n).is_some_and(|(_, s)| s.contains(&v));
                if !installed || !f.repo.get(&n).is_some_and(|r| r.contains(&v)) {
                    return out(1, String::new(), "No package available");
                }
                f.files
                    .insert(Path::new(dir).join(format!("{n}-{v}.x86_64.rpm")), v);
                out(0, String::new(), "")
            }
            ["apt-get", ..] if argv.contains(&"install") => {
                let items: Items<'_> = Self::specs(&argv)
                    .into_iter()
                    .map(|s| match s.strip_suffix('-') {
                        Some(n) if !s.contains('=') => (true, n),
                        _ => (false, s),
                    })
                    .collect();
                if argv.contains(&"-s") {
                    let rows = Self::plan(f, &items, &argv, false, false);
                    return Self::simulate(f, &rows, false);
                }
                Self::apt_install(f, &argv, &items)
            }
            ["dnf", ..] => Self::dnf_cmd(f, &argv),
            _ => out(127, String::new(), &format!("unexpected command: {line}")),
        }
    }

    /// A dnf package command: `install` / `upgrade` / `downgrade` /
    /// `remove`, `do --action=…`, `shell FILE`; with `--assumeno` it is
    /// shown and answered "no".
    fn dnf_cmd(f: &mut SimState, argv: &[&str]) -> Output {
        let line = argv.join(" ");
        let words: Vec<&str> = argv
            .iter()
            .skip(1)
            .copied()
            .filter(|a| !a.starts_with('-'))
            .collect();
        let Some((verb, rest)) = words.split_first() else {
            return out(127, String::new(), &format!("unexpected command: {line}"));
        };
        let mut items: Items<'_> = Vec::new();
        let script;
        match *verb {
            "install" | "upgrade" | "downgrade" => {
                items.extend(rest.iter().map(|s| (false, *s)));
            }
            "remove" => items.extend(rest.iter().map(|s| (true, *s))),
            "do" => {
                let mut remove = false;
                for a in argv.iter().skip_while(|a| **a != "do").skip(1) {
                    match *a {
                        "--action=install" => remove = false,
                        "--action=remove" => remove = true,
                        a if a.starts_with('-') => {}
                        a => items.push((remove, a)),
                    }
                }
            }
            "shell" => {
                let Some(text) = rest.first().and_then(|p| f.files.get(Path::new(p))) else {
                    return out(1, String::new(), "Error: Cannot open the script");
                };
                script = text.clone();
                for l in script.lines() {
                    let mut w = l.split_whitespace();
                    match w.next() {
                        Some("install") => items.extend(w.map(|s| (false, s))),
                        Some("remove") => items.extend(w.map(|s| (true, s))),
                        _ => {}
                    }
                }
            }
            _ => return out(127, String::new(), &format!("unexpected command: {line}")),
        }
        let shell = *verb == "shell";
        if argv.contains(&"--assumeno") {
            let rows = Self::plan(f, &items, argv, true, false);
            let mut o = Self::simulate(f, &rows, true);
            // dnf 4's shell answers "no" with exit status 0.
            if shell && o.code == Some(1) {
                o.code = Some(0);
                o.stderr = "Error: Operation aborted.\n".into();
            }
            return o;
        }
        Self::dnf_apply(f, argv, &items)
    }

    /// The package and version a spec names (`NAME=VER`, dnf
    /// `NAME-EVR[.ARCH]`, or a bare name: its candidate).
    fn spec(f: &SimState, spec: &str, dnf: bool) -> (String, String) {
        if let Some((n, v)) = spec.split_once('=') {
            let n = n.split_once(':').map_or(n, |(n, _)| n);
            return (n.to_owned(), v.to_owned());
        }
        let spec = spec.split_once(':').map_or(spec, |(n, _)| n);
        if f.installed.contains_key(spec)
            || f.candidates.contains_key(spec)
            || f.installonly.contains_key(spec)
        {
            let c = f
                .candidates
                .get(spec)
                .map(|c| c.0.clone())
                .or_else(|| f.installed.get(spec).cloned())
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

    /// The specs after the verb of an apt-get command.
    fn specs<'a>(argv: &[&'a str]) -> Vec<&'a str> {
        argv.iter()
            .skip_while(|a| **a != "install")
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .copied()
            .collect()
    }

    /// What a command changes. `real`: the install itself (it also does
    /// what the repository changed since the simulation: hidden
    /// dependencies and removals).
    #[allow(clippy::too_many_lines)]
    fn plan(f: &SimState, items: &[(bool, &str)], argv: &[&str], dnf: bool, real: bool) -> Rows {
        let mut rows = Rows::new();
        let push = |rows: &mut Rows, n: String, op: Op| {
            let noop = match &op {
                Op::Set(v) => f.installed.get(&n) == Some(v) && Self::clean(f, &n),
                Op::Remove => !f.installed.contains_key(&n),
                Op::Add(v) => f.installonly.get(&n).is_some_and(|(_, s)| s.contains(v)),
                Op::Drop(v) => !f.installonly.get(&n).is_some_and(|(_, s)| s.contains(v)),
            };
            if !noop && !rows.contains(&(n.clone(), op.clone())) {
                rows.push((n, op));
            }
        };
        let restore = argv.contains(&"--allow-downgrades")
            || argv.contains(&"downgrade")
            || argv.contains(&"shell")
            || argv.contains(&"do");
        for (remove, spec) in items {
            if spec.starts_with('/') {
                if let Some((n, v)) = Self::file_spec(f, spec) {
                    let op = if f.installonly.contains_key(&n) {
                        Op::Add(v)
                    } else {
                        Op::Set(v)
                    };
                    push(&mut rows, n, op);
                }
                continue;
            }
            if *remove {
                let (n, v) = Self::spec(f, spec, dnf);
                let op = if f.installonly.contains_key(&n) {
                    Op::Drop(v)
                } else {
                    Op::Remove
                };
                push(&mut rows, n, op);
                continue;
            }
            let (name, version) = Self::spec(f, spec, dnf);
            if f.installonly.contains_key(&name) {
                push(&mut rows, name, Op::Add(version));
                continue;
            }
            push(&mut rows, name.clone(), Op::Set(version));
            if restore {
                continue;
            }
            // Removals first: a failing dependency leaves them done.
            let mut gone = f.removes.get(&name).cloned().unwrap_or_default();
            if real {
                gone.extend(f.hidden_removes.get(&name).cloned().unwrap_or_default());
            }
            for d in gone {
                if f.installed.contains_key(&d) {
                    push(&mut rows, d, Op::Remove);
                }
            }
            let mut deps = f.depends.get(&name).cloned().unwrap_or_default();
            if real {
                deps.extend(f.hidden_depends.get(&name).cloned().unwrap_or_default());
            }
            for d in deps {
                let cand = f.candidates.get(&d).map(|c| c.0.clone());
                if let Some(c) = cand {
                    push(&mut rows, d, Op::Set(c));
                }
            }
        }
        // dnf prunes install-only packages past their limit (not with
        // `installonly_limit=0`, which a restore sets).
        if !argv.contains(&"--setopt=installonly_limit=0") {
            for (n, (limit, vs)) in &f.installonly {
                let added = rows
                    .iter()
                    .filter(|(r, op)| r == n && matches!(op, Op::Add(_)))
                    .count();
                if added == 0 || *limit == 0 {
                    continue;
                }
                let mut keep: Vec<String> = vs.iter().cloned().collect();
                keep.sort_by(|a, b| kubeify_core::hostmaint::version::compare_rpm(a, b));
                while keep.len() + added > *limit && !keep.is_empty() {
                    let old = keep.remove(0);
                    rows.push((n.clone(), Op::Drop(old)));
                }
            }
        }
        rows
    }

    /// A simulated transaction (apt with its summary line and `Conf` rows,
    /// dnf as a transaction table answered "no").
    fn simulate(f: &SimState, rows: &Rows, dnf: bool) -> Output {
        let cmp = |a: &str, b: &str| {
            if dnf {
                kubeify_core::hostmaint::version::compare_rpm(a, b)
            } else {
                kubeify_core::hostmaint::version::compare_deb(a, b)
            }
        };
        let mut text = String::new();
        if dnf {
            if rows.is_empty() {
                return out(0, "Dependencies resolved.\nNothing to do.\n".into(), "");
            }
            text.push_str("Dependencies resolved.\n Package  Arch  Version  Repository  Size\n");
            let title = |n: &String, op: &Op| match op {
                Op::Remove | Op::Drop(_) => "Removing:",
                Op::Add(_) => "Installing:",
                Op::Set(v) => match f.installed.get(n) {
                    None => "Installing dependencies:",
                    Some(cur) if cmp(v, cur).is_lt() => "Downgrading:",
                    Some(_) => "Upgrading:",
                },
            };
            for section in [
                "Installing:",
                "Upgrading:",
                "Downgrading:",
                "Installing dependencies:",
                "Removing:",
            ] {
                let list: Vec<&(String, Op)> = rows
                    .iter()
                    .filter(|(n, op)| title(n, op) == section)
                    .collect();
                if list.is_empty() {
                    continue;
                }
                text.push_str(section);
                text.push('\n');
                for (n, op) in list {
                    let v = match op {
                        Op::Set(v) | Op::Add(v) | Op::Drop(v) => v.clone(),
                        Op::Remove => f.installed.get(n).cloned().unwrap_or_default(),
                    };
                    text.push_str(&format!(" {n}   x86_64   {v}   sim   1 M\n"));
                }
            }
            text.push_str("\nTransaction Summary\n");
            return out(1, text, "Operation aborted.\n");
        }
        let kept = f
            .candidates
            .iter()
            .filter(|(name, (v, _))| {
                f.installed.get(*name).is_some_and(|cur| cur != v)
                    && !rows.iter().any(|(n, _)| n == *name)
            })
            .count();
        let removed = rows.iter().filter(|r| r.1 == Op::Remove).count();
        let sets: Vec<(&String, &String)> = rows
            .iter()
            .filter_map(|(n, op)| match op {
                Op::Set(v) => Some((n, v)),
                _ => None,
            })
            .collect();
        let new = sets
            .iter()
            .filter(|(n, _)| !f.installed.contains_key(*n))
            .count();
        let down = sets
            .iter()
            .filter(|(n, v)| f.installed.get(*n).is_some_and(|cur| cmp(v, cur).is_lt()))
            .count();
        text.push_str(&format!(
            "{} upgraded, {new} newly installed, {down} downgraded, {removed} to remove and {kept} not upgraded.\n",
            sets.len() - new - down
        ));
        for (n, op) in rows {
            match (f.installed.get(n), op) {
                (Some(cur), Op::Remove) => text.push_str(&format!("Remv {n} [{cur}]\n")),
                (Some(cur), Op::Set(v)) => {
                    let suite = f.candidates.get(n).map_or("stable", |(_, s)| s.as_str());
                    text.push_str(&format!("Inst {n} [{cur}] ({v} Sim:13/{suite} [amd64])\n"));
                }
                (None, Op::Set(v)) => {
                    text.push_str(&format!("Inst {n} ({v} Sim:13/stable [amd64])\n"));
                }
                _ => {}
            }
        }
        for (n, v) in &sets {
            text.push_str(&format!("Conf {n} ({v} Sim:13/stable [amd64])\n"));
        }
        // apt also configures what an earlier run left unpacked.
        for (n, st) in &f.status {
            if matches!(st.chars().nth(1), Some('U' | 'F')) && !rows.iter().any(|(r, _)| r == n) {
                let v = f.installed.get(n).cloned().unwrap_or_default();
                text.push_str(&format!("Conf {n} ({v} Sim:13/stable [amd64])\n"));
            }
        }
        out(0, text, "")
    }

    fn in_files(f: &SimState, argv: &[&str], n: &str, v: &str) -> bool {
        argv.iter().any(|s| {
            s.starts_with('/') && Self::file_spec(f, s).is_some_and(|(fnm, fv)| fnm == n && fv == v)
        })
    }

    fn apt_install(f: &mut SimState, argv: &[&str], items: &[(bool, &str)]) -> Output {
        let allow_down = argv.contains(&"--allow-downgrades");
        let rows = Self::plan(f, items, argv, false, true);
        if argv.contains(&"--download-only") {
            for (n, op) in &rows {
                if let Op::Set(v) = op {
                    if !f.repo.get(n).is_some_and(|r| r.contains(v)) {
                        return out(
                            100,
                            String::new(),
                            &format!("E: Version '{v}' for '{n}' was not found"),
                        );
                    }
                    f.cached.insert(format!("{n}={v}"));
                }
            }
            return out(0, String::new(), "");
        }
        if argv.contains(&"--no-remove") && rows.iter().any(|r| r.1 == Op::Remove) {
            return out(
                100,
                String::new(),
                "E: Packages need to be removed but remove is disabled.",
            );
        }
        if argv.contains(&"--no-download")
            && rows
                .iter()
                .any(|(n, op)| matches!(op, Op::Set(v) if !f.cached.contains(&format!("{n}={v}"))))
        {
            return out(
                100,
                String::new(),
                "E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?",
            );
        }
        for (n, op) in rows {
            let v = match op {
                Op::Set(v) => v,
                _ => {
                    f.installed.remove(&n);
                    f.status.remove(&n);
                    continue;
                }
            };
            if f.fail_install.as_deref() == Some(n.as_str()) && !allow_down {
                // Half-done: unpacked, then a maintainer script failed.
                f.installed.insert(n.clone(), v);
                f.status.insert(n, "iF ".into());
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
            if !Self::in_files(f, argv, &n, &v) && !f.repo.get(&n).is_some_and(|r| r.contains(&v)) {
                return out(100, String::new(), "E: Version not found");
            }
            if f.fail_restore.as_deref() == Some(n.as_str()) && allow_down {
                f.installed.insert(n.clone(), v);
                f.status.insert(n, "iF ".into());
                return out(
                    100,
                    String::new(),
                    "E: Sub-process /usr/bin/dpkg returned an error code (1)",
                );
            }
            f.installed.insert(n.clone(), v);
            if f.status.get(&n).is_some_and(|s| !s.starts_with("hi")) {
                f.status.remove(&n);
            }
        }
        out(0, "Setting up ...\n".into(), "")
    }

    fn dnf_apply(f: &mut SimState, argv: &[&str], items: &[(bool, &str)]) -> Output {
        let rows = Self::plan(f, items, argv, true, true);
        let restore =
            argv.contains(&"shell") || argv.contains(&"do") || argv.contains(&"downgrade");
        if argv.contains(&"--downloadonly") {
            for (n, op) in &rows {
                if let Op::Set(v) | Op::Add(v) = op {
                    if !f.repo.get(n).is_some_and(|r| r.contains(v)) {
                        return out(1, String::new(), "Error: No match for argument");
                    }
                    f.cached.insert(format!("{n}={v}"));
                }
            }
            return out(0, String::new(), "");
        }
        if f.rpm_lock_races > 0 {
            f.rpm_lock_races -= 1;
            return out(
                1,
                String::new(),
                "error: can't create transaction lock on /var/lib/rpm/.rpm.lock (Resource temporarily unavailable)\nError: Could not run transaction.",
            );
        }
        if argv.contains(&"-C")
            && let Some((n, _)) = rows.iter().find(|(n, op)| {
                matches!(op, Op::Set(v) | Op::Add(v) if !f.cached.contains(&format!("{n}={v}")))
            })
        {
            return out(
                1,
                String::new(),
                &format!("Cannot download the \"{n}\" package, cacheonly option is activated."),
            );
        }
        // rpm runs the whole transaction; a failing scriptlet is reported
        // after it.
        let fail = !restore
            && rows.iter().any(|(n, op)| {
                matches!(op, Op::Set(_) | Op::Add(_)) && f.fail_install.as_deref() == Some(n)
            });
        for (n, op) in rows {
            let v = match op {
                Op::Remove => {
                    f.installed.remove(&n);
                    continue;
                }
                Op::Drop(v) => {
                    if let Some((_, s)) = f.installonly.get_mut(&n) {
                        s.remove(&v);
                    }
                    continue;
                }
                Op::Set(v) | Op::Add(v) => v,
            };
            if !Self::in_files(f, argv, &n, &v) && !f.repo.get(&n).is_some_and(|r| r.contains(&v)) {
                return out(1, String::new(), "Error: No match for argument");
            }
            match f.installonly.get_mut(&n) {
                Some((_, s)) => {
                    s.insert(v);
                }
                None => {
                    f.installed.insert(n, v);
                }
            }
        }
        if fail {
            return out(1, String::new(), "Error: Transaction failed");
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

    fn write(&self, path: &Path, contents: &str) -> Result<(), String> {
        self.sync(true, |s| {
            s.files.insert(path.to_path_buf(), contents.to_owned());
        })
    }

    async fn lock_packages(
        &self,
        apt: bool,
        _wait: std::time::Duration,
    ) -> Result<Option<super::host::PkgLock>, String> {
        let busy = self.sync(true, |s| {
            // Another program changed packages before the agent got it.
            if !s.on_lock.is_empty() {
                for (n, v) in s.on_lock.remove(0) {
                    s.calls.push(format!("(another program) {n} {v}"));
                    if v.is_empty() {
                        s.installed.remove(&n);
                    } else {
                        s.repo.entry(n.clone()).or_default().insert(v.clone());
                        s.installed.insert(n, v);
                    }
                }
            }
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
