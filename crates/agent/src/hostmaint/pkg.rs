//! apt and dnf, driven non-interactively.
//!
//! - Only named packages change. A forward update first resolves the
//!   transaction (`apt-get -s`, `dnf --assumeno`; output that cannot be read
//!   fails closed), then installs exactly that transaction: every package
//!   pinned (apt `NAME=VER`, dnf `NAME-EVR.ARCH`), recommends and weak
//!   dependencies off, apt with `--no-remove` unless the resolution removed
//!   something. A rollback installs `NAME=VER` (`--allow-downgrades`) or
//!   `dnf downgrade NAME-VER`. No `dist-upgrade`, no `autoremove`; held apt
//!   packages are never changed (`-y` without `--allow-change-held-packages`).
//! - Configuration files the admin changed are kept (`--force-confold`);
//!   Ubuntu's `needrestart` is told not to restart services by itself.
//! - Before a change the installed versions are saved as package files
//!   (`apt-get download NAME=VER`, `dnf download`) under the run's
//!   directory, so a rollback works even when the repository no longer
//!   serves the old version. When saving fails the rollback falls back to
//!   the repository (`NAME=VER` with downgrades allowed).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kubeify_core::hostmaint::packages::{self, Upgradable};
use kubeify_core::hostmaint::version::{self, Format};

use super::host::{Cmd, Host};

/// Longest package operation.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(45 * 60);
/// Longest list refresh or query.
const QUERY_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// dnf: no weak dependencies (the apt equivalent is
/// `--no-install-recommends`).
const WEAK_DEPS_OFF: &str = "--setopt=install_weak_deps=False";

const APT_ENV: [(&str, &str); 5] = [
    ("DEBIAN_FRONTEND", "noninteractive"),
    ("APT_LISTCHANGES_FRONTEND", "none"),
    ("NEEDRESTART_MODE", "l"),
    ("NEEDRESTART_SUSPEND", "1"),
    ("UCF_FORCE_CONFFOLD", "1"),
];

/// Parses a version query's output.
type Parser = fn(&str) -> BTreeMap<String, String>;

/// A supported package manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    /// Debian, Ubuntu.
    Apt,
    /// RHEL family, Fedora.
    Dnf,
}

/// One package of a resolved transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Name (without an architecture qualifier).
    pub name: String,
    /// The name as the tool printed it when it carried an apt architecture
    /// qualifier (`libc6:i386`), else empty.
    pub qualified: String,
    /// The version the transaction installs (empty for a removal).
    pub version: String,
    /// The installed version it replaces (empty: new, or not shown).
    pub previous: String,
    /// Architecture (empty when not shown).
    pub arch: String,
    /// What happens to it.
    pub action: Action,
}

/// What a transaction does to a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Installed or upgraded (or reinstalled).
    Install,
    /// A new package pulled in as a dependency.
    Dependency,
    /// Downgraded.
    Downgrade,
    /// Removed (or replaced by an obsoleting package).
    Remove,
}

impl Change {
    /// Whether the transaction puts this package (version) on the host.
    #[must_use]
    pub fn installs(&self) -> bool {
        !matches!(self.action, Action::Remove)
    }
}

/// RPM architectures dnf prints.
const RPM_ARCHES: [&str; 10] = [
    "noarch", "x86_64", "aarch64", "i686", "ppc64le", "s390x", "armv7hl", "src", "riscv64", "i386",
];

/// `name.arch` → (`name`, `arch`) when the suffix is an RPM architecture.
fn split_rpm_arch(s: &str) -> (&str, &str) {
    match s.rsplit_once('.') {
        Some((n, a)) if RPM_ARCHES.contains(&a) && !n.is_empty() => (n, a),
        _ => (s, ""),
    }
}

/// A package to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Name.
    pub name: String,
    /// Exact version (`None`: the newest candidate).
    pub version: Option<String>,
}

/// Valid package name (no option injection: never starts with `-`).
#[must_use]
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.as_bytes()[0].is_ascii_alphanumeric()
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
}

/// Valid version string.
#[must_use]
pub fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.as_bytes()[0].is_ascii_alphanumeric()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._~:^".contains(&b))
}

impl Manager {
    /// Which manager the host has.
    pub fn detect(host: &dyn Host) -> Option<Self> {
        let has = |p: &str| host.exists(Path::new(p));
        if has("/usr/bin/apt-get") && has("/usr/bin/dpkg-query") {
            Some(Self::Apt)
        } else if has("/usr/bin/dnf") || has("/usr/bin/dnf5") {
            Some(Self::Dnf)
        } else {
            None
        }
    }

    /// `apt` or `dnf`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apt => "apt",
            Self::Dnf => "dnf",
        }
    }

    /// Version format.
    #[must_use]
    pub const fn format(self) -> Format {
        match self {
            Self::Apt => Format::Deb,
            Self::Dnf => Format::Rpm,
        }
    }

    fn cmd(self, argv: &[&str]) -> Cmd {
        match self {
            Self::Apt => Cmd::new(argv).env(&APT_ENV),
            Self::Dnf => Cmd::new(argv),
        }
    }

    fn apt_get(args: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = [
            "apt-get",
            "-q",
            "-o",
            "DPkg::Lock::Timeout=300",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        v.extend(args.iter().map(|s| (*s).to_owned()));
        v
    }

    /// Refreshes the package lists.
    ///
    /// # Errors
    ///
    /// The tool's last output lines.
    pub async fn refresh(self, host: &dyn Host) -> Result<(), String> {
        let cmd = match self {
            Self::Apt => Cmd {
                argv: Self::apt_get(&["update"]),
                ..self.cmd(&[])
            },
            Self::Dnf => self.cmd(&["dnf", "-q", "-y", "makecache"]),
        }
        .timeout(QUERY_TIMEOUT);
        let out = host.run(&cmd).await?;
        if out.success() {
            Ok(())
        } else {
            Err(format!("{} failed: {}", cmd.display(), out.tail()))
        }
    }

    /// Packages with newer candidates (security flagged).
    ///
    /// # Errors
    ///
    /// The tool failed.
    pub async fn upgradable(self, host: &dyn Host) -> Result<Vec<Upgradable>, String> {
        match self {
            Self::Apt => {
                let out = host
                    .run(
                        &self
                            .cmd(&["apt", "list", "--upgradable"])
                            .timeout(QUERY_TIMEOUT),
                    )
                    .await?;
                if !out.success() {
                    return Err(format!("apt list --upgradable failed: {}", out.tail()));
                }
                Ok(packages::parse_apt_upgradable(&out.stdout))
            }
            Self::Dnf => {
                let out = host
                    .run(
                        &self
                            .cmd(&["dnf", "-q", "check-update"])
                            .timeout(QUERY_TIMEOUT),
                    )
                    .await?;
                // 0: nothing to do, 100: updates available.
                if !matches!(out.code, Some(0 | 100)) {
                    return Err(format!("dnf check-update failed: {}", out.tail()));
                }
                let mut list = packages::parse_dnf_check_update(&out.stdout);
                let sec = host
                    .run(
                        &self
                            .cmd(&["dnf", "-q", "updateinfo", "list", "--security"])
                            .timeout(QUERY_TIMEOUT),
                    )
                    .await
                    .ok()
                    .filter(super::host::Output::success)
                    .map(|o| packages::parse_dnf_security(&o.stdout))
                    .unwrap_or_default();
                let names: Vec<String> = list.iter().map(|u| u.name.clone()).collect();
                let installed = self.installed(host, &names).await;
                for u in &mut list {
                    if let Some(a) = sec.get(&u.name) {
                        u.security = true;
                        u.advisories.clone_from(a);
                    }
                    if let Some(v) = installed.get(&u.name) {
                        u.current.clone_from(v);
                    }
                }
                Ok(list)
            }
        }
    }

    /// Installed versions of `names` (missing ones are left out).
    pub async fn installed(self, host: &dyn Host, names: &[String]) -> BTreeMap<String, String> {
        let names: Vec<&str> = names
            .iter()
            .map(String::as_str)
            .filter(|n| valid_name(n))
            .collect();
        if names.is_empty() {
            return BTreeMap::new();
        }
        let (mut argv, parse): (Vec<&str>, Parser) = match self {
            Self::Apt => (
                vec![
                    "dpkg-query",
                    "-W",
                    "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n",
                ],
                packages::parse_dpkg_query,
            ),
            Self::Dnf => (
                vec![
                    "rpm",
                    "-q",
                    "--qf",
                    "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n",
                ],
                packages::parse_rpm_query,
            ),
        };
        argv.push("--");
        argv.extend(names);
        match host.run(&Cmd::new(&argv).timeout(QUERY_TIMEOUT)).await {
            // Both exit non-zero when one of the names is not installed.
            Ok(out) => parse(&out.stdout),
            Err(_) => BTreeMap::new(),
        }
    }

    /// Saves package files of the installed versions under `dir` for a
    /// rollback; returns the names saved.
    pub async fn save(
        self,
        host: &dyn Host,
        dir: &Path,
        current: &BTreeMap<String, String>,
        log: &(dyn Fn(String) + Send + Sync),
    ) -> BTreeMap<String, PathBuf> {
        let mut saved = BTreeMap::new();
        if std::fs::create_dir_all(dir).is_err() {
            log(format!("cannot create {}", dir.display()));
            return saved;
        }
        for (name, ver) in current {
            if !valid_name(name) || !valid_version(ver) {
                continue;
            }
            let before: std::collections::BTreeSet<String> = host.list(dir).into_iter().collect();
            let cmd = match self {
                Self::Apt => self
                    .cmd(&["apt-get", "-q", "download", &format!("{name}={ver}")])
                    .cwd(dir),
                Self::Dnf => self.cmd(&[
                    "dnf",
                    "-q",
                    "download",
                    "--destdir",
                    &dir.to_string_lossy(),
                    &format!("{name}-{ver}"),
                ]),
            }
            .timeout(QUERY_TIMEOUT);
            match host.run(&cmd).await {
                Ok(o) if o.success() => {
                    let new = host
                        .list(dir)
                        .into_iter()
                        .find(|f| !before.contains(f) && file_is_package(f, name));
                    if let Some(f) = new {
                        saved.insert(name.clone(), dir.join(f));
                    }
                }
                Ok(o) => log(format!(
                    "cannot save {name} {ver} for a rollback (a rollback would use the repository): {}",
                    o.tail()
                )),
                Err(e) => log(format!("cannot save {name} {ver} for a rollback: {e}")),
            }
        }
        saved
    }

    /// Installs `targets` (newest candidates, or exact versions).
    ///
    /// # Errors
    ///
    /// The tool's last output lines.
    pub async fn install(
        self,
        host: &dyn Host,
        targets: &[Target],
        allow_downgrade: bool,
        log: &(dyn Fn(String) + Send + Sync),
    ) -> Result<(), String> {
        if targets.is_empty() {
            return Ok(());
        }
        for cmd in self.commands(host, targets, allow_downgrade).await? {
            let cmd = cmd.timeout(INSTALL_TIMEOUT);
            log(format!("$ {}", cmd.display()));
            let out = host.run(&cmd).await?;
            for line in out.stdout.lines().chain(out.stderr.lines()) {
                if !line.trim().is_empty() {
                    log(line.to_owned());
                }
            }
            if !out.success() {
                return Err(format!("{} failed: {}", cmd.display(), out.tail()));
            }
        }
        Ok(())
    }

    /// The commands that install `targets`.
    async fn commands(
        self,
        host: &dyn Host,
        targets: &[Target],
        allow_downgrade: bool,
    ) -> Result<Vec<Cmd>, String> {
        for t in targets {
            if !valid_name(&t.name) || t.version.as_deref().is_some_and(|v| !valid_version(v)) {
                return Err(format!("invalid package {}", t.name));
            }
        }
        Ok(match self {
            Self::Apt => {
                let mut args: Vec<String> = vec![
                    "install".into(),
                    "-y".into(),
                    "--only-upgrade".into(),
                    "--no-install-recommends".into(),
                ];
                if allow_downgrade {
                    args.push("--allow-downgrades".into());
                }
                args.extend(targets.iter().map(|t| match &t.version {
                    Some(v) => format!("{}={v}", t.name),
                    None => t.name.clone(),
                }));
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                vec![Cmd {
                    argv: Self::apt_get(&refs),
                    ..self.cmd(&[])
                }]
            }
            Self::Dnf => {
                let names: Vec<String> = targets.iter().map(|t| t.name.clone()).collect();
                let installed = self.installed(host, &names).await;
                let (mut up, mut exact, mut down) = (Vec::new(), Vec::new(), Vec::new());
                for t in targets {
                    match &t.version {
                        None => up.push(t.name.clone()),
                        Some(v) => {
                            let spec = format!("{}-{v}", t.name);
                            let older = installed.get(&t.name).is_some_and(|cur| {
                                version::compare_rpm(v, cur) == std::cmp::Ordering::Less
                            });
                            if older {
                                down.push(spec);
                            } else {
                                exact.push(spec);
                            }
                        }
                    }
                }
                if !down.is_empty() && !allow_downgrade {
                    return Err(format!(
                        "{} would be downgraded; downgrades are not allowed here",
                        down.join(", ")
                    ));
                }
                let mut v = Vec::new();
                for (verb, list) in [("upgrade", up), ("install", exact), ("downgrade", down)] {
                    if list.is_empty() {
                        continue;
                    }
                    let mut argv = vec![
                        "dnf".to_owned(),
                        "-y".into(),
                        WEAK_DEPS_OFF.into(),
                        verb.into(),
                    ];
                    argv.extend(list);
                    v.push(Cmd {
                        argv,
                        ..Cmd::new(&["dnf"])
                    });
                }
                v
            }
        })
    }

    /// What installing `targets` would change, dependencies included,
    /// without changing anything: `apt-get -s` (simulate) or `dnf
    /// --assumeno` (the transaction table, then "Operation aborted").
    ///
    /// # Errors
    ///
    /// The tool failed, or its output could not be read completely (fails
    /// closed: an unrecognized transaction is never taken as empty).
    pub async fn resolve(
        self,
        host: &dyn Host,
        targets: &[Target],
        allow_downgrade: bool,
    ) -> Result<Vec<Change>, String> {
        let mut out: Vec<Change> = Vec::new();
        for cmd in self.commands(host, targets, allow_downgrade).await? {
            let mut cmd = cmd.timeout(QUERY_TIMEOUT);
            match self {
                // `-s` right after `apt-get`: nothing is downloaded or changed.
                Self::Apt => cmd.argv.insert(1, "-s".into()),
                // `--assumeno` instead of `-y`: the transaction is resolved
                // and shown, then answered "no".
                Self::Dnf => {
                    cmd.argv.retain(|a| a != "-y");
                    cmd.argv.insert(1, "--assumeno".into());
                }
            }
            let res = host.run(&cmd).await?;
            let text = format!("{}\n{}", res.stdout, res.stderr);
            let rows = match self {
                Self::Apt if res.success() => parse_apt_simulation(&res.stdout),
                // A non-empty transaction is answered "no" (exit 1).
                Self::Dnf if !res.success() && text.contains("Operation aborted") => {
                    match parse_dnf_transaction(&res.stdout) {
                        Ok(rows) if rows.is_empty() => Err(
                            "dnf showed a transaction but no package of it could be read".into(),
                        ),
                        other => other,
                    }
                }
                Self::Dnf if res.success() => parse_dnf_transaction(&res.stdout),
                _ => return Err(format!("{} failed: {}", cmd.display(), res.tail())),
            }
            .map_err(|e| format!("{}: {e}", cmd.display()))?;
            for r in rows {
                if !out.contains(&r) {
                    out.push(r);
                }
            }
        }
        Ok(out)
    }

    /// Installs exactly a resolved forward transaction: every package it
    /// installs pinned to the version it resolved, recommends / weak
    /// dependencies off; apt also refuses any removal the resolution did
    /// not show (`--no-remove`) and never changes held packages. New
    /// dependencies are marked automatically installed again afterwards
    /// (pinning names them on the command line).
    ///
    /// # Errors
    ///
    /// The tool's last output lines.
    pub async fn install_resolved(
        self,
        host: &dyn Host,
        resolved: &[Change],
        log: &(dyn Fn(String) + Send + Sync),
    ) -> Result<(), String> {
        let installs: Vec<&Change> = resolved.iter().filter(|c| c.installs()).collect();
        if installs.is_empty() {
            return Ok(());
        }
        for c in &installs {
            if !valid_name(&c.name) || !valid_version(&c.version) {
                return Err(format!("invalid package in the transaction: {}", c.name));
            }
        }
        let cmd = match self {
            Self::Apt => {
                let mut args: Vec<String> = vec![
                    "install".into(),
                    "-y".into(),
                    "--no-install-recommends".into(),
                ];
                if !resolved.iter().any(|c| c.action == Action::Remove) {
                    args.push("--no-remove".into());
                }
                args.extend(installs.iter().map(|c| {
                    let name = if c.qualified.is_empty() {
                        &c.name
                    } else {
                        &c.qualified
                    };
                    format!("{name}={}", c.version)
                }));
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                Cmd {
                    argv: Self::apt_get(&refs),
                    ..self.cmd(&[])
                }
            }
            Self::Dnf => {
                let mut argv: Vec<String> = vec![
                    "dnf".into(),
                    "-y".into(),
                    WEAK_DEPS_OFF.into(),
                    "install".into(),
                ];
                for c in &installs {
                    if !RPM_ARCHES.contains(&c.arch.as_str()) {
                        return Err(format!("no architecture for {} in the transaction", c.name));
                    }
                    argv.push(format!("{}-{}.{}", c.name, c.version, c.arch));
                }
                Cmd {
                    argv,
                    ..self.cmd(&[])
                }
            }
        }
        .timeout(INSTALL_TIMEOUT);
        log(format!("$ {}", cmd.display()));
        let out = host.run(&cmd).await?;
        for line in out.stdout.lines().chain(out.stderr.lines()) {
            if !line.trim().is_empty() {
                log(line.to_owned());
            }
        }
        if !out.success() {
            return Err(format!("{} failed: {}", cmd.display(), out.tail()));
        }
        let deps: Vec<String> = installs
            .iter()
            .filter(|c| c.action == Action::Dependency)
            .map(|c| c.name.clone())
            .collect();
        if !deps.is_empty() {
            let mut argv: Vec<String> = match self {
                Self::Apt => vec!["apt-mark".into(), "auto".into()],
                // dnf 5 `mark dependency`, dnf 4 `mark remove` (unmark as
                // installed by the user).
                Self::Dnf if host.exists(Path::new("/usr/bin/dnf5")) => {
                    vec![
                        "dnf".into(),
                        "-q".into(),
                        "mark".into(),
                        "dependency".into(),
                    ]
                }
                Self::Dnf => vec!["dnf".into(), "-q".into(), "mark".into(), "remove".into()],
            };
            argv.extend(deps);
            let mark = Cmd {
                argv,
                ..self.cmd(&[])
            }
            .timeout(QUERY_TIMEOUT);
            match host.run(&mark).await {
                Ok(o) if o.success() => {}
                Ok(o) => log(format!(
                    "{} failed (the new dependencies stay marked as installed by hand): {}",
                    mark.display(),
                    o.tail()
                )),
                Err(e) => log(format!("{} failed: {e}", mark.display())),
            }
        }
        Ok(())
    }

    /// Installs saved package files (rollback).
    ///
    /// # Errors
    ///
    /// The tool's last output lines.
    pub async fn install_files(
        self,
        host: &dyn Host,
        files: &[PathBuf],
        log: &(dyn Fn(String) + Send + Sync),
    ) -> Result<(), String> {
        if files.is_empty() {
            return Ok(());
        }
        let paths: Vec<String> = files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let cmd = match self {
            Self::Apt => {
                let mut args = vec!["install", "-y", "--allow-downgrades"];
                args.extend(paths.iter().map(String::as_str));
                Cmd {
                    argv: Self::apt_get(&args),
                    ..self.cmd(&[])
                }
            }
            Self::Dnf => {
                let mut argv = vec!["dnf", "-y", "downgrade"];
                argv.extend(paths.iter().map(String::as_str));
                self.cmd(&argv)
            }
        }
        .timeout(INSTALL_TIMEOUT);
        log(format!("$ {}", cmd.display()));
        let out = host.run(&cmd).await?;
        for line in out.stdout.lines().chain(out.stderr.lines()) {
            if !line.trim().is_empty() {
                log(line.to_owned());
            }
        }
        if out.success() {
            Ok(())
        } else {
            Err(format!("{} failed: {}", cmd.display(), out.tail()))
        }
    }

    /// Whether a reboot is pending, why, and the newest installed kernel.
    pub async fn reboot_state(self, host: &dyn Host, running: &str) -> (bool, Vec<String>, String) {
        let mut reasons = Vec::new();
        let newest = newest_kernel(host, self.format()).unwrap_or_default();
        if !newest.is_empty() && !running.is_empty() && newest != running {
            reasons.push(format!(
                "kernel {newest} is installed; {running} is running"
            ));
        }
        match self {
            Self::Apt => {
                if host.exists(Path::new("/run/reboot-required")) {
                    let pkgs = host
                        .read(Path::new("/run/reboot-required.pkgs"))
                        .unwrap_or_default();
                    let mut list: Vec<&str> = pkgs
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .collect();
                    list.sort_unstable();
                    list.dedup();
                    if list.is_empty() {
                        reasons.push("the system asks for a reboot (/run/reboot-required)".into());
                    } else {
                        reasons.push(format!(
                            "updated packages need a reboot: {}",
                            list.join(", ")
                        ));
                    }
                }
            }
            Self::Dnf => {
                let cmd = Cmd::new(&["dnf", "-q", "needs-restarting", "-r"])
                    .timeout(Duration::from_secs(120));
                if let Ok(out) = host.run(&cmd).await
                    && out.code == Some(1)
                {
                    reasons.push("dnf needs-restarting reports that a reboot is required".into());
                }
            }
        }
        reasons.dedup();
        (!reasons.is_empty(), reasons, newest)
    }
}

/// The rows of `apt-get -s` (`Inst NAME [OLD] (NEW SUITE [ARCH])`, `Remv
/// NAME [OLD]`, `Purg NAME [OLD]`), checked against its summary line
/// (`N upgraded, N newly installed, [N reinstalled, ][N downgraded, ]N to
/// remove and N not upgraded.`).
///
/// # Errors
///
/// A row that cannot be read, no summary line, or rows that do not add up
/// to the summary (fails closed).
pub fn parse_apt_simulation(out: &str) -> Result<Vec<Change>, String> {
    let mut rows = Vec::new();
    let mut summary: Option<(u64, u64)> = None;
    for line in out.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some(verb @ ("Inst" | "Remv" | "Purg")) => {
                let raw = it
                    .next()
                    .ok_or_else(|| format!("unreadable apt-get line: {line}"))?;
                let (name, qual) = match raw.split_once(':') {
                    Some((n, a)) => (n, a),
                    None => (raw, ""),
                };
                if !valid_name(name) {
                    return Err(format!("unreadable apt-get line: {line}"));
                }
                let rest: Vec<&str> = it.collect();
                let previous = rest
                    .first()
                    .and_then(|t| t.strip_prefix('[')?.strip_suffix(']'))
                    .unwrap_or_default();
                let (action, version, arch) = if verb == "Inst" {
                    let at = rest
                        .iter()
                        .position(|t| t.starts_with('('))
                        .ok_or_else(|| format!("unreadable apt-get line: {line}"))?;
                    let version = &rest[at][1..];
                    if !valid_version(version) {
                        return Err(format!("unreadable apt-get line: {line}"));
                    }
                    // `[amd64])` closes the parenthesis.
                    let arch = rest[at..]
                        .iter()
                        .find_map(|t| t.strip_prefix('[')?.strip_suffix("])"))
                        .unwrap_or(qual);
                    let action = if previous.is_empty() {
                        Action::Dependency
                    } else if version::compare_deb(version, previous).is_lt() {
                        Action::Downgrade
                    } else {
                        Action::Install
                    };
                    (action, version.to_owned(), arch.to_owned())
                } else {
                    (Action::Remove, String::new(), qual.to_owned())
                };
                rows.push(Change {
                    name: name.to_owned(),
                    qualified: if qual.is_empty() {
                        String::new()
                    } else {
                        raw.to_owned()
                    },
                    version,
                    previous: previous.to_owned(),
                    arch,
                    action,
                });
            }
            _ if line.contains(" upgraded, ") && line.contains(" to remove and ") => {
                summary = Some(apt_summary(line)?);
            }
            _ => {}
        }
    }
    let (changed, removed) = summary.ok_or("apt-get printed no transaction summary")?;
    let inst = rows.iter().filter(|r| r.installs()).count() as u64;
    let remv = rows.len() as u64 - inst;
    if (inst, remv) != (changed, removed) {
        return Err(format!(
            "the transaction rows ({inst} installed, {remv} removed) do not match apt-get's summary ({changed}, {removed})"
        ));
    }
    Ok(rows)
}

/// `(installed + upgraded + reinstalled + downgraded, removed)` of apt's
/// summary line.
fn apt_summary(line: &str) -> Result<(u64, u64), String> {
    let (mut changed, mut removed) = (0, 0);
    let bad = || format!("unreadable apt-get summary: {line}");
    let line = line.trim().trim_end_matches('.');
    for part in line.split(", ").flat_map(|p| p.split(" and ")) {
        let (n, what) = part.trim().split_once(' ').ok_or_else(bad)?;
        let n: u64 = n.parse().map_err(|_| bad())?;
        match what {
            "upgraded" | "newly installed" | "reinstalled" | "downgraded" => changed += n,
            "to remove" => removed += n,
            "not upgraded" | "not fully installed or removed" => {}
            _ => return Err(bad()),
        }
    }
    Ok((changed, removed))
}

/// Where a dnf transaction table line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnfPart {
    /// Before the table or between known parts.
    Outside,
    /// Rows of a section: what they do.
    Rows(Action),
    /// The summary (`Transaction Summary`).
    Summary,
    /// dnf 5's repository loading lines.
    Loading,
}

/// The rows of a dnf (4 or 5) transaction table: the sections "Installing",
/// "Upgrading", "Downgrading", "Reinstalling", "Removing" and their
/// "… dependencies" / "… dependent packages" variants, with the packages
/// they replace (`replacing NAME.ARCH EVR` in dnf 4, `replacing NAME ARCH
/// EVR REPO SIZE` in dnf 5) as removals.
///
/// # Errors
///
/// A section dnf might list changes under that is not one of these, or a
/// row that cannot be read (fails closed).
pub fn parse_dnf_transaction(out: &str) -> Result<Vec<Change>, String> {
    let mut rows: Vec<Change> = Vec::new();
    let mut part = DnfPart::Outside;
    let mut wrapped: Option<String> = None;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            if let Some(n) = wrapped.take() {
                return Err(format!("dnf row of {n} is incomplete"));
            }
            part = if t.starts_with("Transaction Summary") {
                DnfPart::Summary
            } else if t == "Updating and loading repositories:" {
                DnfPart::Loading
            } else if let Some(h) = t.strip_suffix(':') {
                dnf_section(h).map_or_else(
                    || Err(format!("unrecognized dnf transaction section \"{t}\"")),
                    |a| Ok(DnfPart::Rows(a)),
                )?
            } else {
                // The table header (dnf 5), rules, messages, dnf 4's summary
                // lines.
                DnfPart::Outside
            };
            continue;
        }
        let action = match part {
            DnfPart::Summary | DnfPart::Loading => continue,
            // dnf 4's table header is indented.
            DnfPart::Outside if t.starts_with("Package ") => continue,
            DnfPart::Outside => return Err(format!("unrecognized dnf output: {t}")),
            DnfPart::Rows(a) => a,
        };
        let mut tokens: Vec<String> = t.split_whitespace().map(str::to_owned).collect();
        if tokens.first().map(String::as_str) == Some("replacing") {
            let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
            // dnf 4: `replacing  runc.x86_64 4:1.1.12-1.el9`;
            // dnf 5: `replacing moby-engine x86_64 27.3.1-1.fc41 updates 89 MiB`.
            let (name, arch, version) = match tokens.as_slice() {
                [_, na, evr] => {
                    let (n, a) = split_rpm_arch(na);
                    (n, a, *evr)
                }
                [_, n, a, evr, ..] if RPM_ARCHES.contains(a) => (*n, *a, *evr),
                _ => return Err(format!("unreadable dnf row: {t}")),
            };
            if !valid_name(name) || arch.is_empty() || !valid_version(version) {
                return Err(format!("unreadable dnf row: {t}"));
            }
            rows.push(Change {
                name: name.to_owned(),
                qualified: String::new(),
                version: String::new(),
                previous: version.to_owned(),
                arch: arch.to_owned(),
                action: Action::Remove,
            });
            continue;
        }
        // A long name wraps: the rest of its row is on the next line.
        if let Some(n) = wrapped.take() {
            tokens.insert(0, n);
        } else if tokens.len() == 1 {
            wrapped = tokens.pop();
            continue;
        }
        let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
        let [name, arch, version, _repo, ..] = tokens.as_slice() else {
            return Err(format!("unreadable dnf row: {t}"));
        };
        if !valid_name(name) || !RPM_ARCHES.contains(arch) || !valid_version(version) {
            return Err(format!("unreadable dnf row: {t}"));
        }
        let remove = action == Action::Remove;
        rows.push(Change {
            name: (*name).to_owned(),
            qualified: String::new(),
            version: if remove {
                String::new()
            } else {
                (*version).to_owned()
            },
            previous: if remove {
                (*version).to_owned()
            } else {
                String::new()
            },
            arch: (*arch).to_owned(),
            action,
        });
    }
    if let Some(n) = wrapped {
        return Err(format!("dnf row of {n} is incomplete"));
    }
    Ok(rows)
}

/// The action of a dnf table section (`None`: not a known section).
fn dnf_section(header: &str) -> Option<Action> {
    Some(match header {
        "Installing" | "Upgrading" | "Reinstalling" => Action::Install,
        "Installing dependencies" | "Installing weak dependencies" => Action::Dependency,
        "Downgrading" => Action::Downgrade,
        "Removing" | "Removing dependent packages" | "Removing unused dependencies" => {
            Action::Remove
        }
        _ => return None,
    })
}

/// A downloaded package file of `name` (`name_1.2_amd64.deb`,
/// `name-1.2-1.el9.x86_64.rpm`).
fn file_is_package(file: &str, name: &str) -> bool {
    (file.ends_with(".deb") && file.starts_with(&format!("{name}_")))
        || (file.ends_with(".rpm") && file.starts_with(&format!("{name}-")))
}

/// The newest kernel in `/boot` (`vmlinuz-<release>`; rescue images
/// skipped).
pub fn newest_kernel(host: &dyn Host, format: Format) -> Option<String> {
    host.list(Path::new("/boot"))
        .into_iter()
        .filter_map(|f| f.strip_prefix("vmlinuz-").map(str::to_owned))
        .filter(|r| !r.contains("rescue"))
        .max_by(|a, b| version::compare(format, &kernel_key(a), &kernel_key(b)))
}

/// A kernel release compared as a version (`6.12.48+deb13-amd64` →
/// `6.12.48+deb13`).
fn kernel_key(release: &str) -> String {
    let r = release
        .trim_end_matches("-amd64")
        .trim_end_matches("-arm64")
        .trim_end_matches("-generic")
        .trim_end_matches(".x86_64")
        .trim_end_matches(".aarch64");
    r.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_versions_are_checked() {
        assert!(valid_name("containerd.io"));
        assert!(valid_name("libstdc++6"));
        assert!(!valid_name("-o"));
        assert!(!valid_name("foo bar"));
        assert!(!valid_name("a;b"));
        assert!(valid_version("5:29.1.3-1~debian.13~trixie"));
        assert!(valid_version("1.0^git1"));
        assert!(!valid_version("--allow"));
        assert!(!valid_version("1.0 2"));
    }

    #[test]
    fn package_files() {
        assert!(file_is_package(
            "docker-ce_5%3a29.0.0-1~debian.13~trixie_amd64.deb",
            "docker-ce"
        ));
        assert!(!file_is_package(
            "docker-ce-cli_5%3a29.0.0_amd64.deb",
            "docker-ce"
        ));
        assert!(file_is_package(
            "containerd.io-1.7.28-1.el9.x86_64.rpm",
            "containerd.io"
        ));
    }

    #[test]
    fn kernel_keys() {
        assert_eq!(kernel_key("6.12.48+deb13-amd64"), "6.12.48+deb13");
        assert_eq!(
            kernel_key("5.14.0-427.16.1.el9_4.x86_64"),
            "5.14.0-427.16.1.el9_4"
        );
    }

    fn names(rows: &[Change]) -> Vec<(&str, &str, Action)> {
        rows.iter()
            .map(|r| (r.name.as_str(), r.version.as_str(), r.action))
            .collect()
    }

    /// `apt-get -s install --only-upgrade …` on Debian 13 (summary first,
    /// a foreign-architecture qualifier, a trailing `[]`, a removal).
    const APT_SIM: &str = "NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
      Keep also in mind that locking is deactivated,
      so don't depend on the relevance to the real current situation!
Reading package lists...
Building dependency tree...
Reading state information...
The following additional packages will be installed:
  openssl-provider-legacy runc
The following packages will be REMOVED:
  docker.io
The following NEW packages will be installed:
  openssl-provider-legacy
The following packages will be upgraded:
  libssl3t64 libssl3t64:i386 runc
3 upgraded, 1 newly installed, 1 to remove and 41 not upgraded.
Remv docker.io [26.1.5+dfsg1-9]
Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64]) []
Inst libssl3t64:i386 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [i386])
Inst openssl-provider-legacy (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Inst runc [1.1.15+ds1-2] (1.1.15+ds1-2+b1 Debian:13/stable, Debian:13/stable-updates [amd64])
Conf libssl3t64 (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Conf libssl3t64:i386 (3.5.1-1+deb13u1 Debian-Security:13/stable-security [i386])
Conf openssl-provider-legacy (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Conf runc (1.1.15+ds1-2+b1 Debian:13/stable [amd64])
";

    #[test]
    fn apt_simulation_rows_with_versions() {
        let rows = parse_apt_simulation(APT_SIM).unwrap();
        assert_eq!(
            names(&rows),
            vec![
                ("docker.io", "", Action::Remove),
                ("libssl3t64", "3.5.1-1+deb13u1", Action::Install),
                ("libssl3t64", "3.5.1-1+deb13u1", Action::Install),
                (
                    "openssl-provider-legacy",
                    "3.5.1-1+deb13u1",
                    Action::Dependency
                ),
                ("runc", "1.1.15+ds1-2+b1", Action::Install),
            ]
        );
        assert_eq!(rows[1].qualified, "");
        assert_eq!(rows[1].arch, "amd64");
        assert_eq!(rows[2].qualified, "libssl3t64:i386");
        assert_eq!(rows[2].arch, "i386");
        assert_eq!(rows[4].previous, "1.1.15+ds1-2");
        assert_eq!(rows[0].previous, "26.1.5+dfsg1-9");
        // Nothing to do.
        let none = "Reading package lists...
Building dependency tree...
Reading state information...
curl is already the newest version (8.14.1-2+deb13u1).
0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.
";
        assert!(parse_apt_simulation(none).unwrap().is_empty());
        // A downgrade (rollback simulation).
        let down = "The following packages will be DOWNGRADED:
  curl
0 upgraded, 0 newly installed, 1 downgraded, 0 to remove and 0 not upgraded.
Inst curl [8.14.1-2+deb13u1] (8.14.1-2 Debian:13/stable [amd64])
Conf curl (8.14.1-2 Debian:13/stable [amd64])
";
        assert_eq!(
            names(&parse_apt_simulation(down).unwrap()),
            vec![("curl", "8.14.1-2", Action::Downgrade)]
        );
    }

    /// Output that cannot be read completely is an error, never an empty
    /// transaction (Sol R2 #3).
    #[test]
    fn apt_simulation_fails_closed() {
        // No summary.
        assert!(parse_apt_simulation("Inst runc [1] (2 Debian:13/stable [amd64])\n").is_err());
        assert!(parse_apt_simulation("E: Unable to locate package nope\n").is_err());
        // A row the summary counts but that was not recognized.
        let missing = "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst  runc
";
        assert!(parse_apt_simulation(missing).is_err());
        let uncounted = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst runc [1] (2 Debian:13/stable [amd64])
";
        assert!(parse_apt_simulation(uncounted).is_err());
        let odd = "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst runc [1] 2 Debian:13/stable
";
        assert!(parse_apt_simulation(odd).is_err());
        assert!(
            parse_apt_simulation(
                "1 upgraded, 0 newly installed, 2 sideways, 0 to remove and 0 not upgraded.\n"
            )
            .is_err()
        );
    }

    /// `dnf --assumeno install …` on Rocky Linux 9 (dnf 4): an obsoleting
    /// package replaces `runc` (`replacing runc.x86_64 …`), a wrapped long
    /// name.
    const DNF4: &str =
        "Last metadata expiration check: 0:12:41 ago on Wed 10 Dec 2026 09:14:02 AM UTC.
Dependencies resolved.
================================================================================
 Package             Arch     Version                Repository           Size
================================================================================
Installing:
 containerd.io       x86_64   1.7.29-3.1.el9         docker-ce-stable     43 M
     replacing  runc.x86_64 4:1.1.12-1.el9
Upgrading:
 openssl             x86_64   1:3.0.7-27.el9         baseos              1.2 M
 openssl-libs        x86_64   1:3.0.7-27.el9         baseos              2.1 M
Installing dependencies:
 container-selinux   noarch   3:2.229.0-1.el9        appstream            58 k
Installing weak dependencies:
 a-very-long-package-name-that-wraps-the-column
                     noarch   1.0-1.el9              appstream            10 k

Transaction Summary
================================================================================
Install  4 Packages
Upgrade  2 Packages

Total download size: 47 M
Operation aborted.
";

    /// The same on Fedora 41 (dnf 5): `replacing` rows carry the arch in a
    /// column, also for the upgraded package's old version.
    const DNF5: &str = "Updating and loading repositories:
 Fedora 41 - x86_64 - Updates           100% |  10.3 KiB/s |   6.0 KiB |  00m01s
Repositories loaded.
Package                     Arch   Version                     Repository      Size
Upgrading:
 moby-engine                x86_64 27.5.1-1.fc41               updates     90.0 MiB
   replacing moby-engine    x86_64 27.3.1-1.fc41               updates     89.0 MiB
Installing:
 containerd                 x86_64 1.7.29-1.fc41               updates     70.0 MiB
   replacing runc           x86_64 2:1.1.15-1.fc41             updates     11.0 MiB
Installing dependencies:
 libbpf                     x86_64 2:1.4.7-1.fc41              updates    500.0 KiB

Transaction Summary:
 Installing:         2 packages
 Upgrading:          1 package
 Replacing:          2 packages

Total size of inbound packages is 160 MiB. Need to download 160 MiB.
After this operation, 12 MiB extra will be used (install 170 MiB, remove 158 MiB).
Operation aborted by the user.
";

    /// Sol R2 #3: dnf 4 prints `replacing NAME.ARCH`; the arch suffix is
    /// stripped so the runtime classifier sees `runc`.
    #[test]
    fn dnf_transaction_tables() {
        let rows = parse_dnf_transaction(DNF4).unwrap();
        assert_eq!(
            names(&rows),
            vec![
                ("containerd.io", "1.7.29-3.1.el9", Action::Install),
                ("runc", "", Action::Remove),
                ("openssl", "1:3.0.7-27.el9", Action::Install),
                ("openssl-libs", "1:3.0.7-27.el9", Action::Install),
                ("container-selinux", "3:2.229.0-1.el9", Action::Dependency),
                (
                    "a-very-long-package-name-that-wraps-the-column",
                    "1.0-1.el9",
                    Action::Dependency
                ),
            ]
        );
        assert_eq!(rows[1].arch, "x86_64");
        assert_eq!(rows[1].previous, "4:1.1.12-1.el9");
        assert_eq!(rows[5].arch, "noarch");
        let all: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            kubeify_core::hostmaint::packages::runtime_packages(&all),
            vec!["containerd.io", "runc"]
        );

        let rows = parse_dnf_transaction(DNF5).unwrap();
        assert_eq!(
            names(&rows),
            vec![
                ("moby-engine", "27.5.1-1.fc41", Action::Install),
                ("moby-engine", "", Action::Remove),
                ("containerd", "1.7.29-1.fc41", Action::Install),
                ("runc", "", Action::Remove),
                ("libbpf", "2:1.4.7-1.fc41", Action::Dependency),
            ]
        );
        assert!(
            parse_dnf_transaction("Dependencies resolved.\nNothing to do.\nComplete!\n")
                .unwrap()
                .is_empty()
        );
        // Names that merely contain a dot keep it.
        assert_eq!(split_rpm_arch("containerd.io"), ("containerd.io", ""));
        assert_eq!(
            split_rpm_arch("containerd.io.x86_64"),
            ("containerd.io", "x86_64")
        );
    }

    #[test]
    fn dnf_transaction_fails_closed() {
        // A section the parser does not know may hold changes.
        let skipping = "Dependencies resolved.
Upgrading:
 openssl-libs        x86_64   1:3.0.7-27.el9         baseos              2.1 M
Skipping packages with conflicts:
(add '--best --allowerasing' to command line to force their upgrade):
 runc                x86_64   4:1.1.13-1.el9         appstream           3.1 M
";
        assert!(parse_dnf_transaction(skipping).is_err());
        let module = "Installing module profiles:
 nodejs/common
";
        assert!(parse_dnf_transaction(module).is_err());
        // Rows that cannot be read.
        for bad in [
            "Upgrading:\n openssl-libs 1:3.0.7-27.el9 baseos 2.1 M\n",
            "Upgrading:\n openssl-libs x86_64\n",
            "Installing:\n containerd.io x86_64 1.7.29 docker\n     replacing runc\n",
            "Installing:\n a-wrapped-name-without-its-row\n",
            " something indented outside the table\n",
        ] {
            assert!(parse_dnf_transaction(bad).is_err(), "{bad}");
        }
    }
}
