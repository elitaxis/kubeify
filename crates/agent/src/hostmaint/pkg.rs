//! apt and dnf, driven non-interactively.
//!
//! - Only named packages change: apt `install --only-upgrade NAME[=VER]`,
//!   dnf `upgrade NAME` / `install NAME-VER` / `downgrade NAME-VER`. No
//!   `dist-upgrade`, no `autoremove`.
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
                let mut args: Vec<String> =
                    vec!["install".into(), "-y".into(), "--only-upgrade".into()];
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
                    let mut argv = vec!["dnf".to_owned(), "-y".into(), verb.into()];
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

    /// The packages installing `targets` would change, dependencies
    /// included, without changing anything: `apt-get -s` (simulate) or
    /// `dnf --assumeno` (the transaction table, then "Operation aborted").
    ///
    /// # Errors
    ///
    /// The tool failed or its output could not be read.
    pub async fn resolve(
        self,
        host: &dyn Host,
        targets: &[Target],
        allow_downgrade: bool,
    ) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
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
            let names = match self {
                Self::Apt if res.success() => parse_apt_simulation(&res.stdout),
                Self::Dnf if res.success() || text.contains("Operation aborted") => {
                    parse_dnf_transaction(&res.stdout)
                }
                _ => return Err(format!("{} failed: {}", cmd.display(), res.tail())),
            };
            out.extend(names);
        }
        out.sort();
        out.dedup();
        Ok(out)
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

/// A downloaded package file of `name` (`name_1.2_amd64.deb`,
/// `name-1.2-1.el9.x86_64.rpm`).
/// Package names `apt-get -s` would install, upgrade, downgrade or remove
/// (`Inst NAME [OLD] (NEW …)`, `Remv NAME [OLD]`; an architecture
/// qualifier is dropped).
#[must_use]
pub fn parse_apt_simulation(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            match it.next()? {
                "Inst" | "Remv" | "Purg" => it.next(),
                _ => None,
            }
        })
        .map(|n| n.split_once(':').map_or(n, |(n, _)| n).to_owned())
        .collect()
}

/// Package names in a dnf (4 or 5) transaction table: the rows under
/// "Installing:", "Upgrading:", "Downgrading:", "Removing:", "Reinstalling:",
/// "Obsoleting:" and their "… dependencies:" variants, plus the packages
/// they replace.
#[must_use]
pub fn parse_dnf_transaction(out: &str) -> Vec<String> {
    const SECTIONS: [&str; 7] = [
        "Installing",
        "Upgrading",
        "Downgrading",
        "Removing",
        "Reinstalling",
        "Obsoleting",
        "Replacing",
    ];
    let mut names = Vec::new();
    let mut inside = false;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            // A section header, the table's header, a rule or the summary.
            inside = t.ends_with(':') && SECTIONS.iter().any(|s| t.starts_with(s));
            continue;
        }
        if !inside {
            continue;
        }
        let mut it = t.split_whitespace();
        let name = match it.next() {
            Some("replacing") => it.next(),
            other => other,
        };
        // A wrapped long name puts the architecture (and the rest of the
        // row) on the next line.
        const ARCHES: [&str; 9] = [
            "noarch", "x86_64", "aarch64", "i686", "ppc64le", "s390x", "armv7hl", "src", "riscv64",
        ];
        if let Some(n) = name.filter(|n| valid_name(n) && !ARCHES.contains(n)) {
            names.push(n.to_owned());
        }
    }
    names
}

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

    #[test]
    fn apt_simulation_lists_dependencies() {
        let out = "Reading package lists...
Building dependency tree...
The following packages will be upgraded:
  libssl3t64 runc
Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
Inst runc:amd64 [1.1.15] (1.1.15+ds1-2+b1 Debian:13/stable [amd64]) []
Remv docker.io [26.1.5+dfsg1-9]
Conf libssl3t64 (3.5.1-1+deb13u1 Debian-Security:13/stable-security [amd64])
";
        assert_eq!(
            parse_apt_simulation(out),
            vec!["libssl3t64", "runc", "docker.io"]
        );
    }

    #[test]
    fn dnf_transaction_tables() {
        let dnf4 = "Last metadata expiration check: 0:01:02 ago.
Dependencies resolved.
================================================================================
 Package             Arch     Version                Repository           Size
================================================================================
Upgrading:
 openssl-libs        x86_64   1:3.0.7-27.el9         baseos              2.1 M
Upgrading dependencies:
 containerd.io       x86_64   1.7.29-3.1.el9         docker-ce-stable     43 M
Installing weak dependencies:
 a-very-long-package-name-that-wraps
                     noarch   1.0-1.el9              appstream            10 k

Transaction Summary
================================================================================
Upgrade  2 Packages

Operation aborted.
";
        assert_eq!(
            parse_dnf_transaction(dnf4),
            vec![
                "openssl-libs",
                "containerd.io",
                "a-very-long-package-name-that-wraps"
            ]
        );
        let dnf5 = "Package              Arch   Version        Repository      Size
Upgrading:
 moby-engine         x86_64 27.5.1-1.fc41  updates      90.0 MiB
   replacing moby-engine x86_64 27.3.1-1.fc41 updates 89.0 MiB
Transaction Summary:
 Upgrading:          1 package
Operation aborted by the user.
";
        assert_eq!(
            parse_dnf_transaction(dnf5),
            vec!["moby-engine", "moby-engine"]
        );
        assert!(parse_dnf_transaction("Dependencies resolved.\nNothing to do.\n").is_empty());
    }
}
