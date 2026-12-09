//! Installing missing prerequisites, after asking.
//!
//! [`plan`] turns the preflight's fixable rows into [`Remedy`]s: plain data
//! that says what will be installed, from where (repository URL and pinned
//! signing-key fingerprint) and why, plus the exact [`Action`]s. [`apply`]
//! runs them through an [`Executor`]; [`SystemExecutor`] is the real one
//! (`apt-get`/`dnf`/`systemctl`, files under `/etc`), tests use a recorder.
//!
//! Rules: only Docker CE (from Docker's official repository), wireguard-tools
//! and time synchronization are installed automatically, and only on the
//! supported distributions. Kubeify never upgrades or replaces an existing
//! Docker, never removes packages, never reboots.

use std::cell::Cell;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::pgp;
use crate::preflight::distro::{self, Family, OsRelease};
use crate::preflight::facts::Facts;
use crate::preflight::{Fixable, Report};

/// Docker's apt repository signing key (Ubuntu and Debian), as published
/// at <https://docs.docker.com/engine/install/debian/>.
pub const DOCKER_APT_KEY_FINGERPRINT: &str = "9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88";
/// Docker's rpm repository signing key (RHEL/CentOS/Fedora), as published
/// at <https://docs.docker.com/engine/install/rhel/>.
pub const DOCKER_RPM_KEY_FINGERPRINT: &str = "060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35";

/// Docker packages installed (both families).
pub const DOCKER_PACKAGES: [&str; 4] = [
    "docker-ce",
    "docker-ce-cli",
    "containerd.io",
    "docker-buildx-plugin",
];

/// One step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// `apt-get update` (run at most once per invocation).
    AptUpdate,
    /// Run a command.
    Run {
        /// Program and arguments.
        argv: Vec<String>,
    },
    /// Download an armored OpenPGP key, check its fingerprint, write it.
    Key {
        /// Download URL (HTTPS).
        url: String,
        /// Pinned fingerprint.
        fingerprint: String,
        /// Destination file (0644).
        dest: PathBuf,
    },
    /// Write a configuration file (0644).
    Write {
        /// Destination.
        path: PathBuf,
        /// Contents.
        contents: String,
    },
}

impl Action {
    fn run(argv: &[&str]) -> Self {
        Self::Run {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// Shell-like description for plans and logs.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::AptUpdate => "apt-get update".into(),
            Self::Run { argv } => argv.join(" "),
            Self::Key {
                url,
                fingerprint,
                dest,
            } => format!(
                "download {url}, verify fingerprint {fingerprint}, save as {}",
                dest.display()
            ),
            Self::Write { path, .. } => format!("write {}", path.display()),
        }
    }
}

/// An automatic fix for one preflight row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Remedy {
    /// Which row it fixes.
    pub fix: Fixable,
    /// Short title ("Install Docker Engine").
    pub title: String,
    /// What it is.
    pub what: String,
    /// Why Kubeify needs it.
    pub why: String,
    /// Packages installed.
    pub packages: Vec<String>,
    /// Repositories and keys used.
    pub sources: Vec<String>,
    /// Steps.
    pub actions: Vec<Action>,
}

impl Remedy {
    /// The explanation shown before asking.
    #[must_use]
    pub fn explain(&self) -> String {
        let mut s = format!(
            "{}\n  What: {}\n  Why:  {}\n",
            self.title, self.what, self.why
        );
        if !self.packages.is_empty() {
            let _ = writeln!(s, "  Packages: {}", self.packages.join(", "));
        }
        for src in &self.sources {
            let _ = writeln!(s, "  Source: {src}");
        }
        s.push_str("  Steps:\n");
        for a in &self.actions {
            let _ = writeln!(s, "    - {}", a.describe());
        }
        s
    }
}

/// Plans remedies for the report's fixable rows. Empty for unsupported
/// distributions (the report then carries manual steps instead).
#[must_use]
pub fn plan(report: &Report, facts: &Facts) -> Vec<Remedy> {
    let Some(os) = facts.os.as_ref() else {
        return Vec::new();
    };
    let Some(sup) = distro::supported(os) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for c in report.fixable() {
        let Some(fix) = c.fix else { continue };
        let r = match fix {
            Fixable::InstallDocker => docker_install(os, sup, &facts.arch),
            Fixable::StartDocker => Remedy {
                fix,
                title: "Start Docker Engine".into(),
                what: "Docker Engine is installed but its service is not running.".into(),
                why: "Kubeify's control plane runs as Docker containers.".into(),
                packages: vec![],
                sources: vec![],
                actions: vec![Action::run(&["systemctl", "enable", "--now", "docker"])],
            },
            Fixable::InstallWireguardTools => Remedy {
                fix,
                title: "Install WireGuard tools".into(),
                what: "wireguard-tools provides `wg`, the command-line tool for the WireGuard kernel module.".into(),
                why: "Kubeify's private mesh between servers uses WireGuard (--mesh=wireguard). Nothing is configured until a second server joins.".into(),
                packages: vec!["wireguard-tools".into()],
                sources: vec![format!("your distribution's {} repositories", family_name(sup.family))],
                actions: match sup.family {
                    Family::Apt => vec![
                        Action::AptUpdate,
                        Action::run(&["apt-get", "install", "-y", "--no-install-recommends", "wireguard-tools"]),
                    ],
                    Family::Dnf => vec![Action::run(&["dnf", "-y", "install", "wireguard-tools"])],
                },
            },
            Fixable::EnableTimeSync => time_sync(facts, sup.family),
        };
        out.push(r);
    }
    out
}

fn family_name(f: Family) -> &'static str {
    match f {
        Family::Apt => "apt",
        Family::Dnf => "dnf",
    }
}

fn docker_install(os: &OsRelease, sup: &distro::Supported, arch: &str) -> Remedy {
    let what = "Docker Engine (docker-ce) with containerd and the buildx plugin, from Docker's official package repository.".to_owned();
    let why = "Kubeify runs its control plane (API, dashboard, Traefik, PostgreSQL) as Docker containers and builds apps with BuildKit.".to_owned();
    let packages = DOCKER_PACKAGES.iter().map(|s| (*s).to_owned()).collect();
    match sup.family {
        Family::Apt => {
            let repo = format!("https://download.docker.com/linux/{}", sup.id);
            let codename = os.codename.as_deref().or(sup.codename).unwrap_or("stable");
            let deb_arch = if arch == "aarch64" { "arm64" } else { "amd64" };
            let sources = format!(
                "Types: deb\nURIs: {repo}\nSuites: {codename}\nComponents: stable\nArchitectures: {deb_arch}\nSigned-By: /etc/apt/keyrings/docker.asc\n"
            );
            let mut install = vec!["apt-get", "install", "-y", "--no-install-recommends"];
            install.extend(DOCKER_PACKAGES);
            Remedy {
                fix: Fixable::InstallDocker,
                title: "Install Docker Engine".into(),
                what,
                why,
                packages,
                sources: vec![
                    format!("{repo} {codename} stable ({deb_arch})"),
                    format!(
                        "signing key {repo}/gpg, fingerprint {DOCKER_APT_KEY_FINGERPRINT} (checked before use)"
                    ),
                ],
                actions: vec![
                    Action::AptUpdate,
                    Action::run(&[
                        "apt-get",
                        "install",
                        "-y",
                        "--no-install-recommends",
                        "ca-certificates",
                    ]),
                    Action::Key {
                        url: format!("{repo}/gpg"),
                        fingerprint: DOCKER_APT_KEY_FINGERPRINT.into(),
                        dest: PathBuf::from("/etc/apt/keyrings/docker.asc"),
                    },
                    Action::Write {
                        path: PathBuf::from("/etc/apt/sources.list.d/docker.sources"),
                        contents: sources,
                    },
                    Action::run(&["apt-get", "update"]),
                    Action::Run {
                        argv: install.into_iter().map(str::to_owned).collect(),
                    },
                    Action::run(&["systemctl", "enable", "--now", "docker"]),
                ],
            }
        }
        Family::Dnf => {
            let repo = format!("https://download.docker.com/linux/rhel/{}", sup.major);
            let key_url = "https://download.docker.com/linux/rhel/gpg".to_owned();
            let repo_file = format!(
                "[docker-ce-stable]\nname=Docker CE Stable - $basearch\nbaseurl={repo}/$basearch/stable\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file:///etc/pki/rpm-gpg/docker-ce.asc\n"
            );
            let mut install = vec!["dnf", "-y", "install"];
            install.extend(DOCKER_PACKAGES);
            Remedy {
                fix: Fixable::InstallDocker,
                title: "Install Docker Engine".into(),
                what,
                why,
                packages,
                sources: vec![
                    format!("{repo}/<arch>/stable"),
                    format!(
                        "signing key {key_url}, fingerprint {DOCKER_RPM_KEY_FINGERPRINT} (checked before use)"
                    ),
                ],
                actions: vec![
                    Action::Key {
                        url: key_url,
                        fingerprint: DOCKER_RPM_KEY_FINGERPRINT.into(),
                        dest: PathBuf::from("/etc/pki/rpm-gpg/docker-ce.asc"),
                    },
                    Action::Write {
                        path: PathBuf::from("/etc/yum.repos.d/docker-ce.repo"),
                        contents: repo_file,
                    },
                    Action::Run {
                        argv: install.into_iter().map(str::to_owned).collect(),
                    },
                    Action::run(&["systemctl", "enable", "--now", "docker"]),
                ],
            }
        }
    }
}

fn time_sync(facts: &Facts, family: Family) -> Remedy {
    let why = "TLS certificates, sign-in tokens, TOTP codes and backups depend on a correct clock."
        .to_owned();
    let installed = &facts.time.installed;
    let (what, packages, actions) = if installed.iter().any(|s| s == "chronyd") {
        let unit = if family == Family::Apt {
            "chrony"
        } else {
            "chronyd"
        };
        (
            "chrony is installed but not running; enable it.".to_owned(),
            vec![],
            vec![Action::run(&["systemctl", "enable", "--now", unit])],
        )
    } else if installed.iter().any(|s| s == "systemd-timesyncd") {
        (
            "systemd-timesyncd is installed but not running; enable it.".to_owned(),
            vec![],
            vec![Action::run(&[
                "systemctl",
                "enable",
                "--now",
                "systemd-timesyncd",
            ])],
        )
    } else {
        match family {
            Family::Apt => (
                "systemd-timesyncd, systemd's lightweight NTP client (distribution package)."
                    .to_owned(),
                vec!["systemd-timesyncd".to_owned()],
                vec![
                    Action::AptUpdate,
                    Action::run(&[
                        "apt-get",
                        "install",
                        "-y",
                        "--no-install-recommends",
                        "systemd-timesyncd",
                    ]),
                    Action::run(&["systemctl", "enable", "--now", "systemd-timesyncd"]),
                ],
            ),
            Family::Dnf => (
                "chrony, the standard NTP client on Rocky and AlmaLinux (distribution package)."
                    .to_owned(),
                vec!["chrony".to_owned()],
                vec![
                    Action::run(&["dnf", "-y", "install", "chrony"]),
                    Action::run(&["systemctl", "enable", "--now", "chronyd"]),
                ],
            ),
        }
    };
    Remedy {
        fix: Fixable::EnableTimeSync,
        title: "Enable time synchronization".into(),
        what,
        why,
        sources: if packages.is_empty() {
            vec![]
        } else {
            vec![format!(
                "your distribution's {} repositories",
                family_name(family)
            )]
        },
        packages,
        actions,
    }
}

/// Performs actions on the host.
pub trait Executor {
    /// Runs a command; fails with its output tail on a non-zero exit.
    fn run(&self, argv: &[String]) -> Result<()>;
    /// Downloads a small file over HTTPS.
    fn fetch(&self, url: &str) -> Result<Vec<u8>>;
    /// Writes a world-readable configuration file (parents 0755).
    fn write(&self, path: &Path, contents: &[u8]) -> Result<()>;
}

/// Applies one remedy. Stops at the first failing step; the error names it.
pub fn apply(
    r: &Remedy,
    exec: &dyn Executor,
    apt_updated: &Cell<bool>,
    progress: &dyn Fn(&str),
) -> Result<()> {
    for a in &r.actions {
        let step = a.describe();
        progress(&step);
        let res = match a {
            Action::AptUpdate if apt_updated.get() => Ok(()),
            Action::AptUpdate => exec
                .run(&["apt-get".to_owned(), "update".to_owned()])
                .map(|()| apt_updated.set(true)),
            Action::Run { argv } => exec.run(argv),
            Action::Key {
                url,
                fingerprint,
                dest,
            } => exec.fetch(url).and_then(|bytes| {
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::Invalid(format!("{url} is not an armored key")))?;
                // Only the verified key is written, never the download.
                let key = pgp::verified_key(&text, fingerprint).map_err(|e| {
                    Error::Conflict(format!(
                        "refusing the signing key from {url}: {e}. Nothing from this repository was installed"
                    ))
                })?;
                exec.write(dest, key.as_bytes())
            }),
            Action::Write { path, contents } => exec.write(path, contents.as_bytes()),
        };
        res.map_err(|e| e.in_step(&format!("{}: {step}", r.title)))?;
    }
    Ok(())
}

/// The real host.
#[derive(Debug, Default)]
pub struct SystemExecutor;

impl Executor for SystemExecutor {
    fn run(&self, argv: &[String]) -> Result<()> {
        let (bin, args) = argv
            .split_first()
            .ok_or_else(|| Error::Invalid("empty command".into()))?;
        tracing::info!(command = %argv.join(" "), "running");
        let out = Command::new(bin)
            .args(args)
            .env("DEBIAN_FRONTEND", "noninteractive")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| Error::Invalid(format!("cannot run {bin}: {e}")))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        for line in stdout.lines().chain(stderr.lines()) {
            tracing::debug!(target: "kubeify::cmd", "{line}");
        }
        if out.status.success() {
            return Ok(());
        }
        let tail: Vec<&str> = stdout
            .lines()
            .chain(stderr.lines())
            .filter(|l| !l.trim().is_empty())
            .collect();
        let tail = tail[tail.len().saturating_sub(15)..].join("\n    ");
        Err(Error::Invalid(format!(
            "`{}` exited with {}:\n    {tail}",
            argv.join(" "),
            out.status
        )))
    }

    fn fetch(&self, url: &str) -> Result<Vec<u8>> {
        if !url.starts_with("https://") {
            return Err(Error::Invalid(format!("refusing non-HTTPS key URL {url}")));
        }
        crate::release::ReleaseSource::new("").fetch(url, 64 * 1024)
    }

    fn write(&self, path: &Path, contents: &[u8]) -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if let Some(parent) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .map_err(|e| Error::io(parent, e))?;
        }
        let tmp = path.with_extension("kubeify-tmp");
        std::fs::write(&tmp, contents).map_err(|e| Error::io(&tmp, e))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| Error::io(&tmp, e))?;
        std::fs::rename(&tmp, path).map_err(|e| Error::io(path, e))
    }
}

/// Exact manual steps for rows without an automatic fix (and for every
/// fixable row when the user declines).
#[must_use]
pub fn manual_steps(report: &Report, remedies: &[Remedy], declined: &[Fixable]) -> Vec<String> {
    let mut out = Vec::new();
    for c in &report.checks {
        for m in &c.manual {
            out.push(format!("{}: {m}", c.title));
        }
        if let Some(fix) = c.fix
            && declined.contains(&fix)
            && let Some(r) = remedies.iter().find(|r| r.fix == fix)
        {
            let mut s = format!("{}: run these commands as root:", c.title);
            for a in &r.actions {
                s.push_str("\n      ");
                s.push_str(&manual_command(a));
            }
            out.push(s);
        }
    }
    out
}

/// A copy-pasteable shell equivalent of an action.
#[must_use]
pub fn manual_command(a: &Action) -> String {
    match a {
        Action::AptUpdate => "apt-get update".into(),
        Action::Run { argv } => argv.join(" "),
        Action::Key {
            url,
            fingerprint,
            dest,
        } => format!(
            "curl -fsSL {url} -o {dest}   # then check: gpg --show-keys {dest} shows {fingerprint}",
            dest = dest.display()
        ),
        Action::Write { path, contents } => format!(
            "printf '%s' '{}' > {}",
            contents.replace('\'', "'\\''").replace('\n', "\\n"),
            path.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::preflight::facts::tests::{FakeProbe, ROCKY9, fresh_debian};
    use crate::preflight::facts::{GatherOptions, gather};
    use crate::preflight::{Database, Mesh, Mode, Options, evaluate};

    const UBUNTU2204: &str = "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\n";

    async fn planned(p: &FakeProbe) -> (Report, Vec<Remedy>, Facts) {
        let f = gather(p, &GatherOptions::default()).await;
        let r = evaluate(
            &f,
            &Options {
                mode: Mode::Docker,
                mesh: Mesh::Wireguard,
                port: 8443,
                database: Database::Bundled,
                database_allow_insecure_tls: false,
            },
        );
        let rem = plan(&r, &f);
        (r, rem, f)
    }

    #[derive(Default)]
    struct Recorder {
        log: RefCell<Vec<String>>,
        written: RefCell<Vec<(String, Vec<u8>)>>,
        key: Option<String>,
        fail_on: Option<String>,
    }

    impl Executor for Recorder {
        fn run(&self, argv: &[String]) -> Result<()> {
            let cmd = argv.join(" ");
            self.log.borrow_mut().push(format!("run {cmd}"));
            if self.fail_on.as_deref() == Some(cmd.as_str()) {
                return Err(Error::Invalid("exit 100".into()));
            }
            Ok(())
        }
        fn fetch(&self, url: &str) -> Result<Vec<u8>> {
            self.log.borrow_mut().push(format!("fetch {url}"));
            Ok(self.key.clone().unwrap_or_default().into_bytes())
        }
        fn write(&self, path: &Path, contents: &[u8]) -> Result<()> {
            self.log
                .borrow_mut()
                .push(format!("write {}", path.display()));
            self.written
                .borrow_mut()
                .push((path.display().to_string(), contents.to_vec()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn debian_docker_install_uses_the_official_repository() {
        let (_, rem, _) = planned(&fresh_debian()).await;
        let docker = &rem[0];
        assert_eq!(docker.fix, Fixable::InstallDocker);
        let Action::Key {
            url,
            fingerprint,
            dest,
        } = &docker.actions[2]
        else {
            panic!("{:?}", docker.actions)
        };
        assert_eq!(url, "https://download.docker.com/linux/debian/gpg");
        assert_eq!(fingerprint, DOCKER_APT_KEY_FINGERPRINT);
        assert_eq!(dest, Path::new("/etc/apt/keyrings/docker.asc"));
        let Action::Write { contents, .. } = &docker.actions[3] else {
            panic!()
        };
        assert!(contents.contains("Suites: trixie\n"), "{contents}");
        assert!(contents.contains("Signed-By: /etc/apt/keyrings/docker.asc"));
        assert!(docker.explain().contains("9DC8 5822"));

        // wireguard-tools also works alone (the user may decline Docker);
        // `apply` skips the second apt-get update.
        let wg = &rem[1];
        assert_eq!(wg.fix, Fixable::InstallWireguardTools);
        assert_eq!(wg.actions[0], Action::AptUpdate);
    }

    #[tokio::test]
    async fn ubuntu_uses_its_codename() {
        let p = fresh_debian().file("/etc/os-release", UBUNTU2204);
        let (_, rem, _) = planned(&p).await;
        let Action::Write { contents, .. } = &rem[0].actions[3] else {
            panic!()
        };
        assert!(contents.contains("URIs: https://download.docker.com/linux/ubuntu\nSuites: jammy"));
    }

    #[tokio::test]
    async fn rocky_uses_dnf_and_the_rhel_repository() {
        let p = fresh_debian().file("/etc/os-release", ROCKY9);
        let (_, rem, _) = planned(&p).await;
        let d = &rem[0];
        let Action::Write { path, contents } = &d.actions[1] else {
            panic!()
        };
        assert_eq!(path, Path::new("/etc/yum.repos.d/docker-ce.repo"));
        assert!(
            contents.contains("baseurl=https://download.docker.com/linux/rhel/9/$basearch/stable")
        );
        assert!(contents.contains("gpgcheck=1"));
        assert!(
            matches!(&d.actions[0], Action::Key { fingerprint, .. } if fingerprint == DOCKER_RPM_KEY_FINGERPRINT)
        );
        assert_eq!(
            d.actions[2],
            Action::run(&[
                "dnf",
                "-y",
                "install",
                "docker-ce",
                "docker-ce-cli",
                "containerd.io",
                "docker-buildx-plugin"
            ])
        );
        assert_eq!(
            rem[1].actions,
            [Action::run(&["dnf", "-y", "install", "wireguard-tools"])]
        );
    }

    #[tokio::test]
    async fn time_sync_prefers_what_is_installed() {
        let mut p = fresh_debian();
        p.commands
            .remove("timedatectl show -p NTP -p NTPSynchronized");
        p.commands.remove("systemctl is-active systemd-timesyncd");
        let (_, rem, _) = planned(&p).await;
        let t = rem
            .iter()
            .find(|r| r.fix == Fixable::EnableTimeSync)
            .unwrap();
        assert!(t.packages.is_empty());
        assert_eq!(
            t.actions[0],
            Action::run(&["systemctl", "enable", "--now", "systemd-timesyncd"])
        );

        let mut p = p.file("/etc/os-release", ROCKY9);
        p.paths.remove("/usr/lib/systemd/systemd-timesyncd");
        let (_, rem, _) = planned(&p).await;
        let t = rem
            .iter()
            .find(|r| r.fix == Fixable::EnableTimeSync)
            .unwrap();
        assert_eq!(t.packages, ["chrony"]);
        assert_eq!(
            t.actions[1],
            Action::run(&["systemctl", "enable", "--now", "chronyd"])
        );
    }

    #[tokio::test]
    async fn unsupported_distros_get_no_automatic_plan() {
        let p = fresh_debian().file("/etc/os-release", "ID=arch\n");
        let (r, rem, _) = planned(&p).await;
        assert!(rem.is_empty());
        let steps = manual_steps(&r, &rem, &[]);
        assert!(
            steps.iter().any(|s| s.starts_with("Docker Engine:")),
            "{steps:?}"
        );
    }

    #[tokio::test]
    async fn apply_verifies_the_key_before_writing_anything() {
        let (_, rem, _) = planned(&fresh_debian()).await;
        let docker = &rem[0];
        // Wrong key: the RHEL key served for the Debian repository.
        let exec = Recorder {
            key: Some(include_str!("testdata/docker-rhel.asc").into()),
            ..Recorder::default()
        };
        let err = apply(docker, &exec, &Cell::new(false), &|_| {}).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
        let log = exec.log.borrow();
        assert!(!log.iter().any(|l| l.starts_with("write")), "{log:?}");
        assert!(!log.iter().any(|l| l.contains("docker-ce")), "{log:?}");
    }

    #[tokio::test]
    async fn a_key_download_with_a_second_block_is_refused() {
        let (_, rem, _) = planned(&fresh_debian()).await;
        let docker = &rem[0];
        let exec = Recorder {
            key: Some(format!(
                "{}\n{}",
                include_str!("testdata/docker-debian.asc"),
                include_str!("testdata/docker-rhel.asc")
            )),
            ..Recorder::default()
        };
        let err = apply(docker, &exec, &Cell::new(false), &|_| {}).unwrap_err();
        assert!(err.to_string().contains("outside the key block"), "{err}");
        let log = exec.log.borrow();
        assert!(!log.iter().any(|l| l.starts_with("write")), "{log:?}");
        assert!(!log.iter().any(|l| l.contains("docker-ce")), "{log:?}");
    }

    #[tokio::test]
    async fn only_the_verified_key_is_written() {
        let (_, rem, _) = planned(&fresh_debian()).await;
        let original = include_str!("testdata/docker-debian.asc");
        let exec = Recorder {
            // Surrounding whitespace is tolerated, but not written back.
            key: Some(format!("\n\n{original}\n\n")),
            ..Recorder::default()
        };
        apply(&rem[0], &exec, &Cell::new(false), &|_| {}).unwrap();
        let written = exec.written.borrow();
        let (path, key) = &written[0];
        assert_eq!(path, "/etc/apt/keyrings/docker.asc");
        let key = std::str::from_utf8(key).unwrap();
        assert_eq!(
            key,
            crate::pgp::armor(&crate::pgp::dearmor(original).unwrap())
        );
    }

    #[tokio::test]
    async fn apply_runs_every_step_in_order() {
        let (_, rem, _) = planned(&fresh_debian()).await;
        let exec = Recorder {
            key: Some(include_str!("testdata/docker-debian.asc").into()),
            ..Recorder::default()
        };
        let updated = Cell::new(false);
        for r in &rem {
            apply(r, &exec, &updated, &|_| {}).unwrap();
        }
        assert_eq!(
            *exec.log.borrow(),
            [
                "run apt-get update",
                "run apt-get install -y --no-install-recommends ca-certificates",
                "fetch https://download.docker.com/linux/debian/gpg",
                "write /etc/apt/keyrings/docker.asc",
                "write /etc/apt/sources.list.d/docker.sources",
                "run apt-get update",
                "run apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-buildx-plugin",
                "run systemctl enable --now docker",
                "run apt-get install -y --no-install-recommends wireguard-tools",
            ]
        );
    }

    #[tokio::test]
    async fn a_failing_step_is_named() {
        let (_, rem, _) = planned(&fresh_debian()).await;
        let exec = Recorder {
            fail_on: Some("apt-get update".into()),
            ..Recorder::default()
        };
        let err = apply(&rem[1], &exec, &Cell::new(false), &|_| {}).unwrap_err();
        assert_eq!(err.step(), Some("Install WireGuard tools: apt-get update"));
    }

    #[tokio::test]
    async fn declined_fixes_print_commands() {
        let (r, rem, _) = planned(&fresh_debian()).await;
        let steps = manual_steps(&r, &rem, &[Fixable::InstallWireguardTools]);
        let wg = steps.iter().find(|s| s.starts_with("WireGuard")).unwrap();
        assert!(
            wg.contains("apt-get install -y --no-install-recommends wireguard-tools"),
            "{wg}"
        );
    }
}
