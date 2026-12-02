//! `kubeify install`: install, repair or upgrade the control plane.
//!
//! Phase 0 scope: requires Docker to be installed already (Phase 1 adds the
//! full preflight with ask-before-install). Steps:
//!
//! 1. Check this server (Linux, root, architecture).
//! 2. Connect to Docker; read any existing installation.
//! 3. Download the release manifest and verify its minisign signature.
//! 4. Plan the changes (printed; `--dry-run` stops here) and confirm.
//! 5. Write configuration, secrets and the bootstrap certificate.
//! 6. Pull images by digest.
//! 7. Create/replace/start containers in order, waiting for each to be ready.
//! 8. Record the installation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use semver::Version;
use time::OffsetDateTime;

use crate::cli::{Cli, InstallArgs};
use crate::docker::DockerApi;
use crate::error::{Error, Result};
use crate::host::{self, FileWriter, Ownership};
use crate::manifest::{DEP_POSTGRES, MANIFEST_FILE, Manifest, SIGNATURE_FILE};
use crate::prompt::{self, Answer};
use crate::reconcile::{self, ApplyOptions, ContainerAction, Plan};
use crate::release::ReleaseSource;
use crate::stack::{
    self, DEFAULT_PORT, DEFAULT_PREFIX, Images, Layout, NONROOT_UID, POSTGRES_UID, StackConfig,
};
use crate::state::{self, InstallState, STATE_SCHEMA, Status};
use crate::tls::{self, CertInfo};
use crate::traefik;
use crate::trust;
use crate::ui;

const STEPS: [&str; 8] = [
    "Check this server",
    "Connect to Docker",
    "Download and verify the release manifest",
    "Plan changes",
    "Write configuration, secrets and certificate",
    "Pull images",
    "Start containers",
    "Record the installation",
];

/// Effective settings: flags, else the previous install's values, else
/// defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Bootstrap port.
    pub port: u16,
    /// Publish address.
    pub bind: IpAddr,
    /// Host in the dashboard URL.
    pub host: String,
    /// Extra certificate names.
    pub extra_sans: Vec<String>,
    /// Registry mirror.
    pub registry: Option<String>,
    /// Release download base.
    pub download_url: String,
}

impl Settings {
    /// Resolves settings.
    pub fn resolve(
        args: &InstallArgs,
        previous: Option<&InstallState>,
        detected_host: Option<String>,
    ) -> Result<Self> {
        let host = args
            .host
            .clone()
            .or_else(|| previous.map(|p| p.host.clone()))
            .or(detected_host)
            .ok_or_else(|| {
                Error::Invalid(
                    "could not detect this server's IP address; pass --host <name-or-ip>".into(),
                )
            })?;
        let mut extra_sans = previous.map(|p| p.extra_sans.clone()).unwrap_or_default();
        for s in &args.sans {
            if !extra_sans.contains(s) {
                extra_sans.push(s.clone());
            }
        }
        let port = args
            .port
            .or(previous.map(|p| p.port))
            .unwrap_or(DEFAULT_PORT);
        if port == 0 {
            return Err(Error::Invalid("--port must be between 1 and 65535".into()));
        }
        Ok(Self {
            port,
            bind: args
                .bind
                .or(previous.map(|p| p.bind))
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host,
            extra_sans,
            registry: args
                .registry
                .clone()
                .or_else(|| previous.and_then(|p| p.registry.clone()))
                .filter(|r| !r.trim().is_empty()),
            download_url: args
                .download_url
                .clone()
                .or_else(|| previous.map(|p| p.download_url.clone()))
                .unwrap_or_else(|| trust::OFFICIAL_DOWNLOAD_URL.to_owned()),
        })
    }

    /// `https://host:port`.
    #[must_use]
    pub fn dashboard_url(&self) -> String {
        match self.host.parse::<Ipv6Addr>() {
            Ok(v6) => format!("https://[{v6}]:{}", self.port),
            Err(_) => format!("https://{}:{}", self.host, self.port),
        }
    }

    /// Names in the bootstrap certificate.
    #[must_use]
    pub fn cert_sans(&self, hostname: Option<String>) -> Vec<String> {
        let mut sans = vec![self.host.clone(), "localhost".into(), "127.0.0.1".into()];
        if !self.bind.is_unspecified() {
            sans.push(self.bind.to_string());
        }
        sans.extend(self.extra_sans.iter().cloned());
        sans.extend(hostname);
        sans.sort();
        sans.dedup();
        sans
    }

    /// Where this host can reach its own dashboard (for the final check).
    #[must_use]
    pub fn local_url(&self) -> String {
        match self.bind {
            ip if ip.is_unspecified() || ip.is_loopback() => {
                format!("https://localhost:{}", self.port)
            }
            IpAddr::V6(v6) => format!("https://[{v6}]:{}", self.port),
            IpAddr::V4(v4) => format!("https://{v4}:{}", self.port),
        }
    }
}

/// Checks the dashboard end to end through Traefik: TLS with the bootstrap
/// certificate, `/api/v1/ready` answered by the server (database reachable,
/// migrations applied) and `/` answered by the web app. Blocking.
pub fn probe_dashboard(
    base: &str,
    cert_pem: &[u8],
    attempts: u32,
    delay: std::time::Duration,
) -> Result<()> {
    let cert = ureq::tls::Certificate::from_pem(cert_pem).map_err(|e| Error::Tls(e.to_string()))?;
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build()
        .into();
    for (path, what) in [
        ("/api/v1/ready", "the API (kubeify-server)"),
        ("/", "the dashboard (kubeify-web)"),
    ] {
        let url = format!("{}{path}", base.trim_end_matches('/'));
        let mut last = String::new();
        let mut ok = false;
        for attempt in 0..attempts.max(1) {
            if attempt > 0 {
                std::thread::sleep(delay);
            }
            match agent.get(&url).call() {
                Ok(r) if r.status().is_success() || (path == "/" && r.status().as_u16() < 500) => {
                    ok = true;
                    break;
                }
                Ok(r) => last = format!("HTTP {}", r.status()),
                Err(e) => last = e.to_string(),
            }
        }
        if !ok {
            return Err(Error::Unhealthy {
                name: what.into(),
                detail: format!("{url} did not answer successfully: {last}"),
            });
        }
        tracing::info!("{url} OK");
    }
    Ok(())
}

/// Writes everything the containers read from the host: database secrets,
/// the bootstrap certificate and Traefik configuration. Existing secrets are
/// kept (the database was initialized with them); the certificate is reused
/// unless names changed or it expires soon.
pub fn write_host_files(
    writer: &FileWriter,
    layout: &Layout,
    sans: &[String],
    previous_tls: Option<&CertInfo>,
    now: OffsetDateTime,
) -> Result<CertInfo> {
    let pg = Some((POSTGRES_UID, POSTGRES_UID));
    let nonroot = Some((NONROOT_UID, NONROOT_UID));
    writer.ensure_dir(&layout.base, Some((0, 0)))?;
    writer.ensure_dir(&layout.base.join("secrets"), Some((0, 0)))?;
    writer.ensure_dir(&layout.postgres_secrets(), pg)?;
    writer.ensure_dir(&layout.server_secrets(), nonroot)?;

    let pg_file = layout.postgres_secrets().join("password");
    let server_file = layout.server_secrets().join("database-password");
    let password = match host::read_optional(&pg_file)? {
        Some(p) if !p.is_empty() => p,
        _ => host::random_hex(24)?.into_bytes(),
    };
    writer.write(&pg_file, &password, 0o400, pg)?;
    writer.write(&server_file, &password, 0o400, nonroot)?;

    let tdir = layout.traefik_dir();
    writer.ensure_dir(&tdir, nonroot)?;
    writer.ensure_dir(&tdir.join("dynamic"), nonroot)?;
    writer.ensure_dir(&tdir.join("certs"), nonroot)?;
    let crt = tdir.join("certs/bootstrap.crt");
    let key = tdir.join("certs/bootstrap.key");
    let reusable =
        previous_tls.filter(|info| info.reusable_for(sans, now) && crt.exists() && key.exists());
    let info = match reusable {
        Some(info) => info.clone(),
        None => {
            let cert = tls::generate(sans, now)?;
            writer.write(&key, cert.key_pem.as_bytes(), 0o400, nonroot)?;
            writer.write(&crt, cert.cert_pem.as_bytes(), 0o444, nonroot)?;
            cert.info
        }
    };
    writer.write(
        &tdir.join("traefik.yml"),
        traefik::static_config().as_bytes(),
        0o400,
        nonroot,
    )?;
    writer.write(
        &tdir.join("dynamic/bootstrap.yml"),
        traefik::bootstrap_routes(&stack::upstreams()).as_bytes(),
        0o400,
        nonroot,
    )?;
    Ok(info)
}

/// Fails if the database volume exists but its password file is gone (the
/// database could never be reached again with a fresh password).
pub async fn check_secret_consistency(
    docker: &dyn DockerApi,
    layout: &Layout,
    prefix: &str,
) -> Result<()> {
    let volume = stack::Names::new(prefix).postgres_volume();
    let secret = layout.postgres_secrets().join("password");
    if docker.volume(&volume).await?.is_some() && !secret.exists() {
        return Err(Error::Conflict(format!(
            "the database volume '{volume}' exists but its password file {} is missing. \
             Restore /etc/kubeify from a backup, or delete the old data with \
             `kubeify uninstall --purge` before installing again",
            secret.display()
        )));
    }
    Ok(())
}

/// Refuses downgrades, too-old upgrade paths and Postgres major changes.
pub fn check_compatibility(previous: Option<&InstallState>, manifest: &Manifest) -> Result<()> {
    let Some(prev) = previous else { return Ok(()) };
    // An interrupted first install has no data worth protecting from a
    // version change, but an installed one does.
    let installed = prev.previous_version.as_ref().unwrap_or(&prev.version);
    if prev.status == Status::Installed && prev.version > manifest.version {
        return Err(Error::Conflict(format!(
            "Kubeify {} is installed; this installer is {}. Downgrades are not supported \
             (the database may already use a newer schema). Use kubeify {} or newer",
            prev.version, manifest.version, prev.version
        )));
    }
    if *installed < manifest.min_compatible_version {
        return Err(Error::Conflict(format!(
            "Kubeify {installed} cannot upgrade directly to {}; upgrade to {} first",
            manifest.version, manifest.min_compatible_version
        )));
    }
    let pg = manifest.dependency(DEP_POSTGRES)?;
    if let Some(major) = state::postgres_major(&pg.tag)
        && major != prev.postgres_major
    {
        return Err(Error::Conflict(format!(
            "this release bundles Postgres {major} but the existing database is Postgres {}. \
             Major Postgres upgrades need a data migration that this installer does not \
             perform yet",
            prev.postgres_major
        )));
    }
    Ok(())
}

fn version() -> Result<Version> {
    crate::VERSION
        .parse()
        .map_err(|e| Error::Invalid(format!("this binary has an invalid version: {e}")))
}

/// Runs `kubeify install`.
pub async fn run(cli: &Cli, args: &InstallArgs) -> Result<ExitCode> {
    let total = STEPS.len();
    let layout = Layout::new(&cli.state_dir);
    let root = host::is_root();

    // 1. Check this server.
    let s = STEPS[0];
    ui::step(1, total, s);
    host::check_platform().map_err(|e| e.in_step(s))?;
    if !root && !args.dry_run {
        return Err(Error::NotRoot("install").in_step(s));
    }
    let log_file: Option<PathBuf> = (!args.dry_run).then(|| cli.log_file.clone());
    crate::logging::init(log_file.as_deref(), cli.verbose).map_err(|e| e.in_step(s))?;
    tracing::info!(
        version = crate::VERSION,
        commit = crate::BUILD_COMMIT,
        "kubeify install started"
    );

    let result = install(cli, args, &layout, root).await;
    if let Err(e) = &result {
        ui::error(&e.to_string(), log_file.as_deref());
        if e.step().is_some_and(|s| STEPS[4..].contains(&s)) {
            ui::out(
                "\nNothing was deleted. Fix the problem above, then run `kubeify install` again: \
                 it resumes and repairs the partial installation. `kubeify status` shows what is \
                 running; `kubeify uninstall` removes it.",
            );
        } else {
            ui::out("\nNo changes were made to this server.");
        }
        return Ok(ExitCode::FAILURE);
    }
    result
}

async fn install(cli: &Cli, args: &InstallArgs, layout: &Layout, root: bool) -> Result<ExitCode> {
    let total = STEPS.len();
    let now = OffsetDateTime::now_utc();
    let target = version()?;

    // 2. Docker + existing state.
    let s = STEPS[1];
    ui::step(2, total, s);
    let (engine, info) = super::connect_docker().await.map_err(|e| e.in_step(s))?;
    ui::detail(&format!(
        "Docker Engine {} (API {})",
        info.version, info.api_version
    ));
    let previous = match state::load(layout) {
        Ok(p) => p,
        Err(e) if !root => {
            ui::warn(&format!(
                "cannot read the existing install state as non-root: {e}"
            ));
            None
        }
        Err(e) => return Err(e.in_step(s)),
    };
    if let Some(p) = &previous {
        ui::detail(&format!(
            "found an existing installation: Kubeify {} ({:?})",
            p.version, p.status
        ));
    }
    let prefix = previous
        .as_ref()
        .map_or_else(|| DEFAULT_PREFIX.to_owned(), |p| p.prefix.clone());

    // 3. Manifest.
    let s = STEPS[2];
    ui::step(3, total, s);
    let settings = Settings::resolve(
        args,
        previous.as_ref(),
        host::primary_ip().map(|ip| ip.to_string()),
    )
    .map_err(|e| e.in_step(s))?;
    let dev_key = match &args.dev_trust_key {
        Some(p) => Some((
            p.clone(),
            std::fs::read_to_string(p).map_err(|e| Error::io(p, e).in_step(s))?,
        )),
        None => None,
    };
    let (key, dev) = trust::resolve(
        trust::embedded(),
        &settings.download_url,
        dev_key.as_ref().map(|(p, t)| (p.as_path(), t.as_str())),
    )
    .map_err(|e| e.in_step(s))?;
    if dev {
        ui::warn(
            "DEVELOPMENT BUILD: verifying with a development key from --dev-trust-key. \
             This must never be used for real installations.",
        );
    }
    let source = ReleaseSource::new(&settings.download_url);
    ui::detail(&format!(
        "fetching {}",
        source.file_url(&target, MANIFEST_FILE)
    ));
    let fetch_version = target.clone();
    let (manifest, manifest_bytes, signature) =
        tokio::task::spawn_blocking(move || source.fetch_manifest(&fetch_version, &key))
            .await
            .map_err(|e| Error::Invalid(format!("download task failed: {e}")).in_step(s))?
            .map_err(|e| e.in_step(s))?;
    ui::detail(&format!(
        "signature OK: Kubeify {} ({} channel, released {})",
        manifest.version,
        manifest.channel,
        manifest.released_at.date()
    ));
    check_compatibility(previous.as_ref(), &manifest).map_err(|e| e.in_step(s))?;

    // 4. Plan.
    let s = STEPS[3];
    ui::step(4, total, s);
    check_secret_consistency(&engine, layout, &prefix)
        .await
        .map_err(|e| e.in_step(s))?;
    let images =
        Images::from_manifest(&manifest, settings.registry.as_deref()).map_err(|e| e.in_step(s))?;
    let cfg = StackConfig {
        prefix: prefix.clone(),
        layout: layout.clone(),
        bind: settings.bind,
        port: settings.port,
        public_url: settings.dashboard_url(),
        version: manifest.version.to_string(),
    };
    let desired = stack::build(&cfg, &images);
    let plan = reconcile::plan(&engine, &desired)
        .await
        .map_err(|e| e.in_step(s))?;
    let traefik_name = stack::Names::new(&prefix).container("traefik");
    let traefik_kept = plan
        .containers
        .iter()
        .any(|(n, a)| *n == traefik_name && *a == ContainerAction::Keep);
    if !traefik_kept && !host::port_free(settings.bind, settings.port) {
        // Our own (stopped or outdated) Traefik may hold the port; anything
        // else is a conflict the user must resolve.
        let ours = engine
            .container(&traefik_name)
            .await
            .map_err(|e| Error::from(e).in_step(s))?;
        if ours.is_none() {
            return Err(Error::Conflict(format!(
                "port {} on {} is already in use by another program; free it or choose \
                 another port with --port",
                settings.port, settings.bind
            ))
            .in_step(s));
        }
    }
    let first_line = match &previous {
        None => format!("Install Kubeify {} on this server:", manifest.version),
        Some(p) if p.version == manifest.version => {
            format!(
                "Repair Kubeify {} (reconcile containers to the signed release):",
                p.version
            )
        }
        Some(p) => format!("Upgrade Kubeify {} -> {}:", p.version, manifest.version),
    };
    ui::out(&format!("\n{first_line}\n{plan}"));
    ui::out(&format!(
        "  Dashboard: {} (port {} is the only one opened on this host)\n  Config and secrets: {}\n",
        settings.dashboard_url(),
        settings.port,
        layout.base.display()
    ));

    let up_to_date = plan.is_noop()
        && previous.as_ref().is_some_and(|p| {
            p.status == Status::Installed
                && p.version == manifest.version
                && p.port == settings.port
        });
    if args.dry_run {
        ui::out("Dry run: nothing was changed.");
        return Ok(ExitCode::SUCCESS);
    }
    if up_to_date {
        ui::out(&format!(
            "Kubeify {} is installed and up to date; nothing to do.",
            manifest.version
        ));
        return Ok(ExitCode::SUCCESS);
    }
    let answer = if args.yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    let question = match &previous {
        None => "Proceed with the installation?",
        Some(_) => "Proceed?",
    };
    if !prompt::confirm(answer, question).map_err(|e| e.in_step(s))? {
        return Err(Error::Aborted("cancelled; nothing was changed".into()).in_step(s));
    }

    // 5..8 change the host; record progress so failures are visible.
    let writer = FileWriter {
        ownership: if root {
            Ownership::Strict
        } else {
            Ownership::Relaxed
        },
    };
    let mut st = InstallState {
        schema: STATE_SCHEMA,
        status: Status::Installing,
        failed_step: None,
        error: None,
        version: manifest.version.clone(),
        previous_version: previous
            .as_ref()
            .filter(|p| p.status == Status::Installed)
            .map(|p| p.version.clone())
            .or_else(|| previous.as_ref().and_then(|p| p.previous_version.clone())),
        prefix: prefix.clone(),
        port: settings.port,
        bind: settings.bind,
        host: settings.host.clone(),
        extra_sans: settings.extra_sans.clone(),
        registry: settings.registry.clone(),
        download_url: settings.download_url.clone(),
        dashboard_url: settings.dashboard_url(),
        tls: previous.as_ref().and_then(|p| p.tls.clone()),
        postgres_major: manifest
            .dependency(DEP_POSTGRES)
            .ok()
            .and_then(|d| state::postgres_major(&d.tag))
            .unwrap_or(0),
        installed_at: previous.as_ref().map_or(now, |p| p.installed_at),
        updated_at: now,
    };
    let outcome = change_host(
        &engine,
        &writer,
        layout,
        &settings,
        &manifest_bytes,
        &signature,
        &desired,
        &plan,
        &mut st,
        now,
    )
    .await;
    match outcome {
        Ok(()) => {
            print_summary(&st, cli.log_file.as_path());
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            st.status = Status::Failed;
            st.failed_step = e.step().map(str::to_owned);
            st.error = Some(e.to_string());
            st.updated_at = OffsetDateTime::now_utc();
            if let Err(save_err) = state::save(&writer, layout, &st) {
                ui::warn(&format!(
                    "could not record the failure in the install state: {save_err}"
                ));
            }
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn change_host(
    docker: &dyn DockerApi,
    writer: &FileWriter,
    layout: &Layout,
    settings: &Settings,
    manifest_bytes: &[u8],
    signature: &str,
    desired: &stack::Stack,
    plan: &Plan,
    st: &mut InstallState,
    now: OffsetDateTime,
) -> Result<()> {
    let total = STEPS.len();

    let s = STEPS[4];
    ui::step(5, total, s);
    let files = (|| {
        writer.ensure_dir(&layout.base, Some((0, 0)))?;
        state::save(writer, layout, st)?;
        writer.ensure_dir(&layout.release_dir(), Some((0, 0)))?;
        writer.write(
            &layout.release_dir().join(MANIFEST_FILE),
            manifest_bytes,
            0o600,
            Some((0, 0)),
        )?;
        writer.write(
            &layout.release_dir().join(SIGNATURE_FILE),
            signature.as_bytes(),
            0o600,
            Some((0, 0)),
        )?;
        let sans = settings.cert_sans(host::hostname());
        write_host_files(writer, layout, &sans, st.tls.as_ref(), now)
    })();
    let tls_info = files.map_err(|e| e.in_step(s))?;
    ui::detail(&format!(
        "bootstrap certificate for {}",
        tls_info.sans.join(", ")
    ));
    st.tls = Some(tls_info);
    state::save(writer, layout, st).map_err(|e| e.in_step(s))?;

    let s = STEPS[5];
    ui::step(6, total, s);
    let pulls = Plan {
        pulls: plan.pulls.clone(),
        ..Plan::default()
    };
    if pulls.pulls.is_empty() {
        ui::detail("all images are already present");
    }
    reconcile::apply(docker, desired, &pulls, ApplyOptions::default(), &|m| {
        ui::detail(m)
    })
    .await
    .map_err(|e| e.in_step(s))?;

    let s = STEPS[6];
    ui::step(7, total, s);
    let rest = Plan {
        pulls: Vec::new(),
        ..plan.clone()
    };
    reconcile::apply(docker, desired, &rest, ApplyOptions::default(), &|m| {
        ui::detail(m)
    })
    .await
    .map_err(|e| e.in_step(s))?;
    let local = settings.local_url();
    ui::detail(&format!(
        "checking {local}/api/v1/ready and {local}/ through Traefik"
    ));
    let pem_path = layout.traefik_dir().join("certs/bootstrap.crt");
    let pem = std::fs::read(&pem_path).map_err(|e| Error::io(&pem_path, e).in_step(s))?;
    tokio::task::spawn_blocking(move || {
        probe_dashboard(&local, &pem, 90, std::time::Duration::from_secs(2))
    })
    .await
    .map_err(|e| Error::Invalid(format!("check task failed: {e}")).in_step(s))?
    .map_err(|e| e.in_step(s))?;
    ui::detail("the dashboard and API answer over HTTPS");

    let s = STEPS[7];
    ui::step(8, total, s);
    st.status = Status::Installed;
    st.failed_step = None;
    st.error = None;
    st.previous_version = None;
    st.updated_at = OffsetDateTime::now_utc();
    state::save(writer, layout, st).map_err(|e| e.in_step(s))
}

fn print_summary(st: &InstallState, log: &Path) {
    let fp = st
        .tls
        .as_ref()
        .map_or("(unknown)", |t| t.sha256_fingerprint.as_str());
    ui::out(&format!(
        "\nKubeify {version} is running.\n\n\
         \x20 Dashboard:   {url}\n\
         \x20 Certificate: self-signed bootstrap certificate, SHA-256 fingerprint\n\
         \x20              {fp}\n\
         \x20              Your browser will warn about it once. Continue only if the\n\
         \x20              fingerprint it shows matches this one.\n\n\
         \x20 If the page does not load, allow TCP port {port} in your firewall or\n\
         \x20 cloud security group.\n\n\
         \x20 Status:      kubeify status\n\
         \x20 Uninstall:   kubeify uninstall\n\
         \x20 Install log: {log}",
        version = st.version,
        url = st.dashboard_url,
        port = st.port,
        log = log.display(),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::sample;

    fn args() -> InstallArgs {
        InstallArgs {
            yes: false,
            dry_run: false,
            port: None,
            bind: None,
            host: None,
            sans: vec![],
            registry: None,
            download_url: None,
            dev_trust_key: None,
        }
    }

    fn installed(version: &str) -> InstallState {
        InstallState {
            schema: STATE_SCHEMA,
            status: Status::Installed,
            failed_step: None,
            error: None,
            version: version.parse().unwrap(),
            previous_version: None,
            prefix: "kubeify".into(),
            port: 9443,
            bind: "10.0.0.2".parse().unwrap(),
            host: "kube.example".into(),
            extra_sans: vec!["a.example".into()],
            registry: Some("mirror.local".into()),
            download_url: "https://mirror.local/releases".into(),
            dashboard_url: "https://kube.example:9443".into(),
            tls: None,
            postgres_major: 16,
            installed_at: OffsetDateTime::now_utc(),
            updated_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn settings_prefer_flags_then_previous_then_defaults() {
        let s = Settings::resolve(&args(), None, Some("203.0.113.7".into())).unwrap();
        assert_eq!(s.port, 8443);
        assert_eq!(s.download_url, trust::OFFICIAL_DOWNLOAD_URL);
        assert_eq!(s.dashboard_url(), "https://203.0.113.7:8443");

        let prev = installed("1.0.0");
        let s = Settings::resolve(&args(), Some(&prev), Some("203.0.113.7".into())).unwrap();
        assert_eq!((s.port, s.host.as_str()), (9443, "kube.example"));
        assert_eq!(s.registry.as_deref(), Some("mirror.local"));

        let mut a = args();
        a.port = Some(10443);
        a.sans = vec!["b.example".into()];
        let s = Settings::resolve(&a, Some(&prev), None).unwrap();
        assert_eq!(s.port, 10443);
        assert_eq!(s.extra_sans, vec!["a.example", "b.example"]);

        assert!(
            Settings::resolve(&args(), None, None).is_err(),
            "no host detectable"
        );
    }

    #[test]
    fn ipv6_urls_are_bracketed() {
        let mut a = args();
        a.host = Some("2001:db8::5".into());
        let s = Settings::resolve(&a, None, None).unwrap();
        assert_eq!(s.dashboard_url(), "https://[2001:db8::5]:8443");
        assert!(s.cert_sans(Some("box".into())).contains(&"box".to_owned()));
    }

    #[test]
    fn compatibility_rules() {
        let mut m = sample("1.2.0");
        m.dependencies.get_mut(DEP_POSTGRES).unwrap().tag = "16.9-alpine".into();
        assert!(check_compatibility(None, &m).is_ok());
        assert!(check_compatibility(Some(&installed("1.1.0")), &m).is_ok());
        assert!(
            check_compatibility(Some(&installed("1.3.0")), &m).is_err(),
            "downgrade"
        );
        m.min_compatible_version = "1.1.5".parse().unwrap();
        assert!(
            check_compatibility(Some(&installed("1.1.0")), &m).is_err(),
            "too old"
        );
        m.min_compatible_version = "0.1.0".parse().unwrap();
        m.dependencies.get_mut(DEP_POSTGRES).unwrap().tag = "17.2-alpine".into();
        assert!(
            check_compatibility(Some(&installed("1.1.0")), &m).is_err(),
            "pg major"
        );
    }

    #[test]
    fn host_files_are_written_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(&dir.path().join("etc"));
        let w = FileWriter {
            ownership: Ownership::Relaxed,
        };
        let now = OffsetDateTime::now_utc();
        let sans = vec!["localhost".to_owned(), "203.0.113.7".to_owned()];
        let info = write_host_files(&w, &layout, &sans, None, now).unwrap();
        let pw = std::fs::read(layout.postgres_secrets().join("password")).unwrap();
        assert_eq!(
            pw,
            std::fs::read(layout.server_secrets().join("database-password")).unwrap()
        );
        assert_eq!(pw.len(), 48);
        let crt = std::fs::read(layout.traefik_dir().join("certs/bootstrap.crt")).unwrap();

        let again = write_host_files(&w, &layout, &sans, Some(&info), now).unwrap();
        assert_eq!(again, info, "certificate reused");
        assert_eq!(
            std::fs::read(layout.traefik_dir().join("certs/bootstrap.crt")).unwrap(),
            crt
        );
        assert_eq!(
            std::fs::read(layout.postgres_secrets().join("password")).unwrap(),
            pw,
            "password kept"
        );

        let renamed =
            write_host_files(&w, &layout, &["new.example".to_owned()], Some(&info), now).unwrap();
        assert_ne!(renamed.sha256_fingerprint, info.sha256_fingerprint);
        assert!(layout.traefik_dir().join("dynamic/bootstrap.yml").exists());
    }
}
