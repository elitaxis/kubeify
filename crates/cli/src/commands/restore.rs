//! `kubeify restore --from <destination>`: disaster recovery on a fresh
//! machine. The algorithm and its refusal rules are in [`crate::dr`]; this
//! module is the real machine: files in `/etc/kubeify`, the Docker Engine,
//! the installer and the database load.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use async_trait::async_trait;
use bollard::Docker;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecResults};
use futures::StreamExt;
use kubeify_backup::destination::{self, ObjectReader, OpenContext};
use kubeify_backup::recovery::RecoveryPrivateKey;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::admin::{SERVER_BIN, run_json};
use super::install::BeforeStart;
use crate::cli::{Cli, InstallArgs, RestoreArgs, TargetArgs};
use crate::docker::{DockerApi, Engine, LABEL_INSTANCE};
use crate::dr::{self, DatabaseLoad, DumpSink, Existing, Host, Marker, Options, Overrides};
use crate::error::{Error, Result};
use crate::host::{self, FileWriter, Ownership};
use crate::prompt::{self, Answer};
use crate::reconcile::{self, ApplyOptions};
use crate::secrets::{self, SetupToken};
use crate::stack::{self, DEFAULT_PREFIX, Layout, NONROOT_UID, Names};
use crate::state::{self, InstallState};
use crate::ui;

/// The marker file.
#[must_use]
pub fn marker_path(layout: &Layout) -> PathBuf {
    layout.base.join(dr::MARKER_FILE)
}

/// Reads the restore marker.
pub fn load_marker(layout: &Layout) -> Result<Option<Marker>> {
    match host::read_optional(&marker_path(layout))? {
        None => Ok(None),
        Some(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| Error::Invalid(format!("{} is unreadable: {e}", dr::MARKER_FILE))),
    }
}

/// `kubeify install` refuses while a restore is unfinished.
pub fn refuse_during_restore(layout: &Layout) -> Result<()> {
    match load_marker(layout) {
        Ok(Some(m)) if m.stage < dr::Stage::Installed => {
            Err(Error::Conflict(dr::unfinished_restore_message(&m)))
        }
        _ => Ok(()),
    }
}

/// Runs `kubeify restore`.
pub async fn run(cli: &Cli, args: &RestoreArgs) -> Result<ExitCode> {
    if !host::is_root() {
        return Err(Error::NotRoot("restore"));
    }
    host::check_platform()?;
    crate::logging::init(Some(&cli.log_file), cli.verbose)?;
    tracing::info!(version = crate::VERSION, "kubeify restore started");
    let flags = dr::source::SourceFlags {
        s3_endpoint: args.s3_endpoint.clone(),
        s3_region: args.s3_region.clone(),
        s3_path_style: args.s3_path_style,
        sftp_host_key: args.sftp_host_key.clone(),
        sftp_key_file: args.sftp_key_file.clone(),
    };
    let cfg = match (&args.from, &args.from_config) {
        (_, Some(p)) => {
            dr::source::parse_config(&std::fs::read_to_string(p).map_err(|e| Error::io(p, e))?)?
        }
        (Some(f), None) => dr::source::parse(f, &flags, &dr::source::RealInputs)?,
        (None, None) => return Err(Error::Invalid("pass --from <destination>".into())),
    };
    let describe = format!("{:?}", cfg)
        .trim_start_matches("DestinationConfig(")
        .trim_end_matches(')')
        .to_owned();
    let dest = destination::open(
        &cfg,
        &OpenContext {
            allow_private_endpoints: args.allow_private_endpoints,
            mesh_tls: None,
            read_only: true,
            refused_networks: Vec::new(),
        },
    )
    .await
    .map_err(|e| Error::Invalid(format!("cannot open {describe}: {e}")))?;
    if args.list {
        let list = kubeify_backup::artifact::list_backups(
            dest.as_ref(),
            kubeify_core::selfbackup::SCOPE_PATH,
        )
        .await
        .map_err(|e| Error::Invalid(format!("cannot list backups: {e}")))?;
        let (c, skipped) = dr::candidates(list);
        ui::out(&if c.is_empty() {
            "No Kubeify self-backups on this destination.".to_owned()
        } else {
            dr::describe_candidates(&c)
        });
        for (d, why) in skipped {
            ui::warn(&format!("skipped {}: {}", dr::shown(&d), dr::shown(&why)));
        }
        return Ok(ExitCode::SUCCESS);
    }
    let key = read_recovery_key(args.recovery_key_file.as_deref())?;
    let layout = Layout::new(&cli.state_dir);
    let external_url = match &args.database_url_file {
        Some(p) => Some(Zeroizing::new(
            std::fs::read_to_string(p)
                .map_err(|e| Error::io(p, e))?
                .trim()
                .to_owned(),
        )),
        None => None,
    };
    let (engine, _) = super::connect_docker().await?;
    // Over a live installation (not resuming a restore that removed it):
    // never underneath an update run of its control plane (DS 7–8 N9).
    if args.force && load_marker(&layout).ok().flatten().is_none() {
        let prefix = state::load(&layout)
            .ok()
            .flatten()
            .map_or_else(|| DEFAULT_PREFIX.to_owned(), |s| s.prefix);
        let status = super::update::server_status(&engine, &prefix).await.ok();
        live_restore_guard(status.as_ref(), args.reason.as_deref())?;
    }
    let real = RealHost {
        cli,
        args,
        layout: layout.clone(),
        engine: engine.clone(),
        writer: FileWriter {
            ownership: Ownership::Strict,
        },
        external_url: external_url.clone(),
    };
    let sink = RealSink {
        engine: engine.clone(),
        layout: layout.clone(),
        external_url,
    };
    let opts = Options {
        backup: args.backup,
        force: args.force,
        overrides: Overrides {
            host: args.host.clone(),
            download_url: args.download_url.clone(),
            registry: args.registry.clone(),
            port: args.port,
            external_redacted: real
                .external_url
                .as_deref()
                .map(|u| crate::extdb::redact(u)),
        },
        primary_ip: host::primary_ip().map(|ip| ip.to_string()),
    };
    let binary = dr::Binary::current()?;
    let report = dr::restore(&real, dest.as_ref(), &describe, &key, &sink, &opts, &binary).await;
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            ui::error(&e.to_string(), Some(&cli.log_file));
            if load_marker(&layout).ok().flatten().is_some() {
                ui::out(
                    "\nThe restore is not finished. Fix the problem above and run the same \
                     `kubeify restore` again: it resumes where it stopped.",
                );
            }
            return Ok(ExitCode::FAILURE);
        }
    };
    print_report(&report);
    Ok(ExitCode::SUCCESS)
}

/// A restore over a live installation replaces its control plane: not
/// while that control plane runs an update or another host holds the
/// control-plane replacement lease, unless `--force --reason` (DS 7–8 N9).
/// A control plane that cannot be asked (down — the usual reason to
/// restore) does not block it.
fn live_restore_guard(
    status: Option<&super::update::ServerStatus>,
    reason: Option<&str>,
) -> Result<()> {
    let Some(s) = status else {
        return Ok(());
    };
    let busy = match (&s.active_run, &s.replacement_lease) {
        (Some(run), _) => format!("an update run is in progress ({run})"),
        (None, Some(holder)) => {
            format!("the control-plane replacement lease is held by {holder}")
        }
        (None, None) => return Ok(()),
    };
    if let Some(reason) = reason {
        ui::warn(&format!(
            "{busy}; restoring over this installation anyway (--force --reason: {reason})"
        ));
        return Ok(());
    }
    Err(Error::Conflict(format!(
        "{busy}: restoring over this installation would replace its control plane underneath \
         it. Nothing was changed; wait until it ends, or pass --force --reason \"…\""
    )))
}

fn print_report(r: &dr::Report) {
    if r.already_done {
        return;
    }
    let mut s = format!(
        "\nRestored Kubeify from backup {} (taken by Kubeify {}).",
        r.backup_id, r.backup_version
    );
    if let Some(st) = &r.state {
        s.push_str(&format!("\n  Dashboard: {}", st.dashboard_url));
        if let Some(tls) = &st.tls {
            s.push_str(&format!(
                "\n  Bootstrap certificate SHA-256: {}",
                tls.sha256_fingerprint
            ));
        }
    }
    if let Some(a) = r.fixup.get("adopted").filter(|a| !a.is_null()) {
        let n = a
            .get("resources")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        s.push_str(&format!(
            "\n  This host replaced the lost control-plane host (as server '{}').",
            a.get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?")
        ));
        if n > 0 {
            s.push_str(&format!(
                "\n  {n} resource(s) that ran on the lost host are placed here now: redeploy them \
                 (dashboard → resource → Redeploy) to start their containers on this machine."
            ));
        }
    }
    s.push_str(
        "\n  Sign in with the accounts from the backup (the setup page stays closed).\
         \n  Other servers keep their certificates (same CA) and reconnect on their own when \
         they reach this machine at the address they know (its join address or DNS name). If \
         the address changed, run on each of them:\
         \n    kubeify-agent repoint --server <this-host>:<join port> && systemctl restart kubeify-agent",
    );
    ui::out(&s);
}

fn read_recovery_key(file: Option<&Path>) -> Result<RecoveryPrivateKey> {
    let text = match file {
        Some(p) => Zeroizing::new(std::fs::read_to_string(p).map_err(|e| Error::io(p, e))?),
        None => match std::env::var("KUBEIFY_RECOVERY_KEY") {
            Ok(v) if !v.is_empty() => Zeroizing::new(v),
            _ => ask_secret("Recovery key (KUBEIFY-RECOVERY-2-…, not shown):")?,
        },
    };
    parse_recovery_key(&text)
}

/// The key text: the private key line, optionally followed by the
/// `kubeify-sv1-…` verify key line (keys set from the dashboard).
fn parse_recovery_key(text: &str) -> Result<RecoveryPrivateKey> {
    RecoveryPrivateKey::parse_text(text)
        .map_err(|e| Error::Invalid(format!("not a recovery key: {e}")))
}

/// Reads one line from the terminal (not secret: shown while typed).
fn ask_line(prompt: &str) -> Result<String> {
    use std::io::{BufRead as _, BufReader, Write as _};
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            Error::Aborted(format!(
                "no terminal to ask: \"{prompt}\"; pass the value with a flag instead"
            ))
        })?;
    let mut w = tty.try_clone().map_err(|e| Error::io("/dev/tty", e))?;
    write!(w, "{prompt} ").map_err(|e| Error::io("/dev/tty", e))?;
    w.flush().map_err(|e| Error::io("/dev/tty", e))?;
    let mut line = String::new();
    BufReader::new(tty)
        .read_line(&mut line)
        .map_err(|e| Error::io("/dev/tty", e))?;
    Ok(line.trim().to_owned())
}

/// Reads one line from the terminal without echoing it (the recovery key
/// must not end up on the screen, in scrollback or in a recording).
fn ask_secret(prompt: &str) -> Result<Zeroizing<String>> {
    let config = rpassword::ConfigBuilder::new()
        .password_feedback_hide()
        .build();
    rpassword::prompt_password_with_config(format!("{prompt} "), config)
        .map(|s| Zeroizing::new(s.trim().to_owned()))
        .map_err(|_| {
            Error::Aborted(format!(
                "no terminal to ask: \"{prompt}\"; pass --recovery-key-file or set \
                 KUBEIFY_RECOVERY_KEY"
            ))
        })
}

struct RealHost<'a> {
    cli: &'a Cli,
    args: &'a RestoreArgs,
    layout: Layout,
    engine: Engine,
    writer: FileWriter,
    external_url: Option<Zeroizing<String>>,
}

/// The installer hook: start the bundled Postgres alone, then load.
struct Hook<'a> {
    load: &'a dyn DatabaseLoad,
    bundled: bool,
}

#[async_trait]
impl BeforeStart for Hook<'_> {
    async fn before_start(&self, docker: &dyn DockerApi, desired: &stack::Stack) -> Result<()> {
        if self.bundled {
            let pg: Vec<_> = desired
                .containers
                .iter()
                .filter(|c| c.component == "postgres")
                .cloned()
                .collect();
            let alone = stack::Stack {
                instance: desired.instance.clone(),
                networks: desired.networks.clone(),
                volumes: desired.volumes.clone(),
                containers: pg,
            };
            let mut plan = reconcile::plan(docker, &alone).await?;
            // Never remove the rest of the stack here (step 8 owns it).
            plan.remove_containers.clear();
            ui::detail("starting the bundled database alone to load the backup");
            reconcile::apply(docker, &alone, &plan, ApplyOptions::default(), &|m| {
                ui::detail(m);
            })
            .await?;
        }
        self.load.load().await?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl Host for RealHost<'_> {
    fn marker(&self) -> Result<Option<Marker>> {
        load_marker(&self.layout)
    }

    fn save_marker(&self, m: &Marker) -> Result<()> {
        self.writer.ensure_dir(&self.layout.base, Some((0, 0)))?;
        let b = serde_json::to_vec_pretty(m)
            .map_err(|e| Error::Invalid(format!("cannot serialize the marker: {e}")))?;
        self.writer
            .write(&marker_path(&self.layout), &b, 0o600, Some((0, 0)))
    }

    async fn existing(&self) -> Result<Option<Existing>> {
        let st = state::load(&self.layout).ok().flatten();
        let prefix = st
            .as_ref()
            .map_or_else(|| DEFAULT_PREFIX.to_owned(), |s| s.prefix.clone());
        let mut what = Vec::new();
        if st.is_some() {
            what.push(format!(
                "install state {}",
                self.layout.state_file().display()
            ));
        }
        if secrets::master_key_path(&self.layout).exists() {
            what.push("a secrets master key".to_owned());
        }
        let names = Names::new(&prefix);
        if self
            .engine
            .volume(&names.postgres_volume())
            .await?
            .is_some()
        {
            what.push(format!("database volume {}", names.postgres_volume()));
        }
        let containers = self
            .engine
            .list_containers(&[(LABEL_INSTANCE, prefix.as_str())])
            .await?;
        if !containers.is_empty() {
            what.push(format!("{} container(s)", containers.len()));
        }
        Ok((!what.is_empty()).then(|| Existing {
            what,
            host: st
                .as_ref()
                .map_or_else(|| prefix.clone(), |s| s.host.clone()),
            prefix,
        }))
    }

    async fn remove_existing(&self, e: &Existing) -> Result<()> {
        for c in self
            .engine
            .list_containers(&[(LABEL_INSTANCE, e.prefix.as_str())])
            .await?
        {
            ui::detail(&format!("removing container {}", c.name));
            let _ = self.engine.stop_container(&c.name, 30).await;
            self.engine.remove_container(&c.name).await?;
        }
        let names = Names::new(&e.prefix);
        for v in [names.postgres_volume(), names.server_volume()] {
            if self.engine.volume(&v).await?.is_some() {
                ui::detail(&format!("removing volume {v}"));
                self.engine.remove_volume(&v).await?;
            }
        }
        for p in [
            self.layout.state_file(),
            secrets::master_key_path(&self.layout),
            secrets::setup_token_hash_path(&self.layout),
            marker_path(&self.layout),
        ] {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(Error::io(&p, err)),
            }
        }
        Ok(())
    }

    fn master_key(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(b) = host::read_optional(&secrets::master_key_path(&self.layout))? else {
            return Ok(None);
        };
        Ok(secrets::parse_master_key(&b)
            .ok()
            .map(|k| Zeroizing::new(k.to_vec())))
    }

    fn write_master_key(&self, key: &[u8]) -> Result<()> {
        use base64::Engine as _;
        let path = secrets::master_key_path(&self.layout);
        self.writer.ensure_dir(&self.layout.base, Some((0, 0)))?;
        self.writer
            .ensure_dir(&self.layout.base.join("secrets"), Some((0, 0)))?;
        let text = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(key));
        // The file is 0400: replace it rather than write into it.
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(&path, e)),
        }
        self.writer.write(
            &path,
            text.as_bytes(),
            0o400,
            Some((NONROOT_UID, NONROOT_UID)),
        )
    }

    fn write_state(&self, st: &InstallState) -> Result<()> {
        self.writer.ensure_dir(&self.layout.base, Some((0, 0)))?;
        state::save(&self.writer, &self.layout, st)?;
        // The restored database has its owner already: no setup token to
        // print (the setup page is closed).
        if !secrets::setup_token_hash_path(&self.layout).exists() {
            self.writer
                .ensure_dir(&self.layout.server_secrets(), Some((0, 0)))?;
            secrets::write_setup_token_hash(&self.writer, &self.layout, &SetupToken::generate()?)?;
        }
        Ok(())
    }

    async fn install(&self, load: &dyn DatabaseLoad) -> Result<InstallState> {
        let st = state::load(&self.layout)?
            .ok_or_else(|| Error::Invalid("the install state was not written".into()))?;
        let external_file = self.args.database_url_file.clone();
        let args = InstallArgs {
            yes: self.args.yes,
            version: None,
            dry_run: false,
            target: TargetArgs {
                mode: Some(st.mode),
                mesh: Some(st.mesh),
                port: Some(st.port),
                database_url: None,
                database_url_file: external_file,
                database_allow_insecure_tls: st.database_allow_insecure_tls,
                kubeconfig: None,
            },
            domain: st.panel_domain.clone(),
            // Kept from the restored state (the backup's public URL).
            public_url: None,
            allow_passkey_domain_change: false,
            new_setup_token: false,
            bind: Some(st.bind),
            host: Some(st.host.clone()),
            sans: Vec::new(),
            join_port: st.join_port,
            internal_subnet: st.internal_subnet.clone(),
            mesh_cidr: st.mesh_cidr.clone(),
            headscale_url: st.tailscale_login_server.clone(),
            tailscale_auth_key_file: None,
            firewall: Some(self.args.firewall),
            no_firewall: false,
            mesh_port: st.mesh_port,
            // Empty: the restored state's lists are kept.
            jobs_classes: Vec::new(),
            jobs_class_kinds: Vec::new(),
            registry: st.registry.clone(),
            download_url: Some(st.download_url.clone()),
            dev_trust_key: self.args.dev_trust_key.clone(),
            // A restore runs with the key file from the backup (sealed to
            // the recovery key); move it to Vault Transit afterwards.
            kms: Default::default(),
        };
        let hook = Hook {
            load,
            bundled: self.external_url.is_none(),
        };
        let code = super::install::run_with(self.cli, &args, Some(&hook)).await?;
        if code != ExitCode::SUCCESS {
            return Err(Error::Conflict(
                "the installer did not finish (see above)".into(),
            ));
        }
        state::load(&self.layout)?
            .ok_or_else(|| Error::Invalid("the installer wrote no install state".into()))
    }

    async fn fixup(
        &self,
        prefix: &str,
        backup: Uuid,
        hosts: Option<(String, String)>,
    ) -> Result<serde_json::Value> {
        let mut argv = vec![
            SERVER_BIN.to_owned(),
            "backup".to_owned(),
            "restore-fixup".to_owned(),
            "--backup".to_owned(),
            backup.to_string(),
        ];
        if let Some((old, new)) = hosts {
            argv.extend([
                "--previous-host".to_owned(),
                old,
                "--new-host".to_owned(),
                new,
            ]);
        }
        run_json(&self.engine, prefix, &argv).await
    }

    fn confirm(&self, question: &str) -> Result<bool> {
        prompt::confirm(
            if self.args.yes {
                Answer::AssumeYes
            } else {
                Answer::Interactive
            },
            question,
        )
    }

    fn typed(&self, p: &str, expected: &str) -> Result<bool> {
        if let Some(c) = &self.args.confirm {
            return Ok(c == expected);
        }
        ui::out(p);
        Ok(ask_line(">")? == expected)
    }

    fn say(&self, line: &str) {
        ui::detail(line);
    }
}

/// Loads the dump into the database.
struct RealSink {
    engine: Engine,
    layout: Layout,
    external_url: Option<Zeroizing<String>>,
}

/// Empties the schema, then `pg_restore` (the server owns the objects;
/// owners and grants from the dump are not replayed).
const RESET_SQL: &str = "DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;";

#[async_trait]
impl DumpSink for RealSink {
    async fn restore(&self, dump: ObjectReader) -> Result<()> {
        let docker = self.engine.client();
        match &self.external_url {
            None => {
                let prefix = state::load(&self.layout)?
                    .map_or_else(|| DEFAULT_PREFIX.to_owned(), |s| s.prefix);
                let container = Names::new(&prefix).container("postgres");
                let reset = exec_stdin(
                    docker,
                    &container,
                    vec![
                        "psql".into(),
                        "-v".into(),
                        "ON_ERROR_STOP=1".into(),
                        "-U".into(),
                        "kubeify".into(),
                        "-d".into(),
                        "kubeify".into(),
                        "-c".into(),
                        RESET_SQL.into(),
                    ],
                    Vec::new(),
                    None,
                )
                .await?;
                check("emptying the database", reset)?;
                let out = exec_stdin(
                    docker,
                    &container,
                    vec![
                        "pg_restore".into(),
                        "--no-owner".into(),
                        "--no-acl".into(),
                        "--exit-on-error".into(),
                        "--single-transaction".into(),
                        "-U".into(),
                        "kubeify".into(),
                        "-d".into(),
                        "kubeify".into(),
                    ],
                    Vec::new(),
                    Some(dump),
                )
                .await?;
                check("loading the dump", out)
            }
            Some(url) => external_restore(&self.engine, &self.layout, url, dump).await,
        }
    }
}

fn check(what: &str, (code, stderr): (i64, String)) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    Err(Error::Conflict(format!(
        "{what} failed (exit {code}): {}",
        stderr.trim()
    )))
}

/// Runs `cmd` in `container` with `input` (if any) on stdin; returns the
/// exit code and (capped) stderr.
async fn exec_stdin(
    docker: &Docker,
    container: &str,
    cmd: Vec<String>,
    env: Vec<String>,
    input: Option<ObjectReader>,
) -> Result<(i64, String)> {
    let op = |e: bollard::errors::Error| Error::Conflict(format!("exec in {container}: {e}"));
    let created = docker
        .create_exec(
            container,
            CreateExecOptions::<String> {
                cmd: Some(cmd),
                env: (!env.is_empty()).then_some(env),
                attach_stdin: Some(input.is_some()),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await
        .map_err(op)?;
    let started = docker.start_exec(&created.id, None).await.map_err(op)?;
    let StartExecResults::Attached {
        mut output,
        input: mut stdin,
    } = started
    else {
        return Err(Error::Conflict(format!(
            "exec in {container} did not attach"
        )));
    };
    let feed = async {
        if let Some(mut r) = input {
            let copied = tokio::io::copy(&mut r, &mut stdin).await;
            let _ = stdin.shutdown().await;
            drop(stdin);
            copied
                .map(|_| ())
                .map_err(|e| Error::Conflict(format!("streaming the backup into {container}: {e}")))
        } else {
            drop(stdin);
            Ok(())
        }
    };
    let drain = async {
        let mut stderr = String::new();
        while let Some(chunk) = output.next().await {
            match chunk {
                Ok(LogOutput::StdErr { message }) | Ok(LogOutput::StdOut { message }) => {
                    if stderr.len() < 8 * 1024 {
                        stderr.push_str(&String::from_utf8_lossy(&message));
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        stderr
    };
    let (fed, stderr) = tokio::join!(feed, drain);
    let code = docker
        .inspect_exec(&created.id)
        .await
        .ok()
        .and_then(|i| i.exit_code)
        .unwrap_or(-1);
    // A decryption error (tampering, wrong checksum) surfaces as a failed
    // copy even if pg_restore happened to accept the bytes so far.
    fed?;
    Ok((code, stderr))
}

/// The release's Postgres image (by digest), from the verified release
/// manifest the installer wrote in step 6 (before the database hook).
fn release_postgres_image(layout: &Layout) -> Result<String> {
    let path = layout.release_dir().join(crate::manifest::MANIFEST_FILE);
    let bytes = std::fs::read(&path).map_err(|e| Error::io(&path, e))?;
    let m = crate::manifest::Manifest::parse(&bytes)?;
    let registry = state::load(layout).ok().flatten().and_then(|s| s.registry);
    Ok(stack::Images::from_manifest(&m, registry.as_deref())?.postgres)
}

/// External database: a throwaway container of the release's Postgres
/// image on the host network. The password goes into the exec's
/// environment (`PGPASSWORD`), never into an argument.
async fn external_restore(
    engine: &Engine,
    layout: &Layout,
    url: &str,
    dump: ObjectReader,
) -> Result<()> {
    use bollard::models::{ContainerCreateBody, HostConfig};
    let image = release_postgres_image(layout)?;
    let split = kubeify_core::selfbackup::split_db_password(url).map_err(Error::Invalid)?;
    let docker = engine.client();
    if !engine.image_present(&image).await? {
        engine.pull_image(&image).await?;
    }
    let name = format!("kubeify-restore-{}", Uuid::now_v7().simple());
    docker
        .create_container(
            Some(bollard::query_parameters::CreateContainerOptions {
                name: Some(name.clone()),
                platform: String::new(),
            }),
            ContainerCreateBody {
                image: Some(image.clone()),
                entrypoint: Some(vec!["sleep".into()]),
                cmd: Some(vec!["3600".into()]),
                host_config: Some(HostConfig {
                    network_mode: Some("host".into()),
                    security_opt: Some(vec!["no-new-privileges:true".into()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| Error::Conflict(format!("creating the restore helper: {e}")))?;
    // Secrets in the environment, never in an argument; a private CA
    // (`sslrootcert`, a path inside the server container) as a file.
    let mut env: Vec<String> = split.env();
    let root_cert = match &split.root_cert_path {
        Some(p) => {
            let host = crate::extdb::host_path(p, &layout.server_secrets());
            let pem = std::fs::read(&host).map_err(|e| Error::io(&host, e))?;
            env.push(format!(
                "{}={}",
                kubeify_core::selfbackup::ROOT_CERT_ENV,
                String::from_utf8_lossy(&pem)
            ));
            true
        }
        None => false,
    };
    let url = &split.url;
    let result = async {
        engine.start_container(&name).await?;
        check(
            "emptying the external database",
            exec_stdin(
                docker,
                &name,
                split.command_with_root_cert(
                    vec![
                        "psql".into(),
                        "-v".into(),
                        "ON_ERROR_STOP=1".into(),
                        "--no-password".into(),
                        format!("--dbname={url}"),
                        "-c".into(),
                        RESET_SQL.into(),
                    ],
                    root_cert,
                ),
                env.clone(),
                None,
            )
            .await?,
        )?;
        check(
            "loading the dump into the external database",
            exec_stdin(
                docker,
                &name,
                split.command_with_root_cert(
                    vec![
                        "pg_restore".into(),
                        "--no-owner".into(),
                        "--no-acl".into(),
                        "--exit-on-error".into(),
                        "--single-transaction".into(),
                        "--no-password".into(),
                        format!("--dbname={url}"),
                    ],
                    root_cert,
                ),
                env.clone(),
                Some(dump),
            )
            .await?,
        )
    }
    .await;
    let _ = docker
        .remove_container(
            &name,
            Some(bollard::query_parameters::RemoveContainerOptions {
                force: true,
                v: true,
                ..Default::default()
            }),
        )
        .await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_backup::recovery::ManifestSigningKey;

    #[test]
    fn key_files_with_and_without_a_separate_verify_line() {
        let sk = ManifestSigningKey::generate().unwrap();
        let k = RecoveryPrivateKey::generate()
            .unwrap()
            .with_verify_key(sk.verify_key());
        let v2 = k.to_string();
        let got = parse_recovery_key(&format!("{v2}\n")).unwrap();
        assert_eq!(got.verify_key(), Some(&sk.verify_key()));
        let e = parse_recovery_key("KUBEIFY-RECOVERY-9-xyz").unwrap_err();
        assert!(e.to_string().contains("not a recovery key"), "{e}");
        // The error never echoes the text.
        assert!(!e.to_string().contains("xyz"));
    }

    /// Council R3 (DS 7–8 N9): a restore over a live installation refuses
    /// while its control plane runs an update or the replacement lease is
    /// held elsewhere, unless --force --reason; a control plane that cannot
    /// be asked does not block it.
    #[test]
    fn live_restores_wait_for_update_runs() {
        use super::super::update::ServerStatus;
        assert!(live_restore_guard(None, None).is_ok());
        let idle = ServerStatus::default();
        assert!(live_restore_guard(Some(&idle), None).is_ok());
        let run = ServerStatus {
            active_run: Some("0.1.0 → 0.2.0".into()),
            ..ServerStatus::default()
        };
        let e = live_restore_guard(Some(&run), None).unwrap_err();
        assert!(matches!(e, Error::Conflict(_)), "{e}");
        assert!(e.to_string().contains("in progress"), "{e}");
        assert!(e.to_string().contains("--force --reason"), "{e}");
        let leased = ServerStatus {
            replacement_lease: Some("cli:host-b".into()),
            ..ServerStatus::default()
        };
        let e = live_restore_guard(Some(&leased), None).unwrap_err();
        assert!(e.to_string().contains("cli:host-b"), "{e}");
        assert!(live_restore_guard(Some(&run), Some("the run is stuck")).is_ok());
    }
}
