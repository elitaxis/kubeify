//! `kubeify backup`: Kubeify self-backups on the control-plane host.
//!
//! - `create`: take a self-backup now (`kubeify-server backup create`
//!   inside the server container queues it; the control-plane host's agent
//!   dumps the database and uploads it) and wait for the result.
//! - `list`: recent self-backups.
//! - `recovery-key export`: generate the offline recovery key **here**,
//!   register its public half, and show the private half once.
//!
//! The recovery key is the only thing that decrypts a self-backup on a
//! machine without a running Kubeify (`kubeify restore`). Kubeify stores
//! only its public half; losing the private half makes self-backups
//! unrestorable (existing ones stay sealed to it).

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use kubeify_backup::recovery::RecoveryPrivateKey;
use serde::Deserialize;

use super::admin::{SERVER_BIN, run_json};
use crate::cli::{BackupArgs, BackupCommand, Cli, RecoveryKeyCommand};
use crate::docker::DockerApi;
use crate::error::{Error, Result};
use crate::prompt::{self, Answer};
use crate::stack::{DEFAULT_PREFIX, Layout};
use crate::state::{self, InstallState};
use crate::ui;

/// A self-backup row (`kubeify-server backup list/create`).
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct BackupRow {
    /// ID.
    pub id: uuid::Uuid,
    /// Status.
    pub status: String,
    /// Trigger.
    pub trigger: String,
    /// Kubeify version.
    pub kubeify_version: String,
    /// Schema version.
    pub schema_version: i64,
    /// Bytes stored.
    pub stored_size: i64,
    /// Error.
    #[serde(default)]
    pub error: String,
    /// Created (unix seconds).
    pub created_at: i64,
    /// Finished.
    #[serde(default)]
    pub finished_at: Option<i64>,
    /// Pruned.
    #[serde(default)]
    pub pruned: bool,
}

#[derive(Debug, Deserialize)]
struct KeySet {
    key_id: String,
    #[serde(default)]
    previous_key_id: Option<String>,
    /// The manifest verify key the server generated with it.
    #[serde(default)]
    verify_key: String,
}

fn when(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| unix.to_string())
}

fn render(rows: &[BackupRow]) -> String {
    if rows.is_empty() {
        return "No self-backups yet. Configure a destination and the schedule in Settings → \
                Backups, then run `kubeify backup create`."
            .into();
    }
    let mut s = String::from(
        "ID                                    STATUS     TRIGGER   VERSION   SIZE      CREATED\n",
    );
    for r in rows {
        s.push_str(&format!(
            "{:<37} {:<10} {:<9} {:<9} {:<9} {}{}\n",
            r.id,
            if r.pruned {
                "pruned"
            } else {
                r.status.as_str()
            },
            r.trigger,
            r.kubeify_version,
            format!(
                "{} MiB",
                (r.stored_size.max(0) as u64).div_ceil(1024 * 1024)
            ),
            when(r.created_at),
            if r.error.is_empty() {
                String::new()
            } else {
                format!("  ({})", r.error)
            }
        ));
    }
    s
}

/// Runs `kubeify backup`.
pub async fn run(cli: &Cli, args: &BackupArgs) -> Result<ExitCode> {
    if !crate::host::is_root() {
        return Err(Error::NotRoot("backup"));
    }
    let layout = Layout::new(&cli.state_dir);
    let st = state::load(&layout)?.ok_or_else(|| {
        Error::Conflict("Kubeify is not installed on this machine (no install state)".into())
    })?;
    let (engine, _) = super::connect_docker().await?;
    match &args.command {
        BackupCommand::Create { no_wait, json } => {
            create(&engine, &st.prefix, *no_wait, *json).await
        }
        BackupCommand::List { json } => {
            let rows: Vec<BackupRow> = run_json(
                &engine,
                &st.prefix,
                &argv(&["backup", "list", "--limit", "50"]),
            )
            .await?;
            if *json {
                ui::out(&serde_json::to_string_pretty(&rows).unwrap_or_default());
            } else {
                ui::out(&render(&rows));
            }
            Ok(ExitCode::SUCCESS)
        }
        BackupCommand::RecoveryKey(RecoveryKeyCommand::Export { out, rotate, yes }) => {
            export_key(&engine, &st.prefix, out.as_deref(), *rotate, *yes).await
        }
    }
}

fn argv(rest: &[&str]) -> Vec<String> {
    std::iter::once(SERVER_BIN)
        .chain(rest.iter().copied())
        .map(str::to_owned)
        .collect()
}

async fn create(
    docker: &dyn DockerApi,
    prefix: &str,
    no_wait: bool,
    json: bool,
) -> Result<ExitCode> {
    let mut a = vec!["backup", "create"];
    if !no_wait {
        a.extend(["--wait", "4h"]);
        ui::detail(
            "taking a self-backup (database dump, encrypted, uploaded); this can take a while",
        );
    }
    let row: BackupRow = run_json(docker, prefix, &argv(&a)).await?;
    if json {
        ui::out(&serde_json::to_string_pretty(&row).unwrap_or_default());
    } else {
        ui::out(&render(std::slice::from_ref(&row)));
    }
    Ok(match row.status.as_str() {
        "succeeded" | "queued" | "running" => ExitCode::SUCCESS,
        "partial" => {
            ui::warn("the backup reached only some destinations (see the error)");
            ExitCode::SUCCESS
        }
        _ => ExitCode::FAILURE,
    })
}

const KEY_WARNING: &str = "\
The recovery key decrypts Kubeify self-backups on a new machine (`kubeify restore`).
Kubeify keeps only its public half: the private key is shown ONCE and stored nowhere.
Keep it offline and separate from the backups (a password manager, a printed copy in
a safe). Anyone with the key AND a backup can read all of Kubeify's secrets; without
the key, a self-backup cannot be restored.";

async fn export_key(
    docker: &dyn DockerApi,
    prefix: &str,
    out: Option<&Path>,
    rotate: bool,
    yes: bool,
) -> Result<ExitCode> {
    ui::out(KEY_WARNING);
    if rotate {
        ui::warn(
            "--rotate: new backups are sealed to the new key; backups taken before still need \
             the old key, keep it until they have expired",
        );
    }
    let answer = if yes {
        Answer::AssumeYes
    } else {
        Answer::Interactive
    };
    if !prompt::confirm(answer, "Generate the recovery key now?")? {
        return Err(Error::Aborted("cancelled; nothing was changed".into()));
    }
    let key = RecoveryPrivateKey::generate()
        .map_err(|e| Error::Invalid(format!("cannot generate the recovery key: {e}")))?;
    let public = key.public();
    // The private key is written (or shown) BEFORE its public half is
    // registered (DS R1 F13): if this process dies after the registration,
    // the operator still holds the key every new backup is sealed to. The
    // verify key the server generates is added afterwards.
    let first = key.to_secret_string();
    let file = match out {
        Some(path) => {
            let mut f = create_new_private(path)?;
            if let Err(e) = write_line(&mut f, first.as_bytes()) {
                let _ = std::fs::remove_file(path);
                return Err(Error::io(path, e));
            }
            Some(f)
        }
        None => {
            ui::out("\nRecovery key (shown once; the line that completes it follows):\n");
            ui::secret_out(&format!("  {}\n", first.as_str()));
            None
        }
    };
    let mut a = vec![
        "backup".to_owned(),
        "set-recovery-key".to_owned(),
        public.to_string(),
    ];
    if rotate {
        a.push("--rotate".into());
    }
    let mut full = vec![SERVER_BIN.to_owned()];
    full.extend(a);
    let set: KeySet = match run_json(docker, prefix, &full).await {
        Ok(s) => s,
        Err(e) => {
            if let Some(path) = out {
                let _ = std::fs::remove_file(path);
            } else {
                ui::warn("nothing was registered: discard the key shown above");
            }
            return Err(e);
        }
    };
    let verify =
        kubeify_backup::recovery::ManifestVerifyKey::parse(&set.verify_key).map_err(|_| {
            Error::Invalid(
            "the control plane did not return a manifest verify key (an older kubeify-server?); \
             update Kubeify first"
                .into(),
        )
        })?;
    let verify_line = verify.to_string();
    let key = key.with_verify_key(verify);
    let secret = key.to_secret_string();
    match (out, file) {
        (Some(path), Some(mut f)) => match replace_private(path, secret.as_bytes())
            .or_else(|_| write_line(&mut f, verify_line.as_bytes()))
        {
            Ok(()) => ui::out(&format!(
                "\nWrote the recovery key ({}) to {} (mode 0600). Move it off this server now.",
                set.key_id,
                path.display()
            )),
            Err(e) => {
                // The private key is in the file; the verify key is not.
                ui::warn(&format!(
                    "cannot add the verify key to {}: {e}; add this line to it:",
                    path.display()
                ));
                ui::out(&format!("  {verify_line}\n"));
            }
        },
        _ => {
            ui::out(&format!(
                "\nRecovery key {} registered. Keep this single line instead of the one above \
                 (it also holds the verify key restores check backups with):\n",
                set.key_id
            ));
            ui::secret_out(&format!("  {}\n", secret.as_str()));
        }
    }
    if let Some(prev) = set.previous_key_id {
        ui::out(&format!(
            "It replaces {prev}; keep that key until backups sealed to it have expired."
        ));
    }
    ui::out(
        "Self-backups are sealed to this key from now on. Test it: `kubeify restore --from <…> \
         --list` on any machine lists the backups; a restore needs the key.",
    );
    Ok(ExitCode::SUCCESS)
}

fn create_new_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::io(path, e))
}

/// Replaces `path` atomically with `data` (a new 0600 file renamed over
/// it): the file holds either the old or the new text, never a mix.
fn replace_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("kubeify-new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = create_new_private(&tmp).map_err(|e| std::io::Error::other(e.to_string()))?;
    let r = write_line(&mut f, data).and_then(|()| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Appends a line and makes it durable.
fn write_line(f: &mut std::fs::File, data: &[u8]) -> std::io::Result<()> {
    f.write_all(data)
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
}

/// Records this host's install settings in the database (for future
/// self-backups). Best effort: an older server without the command, or a
/// server that is not up, only logs a warning.
pub async fn record_install(
    docker: &dyn DockerApi,
    st: &InstallState,
    postgres_image: Option<String>,
) {
    let settings = crate::dr::install_settings(st, postgres_image);
    let Ok(json) = serde_json::to_string(&settings) else {
        return;
    };
    let a = vec![
        SERVER_BIN.to_owned(),
        "backup".to_owned(),
        "record-install".to_owned(),
        "--settings".to_owned(),
        json,
    ];
    if let Err(e) = run_json::<serde_json::Value>(docker, &st.prefix, &a).await {
        tracing::warn!(error = %e, "could not record the install settings for self-backups");
    }
}

/// Prefix of the install on this host (for commands that run before the
/// state exists).
#[must_use]
pub fn prefix_of(st: Option<&InstallState>) -> String {
    st.map_or_else(|| DEFAULT_PREFIX.to_owned(), |s| s.prefix.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_render() {
        assert!(render(&[]).contains("No self-backups"));
        let r = BackupRow {
            id: uuid::Uuid::nil(),
            status: "succeeded".into(),
            trigger: "cli".into(),
            kubeify_version: "0.1.0".into(),
            schema_version: 1,
            stored_size: 3 * 1024 * 1024 + 1,
            error: String::new(),
            created_at: 0,
            finished_at: None,
            pruned: false,
        };
        let s = render(&[r]);
        assert!(s.contains("4 MiB") && s.contains("succeeded"), "{s}");
    }

    #[test]
    fn private_key_files_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("rk");
        write_line(
            &mut create_new_private(&p).unwrap(),
            b"KUBEIFY-RECOVERY-2-x",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(create_new_private(&p).is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"KUBEIFY-RECOVERY-2-x\n");
    }

    /// DS R1 F13: the private key line is written before the public half
    /// is registered, the verify key line after; the file reads back as
    /// one recovery key.
    #[test]
    fn the_key_file_is_written_in_two_durable_steps() {
        use kubeify_backup::recovery::{ManifestSigningKey, RecoveryPrivateKey};
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("rk");
        let key = RecoveryPrivateKey::generate().unwrap();
        let mut f = create_new_private(&p).unwrap();
        write_line(&mut f, key.to_secret_string().as_bytes()).unwrap();
        // Registration could die here: the file already holds the key.
        let text = std::fs::read_to_string(&p).unwrap();
        let alone = RecoveryPrivateKey::parse_text(&text).unwrap();
        assert_eq!(alone.public(), key.public());
        let verify = ManifestSigningKey::generate().unwrap().verify_key();
        write_line(&mut f, verify.to_string().as_bytes()).unwrap();
        let both = RecoveryPrivateKey::parse_text(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(both.public(), key.public());
        assert_eq!(both.verify_key(), Some(&verify));
        // After the registration the file becomes the single final line.
        let fin = key.with_verify_key(verify);
        replace_private(&p, fin.to_secret_string().as_bytes()).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.starts_with("KUBEIFY-RECOVERY-2-") && text.lines().count() == 1);
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
