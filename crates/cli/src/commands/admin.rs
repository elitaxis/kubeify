//! `kubeify admin reset` and `kubeify admin list-admins`: account recovery
//! on the host.
//!
//! Both run `kubeify-server admin ... --json` inside the running server
//! container through the Docker API (an exec as the container's own user,
//! with its environment and secrets), parse the JSON and print it. They
//! need root: root on the host already controls Kubeify (the Docker daemon,
//! the master key), and the output contains a single-use password reset
//! token.

use std::process::ExitCode;

use serde::{Deserialize, Serialize};

use crate::cli::{AdminArgs, AdminCommand, Cli};
use crate::docker::{DockerApi, RunState};
use crate::error::{Error, Result};
use crate::stack::{DEFAULT_PREFIX, Layout, Names};
use crate::{host, state, ui};

/// The server binary inside its image.
pub const SERVER_BIN: &str = "/usr/local/bin/kubeify-server";

/// What to reset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResetRequest {
    /// The account's email.
    pub email: String,
    /// Remove TOTP and recovery codes.
    pub disable_2fa: bool,
    /// Remove every passkey.
    pub remove_passkeys: bool,
    /// Keep existing sessions signed in.
    pub keep_sessions: bool,
}

/// `kubeify-server admin reset --json` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetOutcome {
    /// User ID.
    pub user_id: String,
    /// Email.
    pub email: String,
    /// The reset link (when the server knows its public URL).
    pub reset_url: Option<String>,
    /// The single-use reset token.
    pub reset_token: String,
    /// Expiry (RFC 3339).
    pub expires_at: String,
    /// Sessions signed out.
    pub sessions_revoked: u64,
    /// API tokens revoked (absent from older servers).
    #[serde(default)]
    pub tokens_revoked: u64,
    /// TOTP and recovery codes removed.
    pub two_factor_disabled: bool,
    /// Passkeys removed.
    pub passkeys_removed: u64,
    /// The account was re-enabled.
    pub account_enabled: bool,
    /// Password sign-in was re-enabled instance-wide.
    pub password_sign_in_enabled: bool,
}

/// `kubeify-server admin list-admins --json` output (one entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admin {
    /// User ID.
    pub user_id: String,
    /// Email.
    pub email: String,
    /// Name.
    pub display_name: String,
}

/// The `kubeify-server` command line for a reset.
#[must_use]
pub fn reset_argv(req: &ResetRequest) -> Vec<String> {
    let mut argv = vec![
        SERVER_BIN.to_owned(),
        "admin".to_owned(),
        "reset".to_owned(),
        "--email".to_owned(),
        req.email.clone(),
    ];
    for (on, flag) in [
        (req.disable_2fa, "--disable-2fa"),
        (req.remove_passkeys, "--remove-passkeys"),
        (req.keep_sessions, "--keep-sessions"),
    ] {
        if on {
            argv.push(flag.to_owned());
        }
    }
    argv.push("--json".to_owned());
    argv
}

/// The `kubeify-server` command line for listing admins.
#[must_use]
pub fn list_admins_argv() -> Vec<String> {
    [SERVER_BIN, "admin", "list-admins", "--json"]
        .map(str::to_owned)
        .to_vec()
}

/// Runs `argv` in the instance's server container and parses its JSON.
pub(crate) async fn run_json<T: for<'de> Deserialize<'de>>(
    docker: &dyn DockerApi,
    prefix: &str,
    argv: &[String],
) -> Result<T> {
    let name = Names::new(prefix).container("server");
    match docker.container(&name).await? {
        Some(c) if c.state == RunState::Running => {}
        Some(_) => {
            return Err(Error::Conflict(format!(
                "the server container {name} is not running; start it with `kubeify install` (repair) and try again"
            )));
        }
        None => {
            return Err(Error::Conflict(format!(
                "no server container {name} found; is Kubeify installed on this host?"
            )));
        }
    }
    let out = docker.exec(&name, argv).await?;
    if out.exit_code != 0 {
        let msg = out.stderr.trim();
        return Err(Error::Invalid(if msg.is_empty() {
            format!("kubeify-server exited with status {}", out.exit_code)
        } else {
            msg.to_owned()
        }));
    }
    parse_json_output(&out.stdout)
}

/// Parses `kubeify-server ... --json` output: the whole of stdout, or else
/// its last line that is valid JSON of the expected shape (older servers
/// wrote log lines to stdout too).
fn parse_json_output<T: for<'de> Deserialize<'de>>(stdout: &str) -> Result<T> {
    match serde_json::from_str(stdout.trim()) {
        Ok(v) => Ok(v),
        Err(e) => stdout
            .lines()
            .rev()
            .find_map(|l| serde_json::from_str(l.trim()).ok())
            .ok_or_else(|| Error::Invalid(format!("unexpected output from kubeify-server: {e}"))),
    }
}

/// Resets an account through the server container.
pub async fn reset(
    docker: &dyn DockerApi,
    prefix: &str,
    req: &ResetRequest,
) -> Result<ResetOutcome> {
    run_json(docker, prefix, &reset_argv(req)).await
}

/// Lists instance admins through the server container.
pub async fn list_admins(docker: &dyn DockerApi, prefix: &str) -> Result<Vec<Admin>> {
    run_json(docker, prefix, &list_admins_argv()).await
}

/// Human-readable reset result (contains the secret token).
#[must_use]
pub fn render_reset(o: &ResetOutcome) -> String {
    let mut text = format!("Account reset: {} ({})\n\n", o.email, o.user_id);
    match &o.reset_url {
        Some(url) => {
            text.push_str("Open this single-use link to choose a new password:\n\n");
            text.push_str(&format!("    {url}\n\n"));
        }
        None => {
            text.push_str(
                "Single-use reset token (POST /api/v1/auth/password/reset with a new password):\n\n",
            );
            text.push_str(&format!("    {}\n\n", o.reset_token));
        }
    }
    text.push_str(&format!(
        "It expires at {} (1 hour). Anyone holding it can set the password: share it only with the account owner.\n",
        o.expires_at
    ));
    text.push_str(&format!("Signed out {} session(s).\n", o.sessions_revoked));
    text.push_str(&format!("Revoked {} API token(s).\n", o.tokens_revoked));
    if o.two_factor_disabled {
        text.push_str("Removed the authenticator app and recovery codes.\n");
    }
    if o.passkeys_removed > 0 {
        text.push_str(&format!("Removed {} passkey(s).\n", o.passkeys_removed));
    }
    if o.account_enabled {
        text.push_str("Re-enabled the account.\n");
    }
    if o.password_sign_in_enabled {
        text.push_str("Re-enabled password sign-in for this instance.\n");
    }
    text
}

fn render_admins(admins: &[Admin]) -> String {
    if admins.is_empty() {
        return "No active instance admins.".to_owned();
    }
    let mut text = format!("{:<40} {:<30} {}\n", "EMAIL", "NAME", "USER ID");
    for a in admins {
        text.push_str(&format!(
            "{:<40} {:<30} {}\n",
            a.email, a.display_name, a.user_id
        ));
    }
    text
}

/// Runs `kubeify admin ...`.
pub async fn run(cli: &Cli, args: &AdminArgs) -> Result<ExitCode> {
    if !host::is_root() {
        return Err(Error::NotRoot(match args.command {
            AdminCommand::Reset { .. } => "admin reset --email <email>",
            AdminCommand::ListAdmins { .. } => "admin list-admins",
        }));
    }
    let layout = Layout::new(&cli.state_dir);
    let prefix = state::load(&layout)?.map_or_else(|| DEFAULT_PREFIX.to_owned(), |s| s.prefix);
    let (engine, _) = super::connect_docker().await?;
    match &args.command {
        AdminCommand::Reset {
            email,
            disable_2fa,
            remove_passkeys,
            keep_sessions,
            json,
        } => {
            let req = ResetRequest {
                email: email.trim().to_owned(),
                disable_2fa: *disable_2fa,
                remove_passkeys: *remove_passkeys,
                keep_sessions: *keep_sessions,
            };
            let o = reset(&engine, &prefix, &req).await?;
            if *json {
                let s =
                    serde_json::to_string_pretty(&o).map_err(|e| Error::Invalid(e.to_string()))?;
                ui::secret_out(&s);
            } else {
                ui::secret_out(&render_reset(&o));
            }
        }
        AdminCommand::ListAdmins { json } => {
            let admins = list_admins(&engine, &prefix).await?;
            if *json {
                let s = serde_json::to_string_pretty(&admins)
                    .map_err(|e| Error::Invalid(e.to_string()))?;
                ui::out(&s);
            } else {
                ui::out(&render_admins(&admins));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::docker::{ContainerInfo, ExecOutput, Health};
    use crate::reconcile::tests::FakeDocker;

    fn docker_with_server(state: RunState, reply: ExecOutput) -> FakeDocker {
        let d = FakeDocker::default();
        {
            let mut s = d.0.lock().unwrap();
            s.containers.insert(
                "kubeify-server".into(),
                ContainerInfo {
                    name: "kubeify-server".into(),
                    image: "ghcr.io/elitaxis/kubeify-server@sha256:aa".into(),
                    labels: BTreeMap::new(),
                    state,
                    health: Health::Healthy,
                },
            );
            s.exec_reply = Some(reply);
        }
        d
    }

    const OUTCOME: &str = r#"{
      "user_id": "0193f0a0-0000-7000-8000-000000000001",
      "email": "owner@example.com",
      "reset_url": "https://203.0.113.7:8443/reset-password#token=kbr_abc",
      "reset_token": "kbr_abc",
      "expires_at": "2026-12-02T13:00:00Z",
      "sessions_revoked": 2,
      "two_factor_disabled": true,
      "passkeys_removed": 0,
      "account_enabled": false,
      "password_sign_in_enabled": false
    }"#;

    #[tokio::test]
    async fn reset_runs_the_server_command_in_the_server_container() {
        let d = docker_with_server(
            RunState::Running,
            ExecOutput {
                exit_code: 0,
                stdout: OUTCOME.into(),
                stderr: String::new(),
            },
        );
        let req = ResetRequest {
            email: "owner@example.com".into(),
            disable_2fa: true,
            remove_passkeys: true,
            keep_sessions: true,
        };
        let o = reset(&d, "kubeify", &req).await.unwrap();
        assert_eq!(o.reset_token, "kbr_abc");
        assert_eq!(o.sessions_revoked, 2);
        assert_eq!(
            d.calls(),
            [
                "exec kubeify-server /usr/local/bin/kubeify-server admin reset --email owner@example.com --disable-2fa --remove-passkeys --keep-sessions --json"
            ]
        );
        let text = render_reset(&o);
        assert!(text.contains("https://203.0.113.7:8443/reset-password#token=kbr_abc"));
        assert!(text.contains("2026-12-02T13:00:00Z"));
        assert!(text.contains("Removed the authenticator app"));
    }

    #[test]
    fn flags_are_passed_only_when_set() {
        let argv = reset_argv(&ResetRequest {
            email: "a@b.c".into(),
            ..ResetRequest::default()
        });
        assert_eq!(
            argv,
            [SERVER_BIN, "admin", "reset", "--email", "a@b.c", "--json"]
        );
        // The email is a single argument, never interpreted by a shell.
        let argv = reset_argv(&ResetRequest {
            email: "x@y.z; rm -rf /".into(),
            ..ResetRequest::default()
        });
        assert_eq!(argv[4], "x@y.z; rm -rf /");
    }

    #[tokio::test]
    async fn server_errors_are_reported() {
        let d = docker_with_server(
            RunState::Running,
            ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "kubeify-server admin reset: no user with this email\n".into(),
            },
        );
        let err = reset(
            &d,
            "kubeify",
            &ResetRequest {
                email: "ghost@example.com".into(),
                ..ResetRequest::default()
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("no user with this email"), "{err}");
    }

    #[tokio::test]
    async fn a_stopped_or_missing_server_is_explained() {
        let d = docker_with_server(RunState::Exited(1), ExecOutput::default());
        let err = list_admins(&d, "kubeify").await.unwrap_err();
        assert!(err.to_string().contains("not running"), "{err}");
        assert!(d.calls().is_empty(), "nothing executed");
        let err = list_admins(&FakeDocker::default(), "kubeify")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no server container"), "{err}");
    }

    #[tokio::test]
    async fn list_admins_parses_the_server_output() {
        let d = docker_with_server(
            RunState::Running,
            ExecOutput {
                exit_code: 0,
                stdout: r#"[{"user_id":"u1","email":"owner@example.com","display_name":"Owner"}]"#
                    .into(),
                stderr: String::new(),
            },
        );
        let admins = list_admins(&d, "kubeify").await.unwrap();
        assert_eq!(admins[0].email, "owner@example.com");
        assert_eq!(
            d.calls(),
            ["exec kubeify-server /usr/local/bin/kubeify-server admin list-admins --json"]
        );
        assert!(render_admins(&admins).contains("owner@example.com"));
    }
}
