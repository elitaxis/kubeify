//! `kubeify login`, `kubeify logout`, `kubeify whoami` (n88).

use std::io::{BufRead as _, IsTerminal as _};

use crate::cli::{LoginArgs, LogoutArgs, RemoteArgs};
use crate::remote::client::Client;
use crate::remote::config::{self, Env, Profile, Stored};
use crate::remote::token::ApiToken;
use crate::remote::{ExitCode, RemoteError, Result};
use crate::ui;

/// Reads the token: from stdin with `--token-stdin`, else asked on the
/// terminal without echo.
fn read_token(from_stdin: bool) -> Result<ApiToken> {
    let raw = zeroize::Zeroizing::new(if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| RemoteError::usage(format!("cannot read the token from stdin: {e}")))?;
        line
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(RemoteError::usage(
                "no terminal to ask for the token: pipe it with --token-stdin, or set KUBEIFY_TOKEN",
            ));
        }
        rpassword::prompt_password("API token (kbt_..., Account → API tokens): ")
            .map_err(|e| RemoteError::usage(format!("cannot read the token: {e}")))?
    });
    ApiToken::parse(&raw).map_err(RemoteError::usage)
}

/// Who the token belongs to (`GET /api/v1/me`).
fn who(client: &Client) -> Result<String> {
    let me = client.expect(client.get("/api/v1/me")?)?;
    let email = me["user"]["email"].as_str().unwrap_or("?");
    Ok(
        match me["user"]["display_name"]
            .as_str()
            .filter(|n| !n.is_empty())
        {
            Some(n) => format!("{n} <{email}>"),
            None => email.to_owned(),
        },
    )
}

/// `kubeify login`.
///
/// # Errors
/// Invalid URL or token, a refused token, an unwritable config file.
pub fn login(args: &LoginArgs) -> Result<ExitCode> {
    let env = Env::from_process();
    let url = args
        .url
        .clone()
        .or_else(|| env.url.clone())
        .ok_or_else(|| {
            RemoteError::usage("which control plane? `kubeify login https://kubeify.example.com`")
        })?;
    let url = config::normalize_url(&url)?;
    let token = read_token(args.token_stdin)?;
    let ca_file = match &args.ca_file {
        Some(p) => Some(
            p.canonicalize()
                .map_err(|e| RemoteError::usage(format!("the CA file {}: {e}", p.display())))?,
        ),
        None => None,
    };
    let profile = Profile {
        url: url.clone(),
        token: Some(token.clone()),
        ca_file: ca_file.clone(),
        source: "login",
    };
    let client = Client::new(&profile)?;
    let user = who(&client)?;
    let path = env.config_path().ok_or_else(|| {
        RemoteError::usage("no home directory to store the login in; set KUBEIFY_CONFIG")
    })?;
    config::save(
        &path,
        &Stored {
            url: url.clone(),
            token: token.expose().to_owned(),
            ca_file,
        },
    )?;
    ui::out(&format!(
        "Signed in to {url} as {user} (token {}…). Saved to {}.",
        token.prefix(),
        path.display()
    ));
    Ok(ExitCode::Success)
}

/// `kubeify logout`.
///
/// # Errors
/// The config file could not be deleted.
pub fn logout(_args: &LogoutArgs) -> Result<ExitCode> {
    let env = Env::from_process();
    let Some(path) = env.config_path() else {
        ui::out("Not signed in.");
        return Ok(ExitCode::Success);
    };
    if config::remove(&path)? {
        ui::out(&format!(
            "Signed out: removed {}. The token itself stays valid until it expires or you revoke it (Account → API tokens).",
            path.display()
        ));
    } else {
        ui::out("Not signed in.");
    }
    if env.token.is_some() {
        ui::warn("KUBEIFY_TOKEN is still set in this environment");
    }
    Ok(ExitCode::Success)
}

/// `kubeify whoami`.
///
/// # Errors
/// Not signed in, a refused token, the control plane unreachable.
pub fn whoami(args: &RemoteArgs) -> Result<ExitCode> {
    let env = Env::from_process();
    let profile = config::resolve(args.url.as_deref(), args.ca_file.as_deref(), &env)?;
    let client = Client::new(&profile)?;
    let user = who(&client)?;
    let prefix = profile
        .token
        .as_ref()
        .map(ApiToken::prefix)
        .unwrap_or_default();
    ui::out(&format!(
        "{user}\ncontrol plane: {}\ntoken: {prefix}… (from {})",
        profile.url, profile.source
    ));
    Ok(ExitCode::Success)
}
