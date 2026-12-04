//! Outbound HTTP for notification channels, with the SSRF guard.
//!
//! - **URLs** ([`check_url`]): `https` (generic webhooks may use `http`,
//!   for receivers on a LAN), no user info, no fragment. Slack, Discord and
//!   Telegram are restricted to their official hosts and paths unless
//!   `notifications.official_hosts_only` is off.
//! - **Addresses**: every request resolves through [`GuardedResolver`],
//!   which drops loopback, link-local and cloud metadata addresses and
//!   Kubeify's own private networks (the mesh, the control plane's internal
//!   network) unless the host is on `deploy.allowed_internal_hosts`;
//!   IP-literal hosts are checked the same way before sending. Redirects
//!   are never followed (a public URL can't bounce to an internal one).
//!   Proxy variables from the environment (`HTTPS_PROXY`, `HTTP_PROXY`,
//!   `ALL_PROXY`) are ignored: a proxy would resolve the host again and
//!   connect wherever it likes, bypassing the guard.
//! - **Secrets**: webhook URLs and bot tokens are credentials; errors are
//!   built without the URL (`reqwest::Error::without_url`) and response
//!   bodies are never echoed beyond a short, control-character-free
//!   summary.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use kubeify_core::validate::net;
use url::Url;

use crate::state::AppState;

/// One request's timeout.
pub const TIMEOUT: Duration = Duration::from_secs(15);
/// Most bytes of a response read (for error summaries).
const MAX_BODY: usize = 16 * 1024;

/// Which channel a URL is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Slack incoming webhook.
    Slack,
    /// Discord webhook.
    Discord,
    /// Generic webhook.
    Webhook,
}

/// Official Slack webhook hosts.
pub const SLACK_HOSTS: &[&str] = &["hooks.slack.com"];
/// Official Discord webhook hosts.
pub const DISCORD_HOSTS: &[&str] = &[
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
];

/// Checks a channel URL (shape and, for Slack/Discord, the official host).
/// Returns the parsed URL or a user-facing reason.
///
/// # Errors
///
/// A message suitable for a field error (never contains the URL's path or
/// query, which may hold the credential).
pub fn check_url(raw: &str, target: Target, official_only: bool) -> Result<Url, String> {
    let raw = raw.trim();
    if raw.len() > 2048 {
        return Err("the URL is too long".to_owned());
    }
    let u = Url::parse(raw).map_err(|_| "not a valid URL".to_owned())?;
    let https_only = target != Target::Webhook && official_only;
    match u.scheme() {
        "https" => {}
        "http" if !https_only => {}
        _ => {
            return Err(if https_only {
                "use an https:// URL".to_owned()
            } else {
                "use an https:// (or http://) URL".to_owned()
            });
        }
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("the URL must not contain a user name or password".to_owned());
    }
    if u.fragment().is_some() {
        return Err("the URL must not contain a fragment (#...)".to_owned());
    }
    let Some(host) = u.host_str() else {
        return Err("the URL has no host".to_owned());
    };
    let host = host.to_ascii_lowercase();
    if official_only {
        match target {
            Target::Slack => {
                if !SLACK_HOSTS.contains(&host.as_str()) || !u.path().starts_with("/services/") {
                    return Err(
                        "use a Slack incoming webhook URL (https://hooks.slack.com/services/...)"
                            .to_owned(),
                    );
                }
            }
            Target::Discord => {
                if !DISCORD_HOSTS.contains(&host.as_str())
                    || !u.path().starts_with("/api/webhooks/")
                {
                    return Err(
                        "use a Discord webhook URL (https://discord.com/api/webhooks/...)"
                            .to_owned(),
                    );
                }
            }
            Target::Webhook => {}
        }
    }
    if u.port().is_some_and(|p| p == 0) {
        return Err("the URL has an invalid port".to_owned());
    }
    Ok(u)
}

/// What the guard needs to know.
#[derive(Debug, Default, Clone)]
pub struct Guard {
    /// Kubeify's private networks (CIDRs).
    pub internal: Vec<String>,
    /// `deploy.allowed_internal_hosts`.
    pub allowed: Vec<String>,
    /// Integration tests talk to mock receivers on loopback.
    pub allow_loopback: bool,
}

/// Why an address may not be contacted (`None`: allowed).
#[must_use]
pub fn refused(host: &str, ip: IpAddr, g: &Guard) -> Option<&'static str> {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let allowlisted = g.allowed.iter().any(|e| {
        let e = e.trim().to_ascii_lowercase();
        e == h
            || e.rsplit_once(':')
                .is_some_and(|(eh, _)| eh.trim_matches(['[', ']']) == h)
    });
    match net::fixed_reason(ip) {
        Some(_) if g.allow_loopback && ip.is_loopback() => None,
        Some(r) => Some(r),
        None if allowlisted => None,
        None => net::refused_reason(ip, &g.internal),
    }
}

fn guard() -> &'static RwLock<Guard> {
    static G: OnceLock<RwLock<Guard>> = OnceLock::new();
    G.get_or_init(|| RwLock::new(Guard::default()))
}

fn current_guard() -> Guard {
    guard().read().map(|g| g.clone()).unwrap_or_default()
}

/// Refreshes the guard from the configuration and the private networks.
pub async fn refresh_guard(state: &AppState) {
    let internal = crate::deploy::git::internal_networks(state)
        .await
        .unwrap_or_default();
    if let Ok(mut g) = guard().write() {
        g.internal = internal;
        g.allowed
            .clone_from(&state.config.deploy.allowed_internal_hosts);
        g.allow_loopback = cfg!(feature = "test-auth");
    }
}

/// DNS resolution that drops addresses Kubeify must not contact.
#[derive(Debug, Default)]
struct GuardedResolver;

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let g = current_guard();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| refused(&host, a.ip(), &g).is_none())
                .collect();
            if addrs.is_empty() {
                return Err(format!(
                    "{host} resolves only to addresses Kubeify does not contact (loopback, link-local, cloud metadata or its private networks)"
                )
                .into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn client() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            // A proxy would resolve the host itself, past the guard.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .dns_resolver(Arc::new(GuardedResolver))
            .user_agent(concat!("Kubeify-Notifications/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "cannot build the notification HTTP client");
                reqwest::Client::new()
            })
    })
}

/// A failed send.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// Worth retrying (network, timeout, 429, 5xx). `retry_after` from a
    /// 429's `Retry-After`.
    #[error("{message}")]
    Transient {
        /// What happened (no secrets).
        message: String,
        /// Server-requested delay.
        retry_after: Option<Duration>,
    },
    /// Won't work without a change (bad URL, refused address, 4xx).
    #[error("{0}")]
    Permanent(String),
}

impl SendError {
    /// A permanent error.
    pub fn permanent(m: impl Into<String>) -> Self {
        Self::Permanent(m.into())
    }

    /// A transient error.
    pub fn transient(m: impl Into<String>) -> Self {
        Self::Transient {
            message: m.into(),
            retry_after: None,
        }
    }
}

fn summary(body: &str) -> String {
    let s: String = body.chars().filter(|c| !c.is_control()).take(200).collect();
    s.trim().to_owned()
}

/// Checks an IP-literal host before sending (names go through the
/// resolver).
fn check_literal(u: &Url) -> Result<(), SendError> {
    let ip = match u.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => return Ok(()),
    };
    match refused(&ip.to_string(), ip, &current_guard()) {
        Some(r) => Err(SendError::permanent(format!(
            "{ip} is {r}; Kubeify does not send notifications there"
        ))),
        None => Ok(()),
    }
}

/// Refuses, up front, a URL whose host is an IP address Kubeify never
/// contacts (host names are checked when they resolve, at every send).
///
/// # Errors
///
/// A user-facing reason.
pub async fn check_destination(state: &AppState, raw: &str) -> Result<(), String> {
    refresh_guard(state).await;
    let u = Url::parse(raw).map_err(|_| "not a valid URL".to_owned())?;
    check_literal(&u).map_err(|e| e.to_string())
}

/// POSTs `body` (JSON) to `url` with `headers`; `Ok` on any 2xx.
///
/// # Errors
///
/// See [`SendError`]; messages never contain the URL.
pub async fn post_json(
    state: &AppState,
    url: &Url,
    headers: &[(&str, String)],
    body: Vec<u8>,
) -> Result<(), SendError> {
    refresh_guard(state).await;
    check_literal(url)?;
    let mut req = client()
        .post(url.clone())
        .header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let resp = match req.body(body).send().await {
        Ok(r) => r,
        Err(e) => {
            let e = e.without_url();
            let mut cause: Option<&dyn std::error::Error> = std::error::Error::source(&e);
            while let Some(c) = cause {
                let text = c.to_string();
                if text.contains("does not contact") {
                    return Err(SendError::permanent(text));
                }
                cause = c.source();
            }
            return Err(SendError::transient(if e.is_timeout() {
                "the receiver did not answer in time".to_owned()
            } else if e.is_connect() {
                format!(
                    "cannot connect to {}",
                    url.host_str().unwrap_or("the receiver")
                )
            } else {
                format!("request failed: {e}")
            }));
        }
    };
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let retry_after = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.min(3600)));
    let bytes = resp.bytes().await.unwrap_or_default();
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_BODY)]).into_owned();
    let what = summary(&text);
    let message = if what.is_empty() {
        format!("the receiver answered {}", status.as_u16())
    } else {
        format!("the receiver answered {}: {what}", status.as_u16())
    };
    if status.as_u16() == 429 || status.is_server_error() || status.as_u16() == 408 {
        Err(SendError::Transient {
            message,
            retry_after,
        })
    } else if status.is_redirection() {
        Err(SendError::permanent(format!(
            "the receiver answered {} (a redirect); Kubeify does not follow redirects",
            status.as_u16()
        )))
    } else {
        Err(SendError::Permanent(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_hosts() {
        assert!(
            check_url(
                "https://hooks.slack.com/services/T/B/x",
                Target::Slack,
                true
            )
            .is_ok()
        );
        assert!(
            check_url(
                "https://hooks.slack.com.evil.io/services/x",
                Target::Slack,
                true
            )
            .is_err()
        );
        assert!(check_url("https://evil.io/services/x", Target::Slack, true).is_err());
        assert!(check_url("http://hooks.slack.com/services/x", Target::Slack, true).is_err());
        assert!(
            check_url(
                "https://discord.com/api/webhooks/1/abc",
                Target::Discord,
                true
            )
            .is_ok()
        );
        assert!(check_url("https://discord.com/other", Target::Discord, true).is_err());
        assert!(
            check_url(
                "https://discord.com.evil.io/api/webhooks/1",
                Target::Discord,
                true
            )
            .is_err()
        );
        // Relaxed (tests, self-hosted proxies): any host, still a URL.
        assert!(check_url("http://127.0.0.1:9/hook", Target::Slack, false).is_ok());
    }

    #[test]
    fn url_shape() {
        assert!(check_url("https://example.com/hook", Target::Webhook, true).is_ok());
        assert!(check_url("http://10.0.0.5:8080/hook", Target::Webhook, true).is_ok());
        for bad in [
            "ftp://example.com/x",
            "file:///etc/passwd",
            "https://user:pass@example.com/x",
            "https://example.com/x#frag",
            "not a url",
            "gopher://x",
        ] {
            assert!(check_url(bad, Target::Webhook, true).is_err(), "{bad}");
        }
        let e = check_url("https://hooks.slack.com/nope/SECRET", Target::Slack, true).unwrap_err();
        assert!(!e.contains("SECRET"), "errors never echo the URL");
    }

    #[test]
    fn guard_refuses_internal_addresses() {
        let g = Guard {
            internal: vec!["100.64.0.0/10".into(), "172.30.0.0/16".into()],
            allowed: vec!["mesh-hook.internal".into()],
            allow_loopback: false,
        };
        for ip in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "fd00:ec2::254",
            "168.63.129.16",
            "100.100.100.200",
            "0.0.0.0",
            "::ffff:127.0.0.1",
            "100.64.1.2",
            "172.30.0.9",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(refused("h", ip, &g).is_some(), "{ip} must be refused");
        }
        for ip in ["93.184.216.34", "10.1.2.3", "192.168.1.10"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(refused("h", ip, &g).is_none(), "{ip} is a normal address");
        }
        // Allowlisted hosts may be on the private networks, never on metadata.
        assert!(refused("mesh-hook.internal", "100.64.1.2".parse().unwrap(), &g).is_none());
        assert!(refused("mesh-hook.internal", "169.254.169.254".parse().unwrap(), &g).is_some());
        // Tests: loopback only.
        let t = Guard {
            allow_loopback: true,
            ..g
        };
        assert!(refused("h", "127.0.0.1".parse().unwrap(), &t).is_none());
        assert!(refused("h", "169.254.169.254".parse().unwrap(), &t).is_some());
    }

    /// Accepts connections on 127.0.0.1 and counts them, answering each
    /// with an empty 204.
    fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read as _, Write as _};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = n.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0_u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n");
            }
        });
        (port, n)
    }

    /// Child half of [`proxy_env_is_ignored`]: runs only with the
    /// variables the parent sets.
    #[tokio::test]
    #[ignore = "run by proxy_env_is_ignored in a child process"]
    async fn proxy_env_child() {
        let Ok(port) = std::env::var("KUBEIFY_NOTIFY_PROXY_TEST_PORT") else {
            return;
        };
        if let Ok(mut g) = guard().write() {
            g.allow_loopback = true;
        }
        // A name, so the guarded resolver (not a literal check) is in play.
        let r = client()
            .post(format!("http://localhost:{port}/hook"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 204);
    }

    /// Proxy variables never route notification traffic past the guarded
    /// resolver (the child process gets them; tests cannot set the
    /// environment).
    #[test]
    fn proxy_env_is_ignored() {
        let (port, hits) = counting_listener();
        let (proxy_port, proxy_hits) = counting_listener();
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "notify::net::tests::proxy_env_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("KUBEIFY_NOTIFY_PROXY_TEST_PORT", port.to_string())
            .env("HTTP_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("HTTPS_PROXY", &proxy)
            .env("ALL_PROXY", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        assert_eq!(proxy_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }
}
