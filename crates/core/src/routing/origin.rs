//! Origin protection behind Cloudflare (decision n77): what the edges
//! trust, when a server's firewall admits only Cloudflare on 80/443, and
//! what still reveals a server's address (pure; unit-tested).
//!
//! - **Client address.** With [`CloudflareOrigin`] in a server's routing
//!   document, the edge's public entrypoints (and `meshsecure`, which sees
//!   the original connection through PROXY protocol) trust
//!   `X-Forwarded-For` from Cloudflare's ranges only. Requests from those
//!   ranges are served by router variants whose address-based middlewares
//!   read the visitor from `X-Forwarded-For` (the right-most entry that is
//!   not a Cloudflare address) and that drop the `X-Forwarded-*` headers a
//!   visitor could have passed through Cloudflare (host, port, URI…: a
//!   forward-auth trusts them). Every other client keeps today's
//!   behaviour, and its `CF-Connecting-IP` / `True-Client-IP` headers are
//!   removed, so an app may trust them (see `traefik.rs`).
//! - **Firewall.** [`plan`] decides whether a server's public web ports
//!   accept only Cloudflare (`cloudflare_only` = `auto` / `on` / `off`).
//! - **Exposure.** [`plan`] also lists what reveals the server's address
//!   anyway (names Cloudflare does not proxy, published ports, the join
//!   endpoint…).

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Most ranges a document may carry (Cloudflare publishes ~22).
pub const MAX_RANGES: usize = 256;

/// Cloudflare section of a server's routing document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareOrigin {
    /// Cloudflare's ranges (normalized CIDRs, IPv4 and IPv6): the edge
    /// trusts `X-Forwarded-For` from these and reads the visitor from it.
    pub ranges: Vec<String>,
    /// The host firewall lets only `ranges` reach the edge's public web
    /// ports (80/443).
    #[serde(default)]
    pub firewall_only: bool,
    /// Names Cloudflare proxies whose TLS connections must present
    /// Cloudflare's client certificate (Authenticated Origin Pulls,
    /// decision n78): exact host names only. Left out when empty, so
    /// earlier documents keep their hash.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_auth: Vec<String>,
    /// The CA (PEM) that signed Cloudflare's client certificate, required
    /// with `client_auth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_pull_ca: Option<String>,
    /// Names whose client certificate must chain to a CA bundle of their
    /// own: Kubeify's per-zone origin-pull CA (per-hostname Authenticated
    /// Origin Pulls), possibly with Cloudflare's shared one while it is
    /// being deployed. A name is in at most one group, and never also in
    /// `client_auth`. Left out when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_auth_groups: Vec<ClientAuthGroup>,
}

/// Names that require a client certificate signed by one CA bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAuthGroup {
    /// The CA bundle (PEM).
    pub ca: String,
    /// Exact host names.
    pub hosts: Vec<String>,
}

/// Most names with Authenticated Origin Pulls in one document.
pub const MAX_CLIENT_AUTH: usize = 10_000;
/// Largest origin-pull CA bundle a document may carry.
pub const MAX_ORIGIN_PULL_CA: usize = 64 * 1024;

/// Cloudflare's origin-pull CA for global Authenticated Origin Pulls
/// (`origin-pull.cloudflare.net`, valid until 2029-11-01; from
/// <https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem>,
/// read 2026-12-11; SHA-256 fingerprint 9A:1A:C2:B4:BE:15:F9:F2:7E:EE:20:A7:
/// 34:CB:A4:E9:89:8F:61:00:1B:3B:D7:C8:4B:69:B5:6A:3E:25:A2:B9). The control
/// plane's `cloudflare.origin_pull_ca_file` replaces it.
pub const CLOUDFLARE_ORIGIN_PULL_CA: &str = concat!(
    "-----BEGIN CERTIFICATE-----\n",
    "MIIGCjCCA/KgAwIBAgIIV5G6lVbCLmEwDQYJKoZIhvcNAQENBQAwgZAxCzAJBgNV\n",
    "BAYTAlVTMRkwFwYDVQQKExBDbG91ZEZsYXJlLCBJbmMuMRQwEgYDVQQLEwtPcmln\n",
    "aW4gUHVsbDEWMBQGA1UEBxMNU2FuIEZyYW5jaXNjbzETMBEGA1UECBMKQ2FsaWZv\n",
    "cm5pYTEjMCEGA1UEAxMab3JpZ2luLXB1bGwuY2xvdWRmbGFyZS5uZXQwHhcNMTkx\n",
    "MDEwMTg0NTAwWhcNMjkxMTAxMTcwMDAwWjCBkDELMAkGA1UEBhMCVVMxGTAXBgNV\n",
    "BAoTEENsb3VkRmxhcmUsIEluYy4xFDASBgNVBAsTC09yaWdpbiBQdWxsMRYwFAYD\n",
    "VQQHEw1TYW4gRnJhbmNpc2NvMRMwEQYDVQQIEwpDYWxpZm9ybmlhMSMwIQYDVQQD\n",
    "ExpvcmlnaW4tcHVsbC5jbG91ZGZsYXJlLm5ldDCCAiIwDQYJKoZIhvcNAQEBBQAD\n",
    "ggIPADCCAgoCggIBAN2y2zojYfl0bKfhp0AJBFeV+jQqbCw3sHmvEPwLmqDLqynI\n",
    "42tZXR5y914ZB9ZrwbL/K5O46exd/LujJnV2b3dzcx5rtiQzso0xzljqbnbQT20e\n",
    "ihx/WrF4OkZKydZzsdaJsWAPuplDH5P7J82q3re88jQdgE5hqjqFZ3clCG7lxoBw\n",
    "hLaazm3NJJlUfzdk97ouRvnFGAuXd5cQVx8jYOOeU60sWqmMe4QHdOvpqB91bJoY\n",
    "QSKVFjUgHeTpN8tNpKJfb9LIn3pun3bC9NKNHtRKMNX3Kl/sAPq7q/AlndvA2Kw3\n",
    "Dkum2mHQUGdzVHqcOgea9BGjLK2h7SuX93zTWL02u799dr6Xkrad/WShHchfjjRn\n",
    "aL35niJUDr02YJtPgxWObsrfOU63B8juLUphW/4BOjjJyAG5l9j1//aUGEi/sEe5\n",
    "lqVv0P78QrxoxR+MMXiJwQab5FB8TG/ac6mRHgF9CmkX90uaRh+OC07XjTdfSKGR\n",
    "PpM9hB2ZhLol/nf8qmoLdoD5HvODZuKu2+muKeVHXgw2/A6wM7OwrinxZiyBk5Hh\n",
    "CvaADH7PZpU6z/zv5NU5HSvXiKtCzFuDu4/Zfi34RfHXeCUfHAb4KfNRXJwMsxUa\n",
    "+4ZpSAX2G6RnGU5meuXpU5/V+DQJp/e69XyyY6RXDoMywaEFlIlXBqjRRA2pAgMB\n",
    "AAGjZjBkMA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8ECDAGAQH/AgECMB0GA1Ud\n",
    "DgQWBBRDWUsraYuA4REzalfNVzjann3F6zAfBgNVHSMEGDAWgBRDWUsraYuA4REz\n",
    "alfNVzjann3F6zANBgkqhkiG9w0BAQ0FAAOCAgEAkQ+T9nqcSlAuW/90DeYmQOW1\n",
    "QhqOor5psBEGvxbNGV2hdLJY8h6QUq48BCevcMChg/L1CkznBNI40i3/6heDn3IS\n",
    "zVEwXKf34pPFCACWVMZxbQjkNRTiH8iRur9EsaNQ5oXCPJkhwg2+IFyoPAAYURoX\n",
    "VcI9SCDUa45clmYHJ/XYwV1icGVI8/9b2JUqklnOTa5tugwIUi5sTfipNcJXHhgz\n",
    "6BKYDl0/UP0lLKbsUETXeTGDiDpxZYIgbcFrRDDkHC6BSvdWVEiH5b9mH2BON60z\n",
    "0O0j8EEKTwi9jnafVtZQXP/D8yoVowdFDjXcKkOPF/1gIh9qrFR6GdoPVgB3SkLc\n",
    "5ulBqZaCHm563jsvWb/kXJnlFxW+1bsO9BDD6DweBcGdNurgmH625wBXksSdD7y/\n",
    "fakk8DagjbjKShYlPEFOAqEcliwjF45eabL0t27MJV61O/jHzHL3dknXeE4BDa2j\n",
    "bA+JbyJeUMtU7KMsxvx82RmhqBEJJDBCJ3scVptvhDMRrtqDBW5JShxoAOcpFQGm\n",
    "iYWicn46nPDjgTU0bX1ZPpTpryXbvciVL5RkVBuyX2ntcOLDPlZWgxZCBp96x07F\n",
    "AnOzKgZk4RzZPNAxCXERVxajn/FLcOhglVAKo5H0ac+AitlQ0ip55D2/mf8o72tM\n",
    "fVQ6VpyjEXdiIXWUq/o=\n",
    "-----END CERTIFICATE-----\n",
);

/// Whether `pem` looks like a bundle of PEM certificates safe to put in a
/// Traefik file (no template actions, no backticks).
#[must_use]
pub fn valid_ca_bundle(pem: &str) -> bool {
    pem.len() <= MAX_ORIGIN_PULL_CA
        && pem.contains("-----BEGIN CERTIFICATE-----")
        && pem.contains("-----END CERTIFICATE-----")
        && !pem.contains("-----BEGIN PRIVATE")
        && !pem.contains("PRIVATE KEY-----")
        && pem.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | ' ' | '\n' | '\r')
        })
}

impl CloudflareOrigin {
    /// Re-validates the section: every range a normalized, global CIDR
    /// ([`valid_range`]); a firewall restriction needs ranges of both
    /// families (otherwise every visitor of the other family would be
    /// refused).
    pub fn validate(&self) -> Result<(), String> {
        if self.ranges.is_empty() || self.ranges.len() > MAX_RANGES {
            return Err("invalid Cloudflare ranges".into());
        }
        if let Some(r) = self.ranges.iter().find(|r| !valid_range_str(r)) {
            return Err(format!("invalid Cloudflare range {r:?}"));
        }
        if self.firewall_only && (self.v4().is_empty() || self.v6().is_empty()) {
            return Err("a Cloudflare-only firewall needs IPv4 and IPv6 ranges".into());
        }
        if !self.client_auth.is_empty() {
            if self.client_auth.len() > MAX_CLIENT_AUTH {
                return Err("too many names with authenticated origin pulls".into());
            }
            if let Some(h) = self
                .client_auth
                .iter()
                .find(|h| h.starts_with("*.") || !super::model::valid_stored_hostname(h))
            {
                return Err(format!("invalid authenticated origin pull name {h:?}"));
            }
            if !self.origin_pull_ca.as_deref().is_some_and(valid_ca_bundle) {
                return Err("authenticated origin pulls need a valid CA bundle".into());
            }
        }
        let mut seen: std::collections::BTreeSet<&str> =
            self.client_auth.iter().map(String::as_str).collect();
        let mut total = self.client_auth.len();
        for g in &self.client_auth_groups {
            if !valid_ca_bundle(&g.ca) {
                return Err("authenticated origin pulls need a valid CA bundle".into());
            }
            total += g.hosts.len();
            if g.hosts.is_empty() || total > MAX_CLIENT_AUTH {
                return Err("invalid authenticated origin pull names".into());
            }
            for h in &g.hosts {
                if h.starts_with("*.") || !super::model::valid_stored_hostname(h) {
                    return Err(format!("invalid authenticated origin pull name {h:?}"));
                }
                if !seen.insert(h) {
                    return Err(format!("{h:?} is in two authenticated origin pull lists"));
                }
            }
        }
        Ok(())
    }

    /// The IPv4 ranges.
    #[must_use]
    pub fn v4(&self) -> Vec<String> {
        self.ranges
            .iter()
            .filter(|r| !r.contains(':'))
            .cloned()
            .collect()
    }

    /// The IPv6 ranges.
    #[must_use]
    pub fn v6(&self) -> Vec<String> {
        self.ranges
            .iter()
            .filter(|r| r.contains(':'))
            .cloned()
            .collect()
    }
}

pub use super::cloudflare_ips::{valid_range, valid_range_str};

/// The document form of `ranges`: valid ones only ([`valid_range`]),
/// normalized, IPv4 first, without duplicates.
#[must_use]
pub fn document_ranges(ranges: &[IpNet]) -> Vec<String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for n in ranges.iter().map(IpNet::trunc).filter(valid_range) {
        let s = n.to_string();
        let list = if n.addr().is_ipv4() { &mut v4 } else { &mut v6 };
        if !list.contains(&s) {
            list.push(s);
        }
    }
    v4.extend(v6);
    v4.truncate(MAX_RANGES);
    v4
}

/// Whether `ip` is in one of `ranges`.
#[must_use]
pub fn contains(ranges: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ranges.iter().any(|n| n.contains(&ip))
}

/// A server's `cloudflare_only` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CloudflareOnly {
    /// On when the instance is behind Cloudflare and every name this
    /// server's edge serves or forwards is proxied (the default).
    #[default]
    Auto,
    /// Always on (names Cloudflare does not proxy stop working for direct
    /// visitors).
    On,
    /// Never: 80/443 stay open to everyone.
    Off,
}

impl CloudflareOnly {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// Parses the stored form (unknown → auto).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "on" => Self::On,
            "off" => Self::Off,
            _ => Self::Auto,
        }
    }
}

/// One HTTP(S) name a server's edge answers: its own domains (and www
/// aliases), names it forwards to other servers (n60), the panel's names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedName {
    /// Host name (`*.base` for a wildcard).
    pub hostname: String,
    /// Cloudflare proxies it (orange cloud): its managed record's proxied
    /// flag (decision n78); for a name whose record Kubeify does not
    /// manage, the instance setting ([`interim_proxied`]).
    pub proxied: bool,
    /// An sslip.io-style name (it contains the server's address).
    pub sslip: bool,
    /// What its DNS shows when Kubeify knows it does not point at this
    /// server (records Kubeify did not create, or what an unmanaged name
    /// resolves to: `A 192.0.2.80`, `CNAME example.ghost.io`). Empty: the
    /// name's DNS shows this server's address, or nothing is known.
    pub elsewhere: Vec<String>,
}

/// "Is this name proxied" for a name whose record Kubeify does not manage
/// (decision n77; managed records carry their own flag, n78): every such
/// name is, when the instance is marked as behind Cloudflare, except
/// sslip.io-style names (Cloudflare cannot proxy a zone it does not hold). Database
/// domains never are (they carry raw TCP), but they are not HTTP names and
/// are listed as database ports instead.
#[must_use]
pub fn interim_proxied(behind_cloudflare: bool, sslip: bool) -> bool {
    behind_cloudflare && !sslip
}

/// The control-plane side of a server ([`OriginInputs::control_plane`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneInputs {
    /// The edge publishes 443 itself (the installer's Traefik does not:
    /// `--join-port` is not 443). `None`: not reported yet.
    pub edge_owns_443: Option<bool>,
}

/// The installer's `--host` (the public base URL's host) on a
/// control-plane host ([`OriginInputs::installer_host`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerHost {
    /// The host name.
    pub hostname: String,
    /// The public base URL's port (the bootstrap dashboard's, 8443 by
    /// default).
    pub port: u16,
    /// Visitors reach it on the edge's ports 80/443 (the public base URL
    /// is on 443 or 80): then it is among [`OriginInputs::names`] and
    /// counts like any served name. Otherwise only the bootstrap port and
    /// the join endpoint use it, and it never keeps the Cloudflare-only
    /// firewall off (live test 2026-12-12, second run).
    pub served: bool,
    /// Cloudflare proxies it (evidence).
    pub proxied: bool,
}

/// What [`plan`] decides from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginInputs {
    /// The server's setting.
    pub mode: CloudflareOnly,
    /// The instance is behind Cloudflare.
    pub behind_cloudflare: bool,
    /// Usable ranges are known (both families).
    pub ranges_ok: bool,
    /// Every HTTP(S) name the edge serves or forwards.
    pub names: Vec<ServedName>,
    /// Ports published straight through the edge (`port/proto`).
    pub raw_ports: Vec<String>,
    /// Domains of public databases on this server (always pointed straight
    /// at it; their ports are among `raw_ports`).
    pub database_domains: Vec<String>,
    /// Set on control-plane hosts.
    pub control_plane: Option<ControlPlaneInputs>,
    /// The installer's `--host` on a control-plane host (a domain name).
    pub installer_host: Option<InstallerHost>,
    /// A Kubernetes node (its cluster's ingress owns 80/443).
    pub kubernetes_node: bool,
    /// The server's agent applies the section (capability).
    pub agent_capable: bool,
    /// Kubeify manages the host firewall (`None`: not reported).
    pub firewall_managed: Option<bool>,
}

/// One thing that reveals a server's address, or keeps the Cloudflare-only
/// firewall off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OriginFinding {
    /// `unproxied_name`, `sslip_name`, `raw_port`, `database_domain`,
    /// `web_ports_open`, `join_endpoint`, `firewall_unmanaged`,
    /// `not_behind_cloudflare`, `turned_off`, `kubernetes_node`,
    /// `agent_too_old`, `no_ranges`, `edge_unknown`, `panel_unproxied`,
    /// `ingress_unproxied`, `sslip_enabled`, `installer_host`.
    pub kind: String,
    /// What it is about (a host name, `8080/tcp`…; empty for the server).
    pub subject: String,
    /// In plain words.
    pub message: String,
}

impl OriginFinding {
    fn new(kind: &str, subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            subject: subject.into(),
            message: message.into(),
        }
    }
}

/// [`plan`]'s answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginPlan {
    /// The firewall admits only Cloudflare on the edge's public web ports.
    pub firewall_only: bool,
    /// Why it is off (empty when on).
    pub blockers: Vec<OriginFinding>,
    /// What reveals this server's address while the setting is what it is.
    pub exposures: Vec<OriginFinding>,
}

/// Why `on` cannot be set on this server (refused by the API), if it
/// cannot: on a control-plane host whose installer Traefik owns 443 the
/// join endpoint and the mesh relay share that port, and agents connect
/// to it directly (never through Cloudflare); a Kubernetes node's ingress
/// owns 80/443.
#[must_use]
pub fn on_refused(i: &OriginInputs) -> Option<OriginFinding> {
    if i.kubernetes_node {
        return Some(OriginFinding::new(
            "kubernetes_node",
            "",
            "this server is a Kubernetes node: its cluster's ingress owns ports 80 and 443, so Kubeify does not restrict them",
        ));
    }
    match &i.control_plane {
        Some(ControlPlaneInputs {
            edge_owns_443: Some(false),
        }) => Some(OriginFinding::new(
            "join_endpoint",
            "443/tcp",
            "port 443 of this control-plane host also carries the join endpoint and the mesh relay, which servers reach directly, never through Cloudflare. Re-run `kubeify install --join-port 0` (servers then join through the dashboard port) or another join port, so the edge owns 443; then this can be turned on",
        )),
        Some(ControlPlaneInputs {
            edge_owns_443: None,
        }) => Some(OriginFinding::new(
            "edge_unknown",
            "",
            "this control-plane host has not reported which Traefik owns port 443 yet",
        )),
        _ => None,
    }
}

/// Decides the Cloudflare-only firewall of one server and lists what
/// reveals its address.
#[must_use]
pub fn plan(i: &OriginInputs) -> OriginPlan {
    let mut blockers = Vec::new();
    let mut exposures = Vec::new();
    // Names: Cloudflare must proxy them for `auto` (and visitors of the
    // others are refused under `on`).
    let installer = i.installer_host.as_ref();
    for n in &i.names {
        if !n.sslip && !n.proxied && installer.is_some_and(|h| h.served && h.hostname == n.hostname)
        {
            exposures.push(OriginFinding::new(
                "installer_host",
                &n.hostname,
                format!(
                    "{} (the address the installer was given with --host, the public base URL) is served on ports 80/443 and is not proxied by Cloudflare: its DNS record shows this server's address. Proxy it at Cloudflare, or set a panel domain in a zone a Cloudflare connection holds (Kubeify creates it proxied) and use that instead",
                    n.hostname
                ),
            ));
        } else if n.sslip {
            exposures.push(OriginFinding::new(
                "sslip_name",
                &n.hostname,
                format!(
                    "{} is an sslip.io-style name: it contains this server's address and Cloudflare cannot proxy it",
                    n.hostname
                ),
            ));
        } else if !n.proxied && !n.elsewhere.is_empty() {
            // Screen tour 2026-12-12: records that point elsewhere were
            // said to show this server's address.
            exposures.push(OriginFinding::new(
                "unproxied_name",
                &n.hostname,
                format!(
                    "{} is not proxied by Cloudflare. Its DNS points elsewhere ({}), not at this server, but this server still answers the name directly, so its web ports stay open to everyone",
                    n.hostname,
                    n.elsewhere.join(", ")
                ),
            ));
        } else if !n.proxied {
            exposures.push(OriginFinding::new(
                "unproxied_name",
                &n.hostname,
                format!(
                    "{} is not proxied by Cloudflare: its DNS record shows this server's address",
                    n.hostname
                ),
            ));
        }
    }
    let unproxied = i.names.iter().any(|n| n.sslip || !n.proxied);
    match i.mode {
        CloudflareOnly::Off => blockers.push(OriginFinding::new(
            "turned_off",
            "",
            "the Cloudflare-only firewall is turned off for this server",
        )),
        CloudflareOnly::Auto if !i.behind_cloudflare => blockers.push(OriginFinding::new(
            "not_behind_cloudflare",
            "",
            "the instance is not marked as behind Cloudflare",
        )),
        CloudflareOnly::Auto if unproxied => blockers.push(OriginFinding::new(
            "unproxied_name",
            "",
            "some names this server answers are not proxied by Cloudflare (listed below)",
        )),
        CloudflareOnly::Auto if i.names.is_empty() => blockers.push(OriginFinding::new(
            "no_names",
            "",
            "this server's edge serves no web names",
        )),
        CloudflareOnly::Auto | CloudflareOnly::On => {}
    }
    if i.mode != CloudflareOnly::Off {
        blockers.extend(on_refused(i));
        if !i.ranges_ok {
            blockers.push(OriginFinding::new(
                "no_ranges",
                "",
                "no usable list of Cloudflare's address ranges",
            ));
        }
        if !i.agent_capable {
            blockers.push(OriginFinding::new(
                "agent_too_old",
                "",
                "this server's agent is too old to apply a Cloudflare-only firewall; upgrade it",
            ));
        }
    }
    let firewall_only = blockers.is_empty();
    if firewall_only && i.firewall_managed == Some(false) {
        exposures.push(OriginFinding::new(
            "firewall_unmanaged",
            "",
            "Kubeify does not manage this server's firewall, so ports 80 and 443 stay open to everyone; allow only Cloudflare's ranges in your own firewall",
        ));
    }
    if !firewall_only && !i.names.is_empty() && !i.kubernetes_node {
        exposures.push(OriginFinding::new(
            "web_ports_open",
            "80/tcp, 443/tcp",
            "ports 80 and 443 accept every client, not only Cloudflare: anyone who finds this server's address reaches its apps directly",
        ));
    }
    if let Some(cp) = &i.control_plane {
        let shared = cp.edge_owns_443 == Some(false);
        exposures.push(OriginFinding::new(
            "join_endpoint",
            if shared { "443/tcp" } else { "" },
            "as a control-plane host it answers the join endpoint and the bootstrap port directly (servers never connect through Cloudflare), which reveals its address",
        ));
    }
    // Only the bootstrap port and the join endpoint use it: it never
    // keeps the firewall off, but its DNS still shows the address.
    if let Some(h) = installer.filter(|h| !h.served && !h.proxied) {
        exposures.push(OriginFinding::new(
            "installer_host",
            &h.hostname,
            format!(
                "{} (the address the installer was given with --host: the bootstrap dashboard on port {} and the join endpoint) points straight at this server, so its DNS shows the address. It does not keep the Cloudflare-only firewall off: the edge serves nothing on ports 80/443 for it. To reach the panel through Cloudflare, set a panel domain in a zone a Cloudflare connection holds (Kubeify creates it proxied) and close the bootstrap port; servers keep joining through this address",
                h.hostname, h.port
            ),
        ));
    }
    for p in &i.raw_ports {
        exposures.push(OriginFinding::new(
            "raw_port",
            p,
            format!("port {p} is published directly, so it reveals this server's address"),
        ));
    }
    for name in &i.database_domains {
        exposures.push(OriginFinding::new(
            "database_domain",
            name,
            format!(
                "{name} names a public database: its record must point straight at this server (Cloudflare's HTTP proxy does not carry database connections)"
            ),
        ));
    }
    OriginPlan {
        firewall_only,
        blockers,
        exposures,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn only_global_ranges_of_sane_size_are_trusted() {
        for ok in super::super::cloudflare_ips::builtin_ranges() {
            assert!(valid_range(&ok), "{ok}");
        }
        for bad in [
            "0.0.0.0/0",
            "104.0.0.0/7",
            "10.0.0.0/8",
            "10.1.0.0/16",
            "172.17.0.0/16",
            "192.168.1.0/24",
            "127.0.0.1/32",
            "100.100.0.0/16",
            "169.254.169.254/32",
            "203.0.113.0/24",
            "::/0",
            "2000::/8",
            "::1/128",
            "::ffff:10.0.0.0/104",
            "fd7a:115c:a1e0::/48",
            "fe80::/64",
            "2001:db8::/48",
        ] {
            assert!(!valid_range(&net(bad)), "{bad}");
        }
        let d = document_ranges(&[
            net("2400:cb00::1/32"),
            net("173.245.48.7/20"),
            net("10.0.0.0/8"),
            net("173.245.48.0/20"),
        ]);
        assert_eq!(d, ["173.245.48.0/20", "2400:cb00::/32"]);
    }

    #[test]
    fn documents_are_revalidated() {
        let all = document_ranges(&super::super::cloudflare_ips::builtin_ranges());
        let ok = CloudflareOrigin {
            ranges: all.clone(),
            firewall_only: true,
            ..CloudflareOrigin::default()
        };
        assert_eq!(ok.validate(), Ok(()));
        for bad in [
            vec![],
            vec!["10.0.0.0/8".to_owned()],
            vec!["173.245.48.7/20".to_owned()],
            vec!["x".to_owned()],
        ] {
            let c = CloudflareOrigin {
                ranges: bad.clone(),
                firewall_only: false,
                ..CloudflareOrigin::default()
            };
            assert!(c.validate().is_err(), "{bad:?}");
        }
        let v4_only = CloudflareOrigin {
            ranges: ok.v4(),
            firewall_only: true,
            ..CloudflareOrigin::default()
        };
        assert!(
            v4_only.validate().is_err(),
            "IPv6 visitors would be refused"
        );
        assert_eq!(
            CloudflareOrigin {
                firewall_only: false,
                ..v4_only
            }
            .validate(),
            Ok(())
        );
        assert!(contains(
            &super::super::cloudflare_ips::builtin_ranges(),
            "::ffff:104.16.0.1".parse().unwrap()
        ));
    }

    fn name(h: &str, proxied: bool) -> ServedName {
        ServedName {
            hostname: h.into(),
            proxied,
            sslip: false,
            elsewhere: Vec::new(),
        }
    }

    fn inputs() -> OriginInputs {
        OriginInputs {
            mode: CloudflareOnly::Auto,
            behind_cloudflare: true,
            ranges_ok: true,
            names: vec![
                name("app.example.com", true),
                name("*.apps.example.com", true),
            ],
            agent_capable: true,
            firewall_managed: Some(true),
            ..OriginInputs::default()
        }
    }

    fn kinds(f: &[OriginFinding]) -> Vec<&str> {
        f.iter().map(|f| f.kind.as_str()).collect()
    }

    /// Live test (2026-12-12, second run): the installer's `--host` only
    /// for the bootstrap port and the join endpoint never keeps `auto` off
    /// (it is not among the served names) but is reported with the fix;
    /// served on 80/443 it counts like any name, with the same fix.
    #[test]
    fn installer_host_counts_only_when_served_on_web_ports() {
        let cp = Some(ControlPlaneInputs {
            edge_owns_443: Some(true),
        });
        let host = |served: bool, proxied: bool| InstallerHost {
            hostname: "cp.example.com".into(),
            port: if served { 443 } else { 8443 },
            served,
            proxied,
        };
        let p = plan(&OriginInputs {
            control_plane: cp.clone(),
            installer_host: Some(host(false, false)),
            ..inputs()
        });
        assert!(p.firewall_only, "{p:?}");
        assert_eq!(kinds(&p.exposures), ["join_endpoint", "installer_host"]);
        assert!(p.exposures[1].message.contains("port 8443"));
        assert!(p.exposures[1].message.contains("panel domain"));
        // Proxied: nothing to say.
        let p = plan(&OriginInputs {
            control_plane: cp.clone(),
            installer_host: Some(host(false, true)),
            ..inputs()
        });
        assert_eq!(kinds(&p.exposures), ["join_endpoint"]);
        // Served on 443 and not proxied: it keeps `auto` off.
        let mut i = OriginInputs {
            control_plane: cp,
            installer_host: Some(host(true, false)),
            ..inputs()
        };
        i.names.push(name("cp.example.com", false));
        let p = plan(&i);
        assert!(!p.firewall_only);
        assert_eq!(kinds(&p.blockers), ["unproxied_name"]);
        let f = p
            .exposures
            .iter()
            .find(|f| f.kind == "installer_host")
            .unwrap();
        assert!(f.message.contains("Proxy it at Cloudflare"), "{f:?}");
    }

    #[test]
    fn auto_needs_every_name_proxied() {
        let p = plan(&inputs());
        assert!(p.firewall_only, "{p:?}");
        assert!(p.exposures.is_empty(), "{p:?}");
        // One grey-cloud name keeps it off and says why.
        let mut i = inputs();
        i.names.push(name("grey.example.com", false));
        let p = plan(&i);
        assert!(!p.firewall_only);
        assert_eq!(kinds(&p.blockers), ["unproxied_name"]);
        assert_eq!(kinds(&p.exposures), ["unproxied_name", "web_ports_open"]);
        assert_eq!(p.exposures[0].subject, "grey.example.com");
        assert!(
            p.exposures[0]
                .message
                .contains("shows this server's address")
        );
        // Records that point elsewhere (screen tour 2026-12-12): never
        // said to show this server's address.
        let mut i = inputs();
        i.names.push(ServedName {
            elsewhere: vec!["A 192.0.2.80".into(), "CNAME acme.ghost.io".into()],
            ..name("foreign.example.com", false)
        });
        let p = plan(&i);
        assert!(!p.firewall_only);
        let m = &p.exposures[0].message;
        assert!(!m.contains("shows this server's address"), "{m}");
        assert!(m.contains("A 192.0.2.80, CNAME acme.ghost.io"), "{m}");
        // sslip.io-style names can never be proxied.
        let mut i = inputs();
        i.names.push(ServedName {
            hostname: "web.203-0-113-7.sslip.io".into(),
            proxied: false,
            sslip: true,
            elsewhere: Vec::new(),
        });
        let p = plan(&i);
        assert!(!p.firewall_only);
        assert_eq!(p.exposures[0].kind, "sslip_name");
        // Not behind Cloudflare: off.
        let p = plan(&OriginInputs {
            behind_cloudflare: false,
            ..inputs()
        });
        assert_eq!(kinds(&p.blockers), ["not_behind_cloudflare"]);
        // Nothing routed: off, and no "web ports open" (they are closed).
        let p = plan(&OriginInputs {
            names: Vec::new(),
            ..inputs()
        });
        assert_eq!(kinds(&p.blockers), ["no_names"]);
        assert!(p.exposures.is_empty());
    }

    #[test]
    fn on_and_off_override_auto() {
        let mut i = inputs();
        i.names.push(name("grey.example.com", false));
        i.behind_cloudflare = false;
        i.mode = CloudflareOnly::On;
        let p = plan(&i);
        assert!(p.firewall_only, "forced: {p:?}");
        assert_eq!(kinds(&p.exposures), ["unproxied_name"]);
        let p = plan(&OriginInputs {
            mode: CloudflareOnly::Off,
            ..inputs()
        });
        assert!(!p.firewall_only);
        assert_eq!(kinds(&p.blockers), ["turned_off"]);
        assert_eq!(kinds(&p.exposures), ["web_ports_open"]);
    }

    /// The join endpoint and mesh relay can never go through Cloudflare:
    /// a control-plane host whose installer Traefik owns 443 never
    /// restricts it, whatever the setting.
    #[test]
    fn the_join_endpoint_is_never_locked_out() {
        for edge in [Some(false), None] {
            for mode in [CloudflareOnly::Auto, CloudflareOnly::On] {
                let i = OriginInputs {
                    mode,
                    control_plane: Some(ControlPlaneInputs {
                        edge_owns_443: edge,
                    }),
                    ..inputs()
                };
                let p = plan(&i);
                assert!(!p.firewall_only, "{edge:?} {mode:?}");
                assert!(on_refused(&i).is_some());
            }
        }
        // The edge owns 443 (join port moved): allowed, the join endpoint
        // is still listed as revealing the address.
        let i = OriginInputs {
            control_plane: Some(ControlPlaneInputs {
                edge_owns_443: Some(true),
            }),
            ..inputs()
        };
        let p = plan(&i);
        assert!(p.firewall_only);
        assert_eq!(kinds(&p.exposures), ["join_endpoint"]);
        assert!(on_refused(&i).is_none());
    }

    #[test]
    fn ports_and_old_agents_are_reported() {
        let i = OriginInputs {
            raw_ports: vec!["5432/tcp".into()],
            database_domains: vec!["db.example.com".into()],
            agent_capable: false,
            firewall_managed: Some(false),
            ..inputs()
        };
        let p = plan(&i);
        assert!(!p.firewall_only);
        assert_eq!(kinds(&p.blockers), ["agent_too_old"]);
        assert_eq!(
            kinds(&p.exposures),
            ["web_ports_open", "raw_port", "database_domain"]
        );
        // Effective, but Kubeify does not manage the firewall.
        let p = plan(&OriginInputs {
            agent_capable: true,
            ..i
        });
        assert!(p.firewall_only);
        assert_eq!(p.exposures[0].kind, "firewall_unmanaged");
        let p = plan(&OriginInputs {
            kubernetes_node: true,
            ..inputs()
        });
        assert_eq!(kinds(&p.blockers), ["kubernetes_node"]);
        assert!(!kinds(&p.exposures).contains(&"web_ports_open"));
        assert_eq!(CloudflareOnly::parse("on"), CloudflareOnly::On);
        assert_eq!(CloudflareOnly::parse("?"), CloudflareOnly::Auto);
    }
}
