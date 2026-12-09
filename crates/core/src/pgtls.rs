//! How well a `postgres://` URL protects the control-plane database
//! connection in transit.
//!
//! The control plane's database holds every encrypted secret, session and
//! audit record, so a connection to a server on another network must be
//! encrypted **and** must check who answers. libpq/sqlx `sslmode`s:
//!
//! | sslmode | encrypted | server checked |
//! |---|---|---|
//! | `disable`, `allow`, `prefer` (and no `sslmode`, which is `prefer`) | maybe not: falls back to plaintext | no |
//! | `require` | yes | no (any certificate) |
//! | `verify-ca` | yes | chain only (no host name check) |
//! | `verify-full` | yes | chain and host name |
//!
//! [`assess`] classifies a URL. Hosts on this machine or a private network
//! (loopback, RFC 1918/6598/4193 and link-local addresses, Unix sockets,
//! single-label names such as the bundled stack's `postgres`, and the
//! private suffixes in [`PRIVATE_SUFFIXES`]) are [`TlsVerdict::Ok`] whatever
//! the mode: the operator controls that path. Anything else needs
//! `verify-full` (or `verify-ca` with an explicit `sslrootcert`) to be `Ok`;
//! `require`/`verify-ca` without a root certificate are
//! [`TlsVerdict::Weak`] (warn), and modes that may fall back to plaintext
//! are [`TlsVerdict::Insecure`] (refused unless the operator overrides).
//!
//! Pure string work: no DNS lookups (a name's address can change), no I/O.

use std::net::IpAddr;

/// DNS suffixes treated as private networks.
pub const PRIVATE_SUFFIXES: [&str; 8] = [
    ".localhost",
    ".internal",
    ".local",
    ".lan",
    ".home.arpa",
    ".svc",
    ".cluster.local",
    ".intranet",
];

/// The result of [`assess`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "verdict", content = "message", rename_all = "snake_case")]
pub enum TlsVerdict {
    /// Verified TLS, or a host on a private network.
    Ok,
    /// Encrypted, but the server's identity is not (fully) checked.
    Weak(String),
    /// May connect in plaintext to a host on a public network.
    Insecure(String),
}

impl TlsVerdict {
    /// The explanation, if any.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        match self {
            Self::Ok => None,
            Self::Weak(m) | Self::Insecure(m) => Some(m),
        }
    }
}

/// What to put in the URL instead (shown with every non-OK verdict).
pub const ADVICE: &str = "use ?sslmode=verify-full&sslrootcert=/path/to/ca.pem (the CA that \
                          signed the database server's certificate)";

/// Classifies `url` (`postgres://` or `postgresql://`). An unparsable URL
/// is reported as [`TlsVerdict::Ok`]: shape errors are reported elsewhere.
#[must_use]
pub fn assess(url: &str) -> TlsVerdict {
    let Some(parts) = parse(url) else {
        return TlsVerdict::Ok;
    };
    let public: Vec<&str> = parts
        .hosts
        .iter()
        .map(String::as_str)
        .filter(|h| !is_private_host(h))
        .collect();
    if public.is_empty() {
        return TlsVerdict::Ok;
    }
    let host = public.join(", ");
    match parts.sslmode.as_deref() {
        Some("verify-full") => TlsVerdict::Ok,
        Some("verify-ca") if parts.sslrootcert => TlsVerdict::Ok,
        Some("verify-ca") => TlsVerdict::Weak(format!(
            "the database connection to {host} uses sslmode=verify-ca without sslrootcert: any \
             certificate from a publicly trusted CA is accepted and the host name is not \
             checked; {ADVICE}"
        )),
        Some("require") => TlsVerdict::Weak(format!(
            "the database connection to {host} uses sslmode=require: it is encrypted but the \
             server's certificate is not checked, so anyone on the network path can intercept \
             it; {ADVICE}"
        )),
        Some(mode @ ("disable" | "allow" | "prefer")) => TlsVerdict::Insecure(format!(
            "the database connection to {host} uses sslmode={mode}, which can send the password \
             and all data in plaintext; {ADVICE}"
        )),
        None => TlsVerdict::Insecure(format!(
            "the database URL for {host} sets no sslmode (the default, prefer, falls back to \
             plaintext and never checks the certificate); {ADVICE}"
        )),
        // Unknown modes are rejected by the URL parser itself.
        Some(_) => TlsVerdict::Ok,
    }
}

struct Parts {
    hosts: Vec<String>,
    sslmode: Option<String>,
    sslrootcert: bool,
}

fn parse(url: &str) -> Option<Parts> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("postgres") && !scheme.eq_ignore_ascii_case("postgresql") {
        return None;
    }
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let authority = main.split('/').next().unwrap_or("");
    let hostlist = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let mut hosts: Vec<String> = split_hosts(hostlist)
        .into_iter()
        .map(|h| decode(&h).unwrap_or(h))
        .collect();
    let mut sslmode = None;
    let mut sslrootcert = false;
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let v = decode(v).unwrap_or_else(|| v.to_owned());
        match k {
            "sslmode" | "ssl-mode" => sslmode = Some(v.to_ascii_lowercase()),
            "sslrootcert" | "ssl-root-cert" => sslrootcert = !v.is_empty(),
            // `?host=` overrides the authority (Unix sockets, multi-host).
            "host" => hosts = v.split(',').map(str::to_owned).collect(),
            _ => {}
        }
    }
    Some(Parts {
        hosts,
        sslmode,
        sslrootcert,
    })
}

/// `h1:5432,[::1]:5433` → `["h1", "::1"]`; an empty list is `[""]` (the
/// default Unix socket).
fn split_hosts(list: &str) -> Vec<String> {
    list.split(',')
        .map(|h| {
            if let Some(rest) = h.strip_prefix('[') {
                rest.split(']').next().unwrap_or("").to_owned()
            } else {
                h.rsplit_once(':').map_or(h, |(host, _)| host).to_owned()
            }
        })
        .collect()
}

fn decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Whether `host` is this machine or on a private network.
#[must_use]
pub fn is_private_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    // Unix socket (empty host or a directory path).
    if host.is_empty() || host.starts_with('/') || host.starts_with('@') {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_private_ip(ip);
    }
    host == "localhost" || !host.contains('.') || PRIVATE_SUFFIXES.iter().any(|s| host.ends_with(s))
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                // RFC 6598 shared address space (CGNAT, Tailscale).
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                // fc00::/7 unique local, fe80::/10 link-local.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(url: &str) -> &'static str {
        match assess(url) {
            TlsVerdict::Ok => "ok",
            TlsVerdict::Weak(_) => "weak",
            TlsVerdict::Insecure(_) => "insecure",
        }
    }

    #[test]
    fn private_hosts_are_fine_in_any_mode() {
        for url in [
            "postgres://k:p@postgres:5432/k?sslmode=disable",
            "postgres://k:p@127.0.0.1/k",
            "postgres://k:p@[::1]:5432/k?sslmode=prefer",
            "postgres://k:p@10.0.0.5/k",
            "postgres://k:p@172.20.1.1/k?sslmode=allow",
            "postgres://k:p@192.168.1.10/k",
            "postgres://k:p@100.101.102.103/k",
            "postgres://k:p@[fd12::1]/k",
            "postgres://k:p@db.internal/k",
            "postgres://k:p@pg.prod.svc.cluster.local/k",
            "postgres://k:p@localhost/k",
            "postgres:///k?host=/var/run/postgresql",
            "postgres://k:p@%2Fvar%2Frun%2Fpostgresql/k",
        ] {
            assert_eq!(verdict(url), "ok", "{url}");
        }
    }

    #[test]
    fn public_hosts_need_verified_tls() {
        assert_eq!(
            verdict("postgres://k:p@db.example.com/k?sslmode=verify-full"),
            "ok"
        );
        assert_eq!(
            verdict("postgres://k:p@db.example.com/k?sslmode=verify-ca&sslrootcert=/ca.pem"),
            "ok"
        );
        assert_eq!(
            verdict("postgres://k:p@db.example.com/k?sslmode=verify-ca"),
            "weak"
        );
        assert_eq!(
            verdict("postgres://k:p@db.example.com/k?sslmode=require"),
            "weak"
        );
        for mode in ["disable", "allow", "prefer"] {
            assert_eq!(
                verdict(&format!("postgres://k:p@203.0.113.9/k?sslmode={mode}")),
                "insecure"
            );
        }
        assert_eq!(verdict("postgres://k:p@db.example.com:5432/k"), "insecure");
        assert_eq!(verdict("postgres://k:p@[2001:db8::1]/k"), "insecure");
        assert_eq!(
            verdict("postgres://k:p@[::ffff:8.8.8.8]/k?sslmode=require"),
            "weak"
        );
    }

    #[test]
    fn every_host_of_a_multi_host_url_counts() {
        assert_eq!(
            verdict("postgres://k:p@10.0.0.1:5432,db.example.com:5432/k"),
            "insecure"
        );
        assert_eq!(
            verdict("postgres://k:p@10.0.0.1,10.0.0.2/k?sslmode=disable"),
            "ok"
        );
        assert_eq!(
            verdict("postgres://k:p@ignored/k?host=db.example.com&sslmode=prefer"),
            "insecure"
        );
    }

    #[test]
    fn messages_never_contain_the_password() {
        let v = assess("postgres://k:hunter2@db.example.com/k?sslmode=disable");
        let m = v.message().unwrap();
        assert!(!m.contains("hunter2"), "{m}");
        assert!(
            m.contains("db.example.com") && m.contains("verify-full"),
            "{m}"
        );
    }
}
