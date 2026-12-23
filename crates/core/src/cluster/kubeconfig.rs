//! Validation of uploaded kubeconfigs (cluster import).
//!
//! A kubeconfig is more than an address and a credential: it can name
//! programs to run (`exec`, `auth-provider`), files to read on the machine
//! that loads it (`certificate-authority`, `client-key`, `tokenFile`), a
//! proxy, or switch TLS verification off. Kubeify loads imported
//! kubeconfigs inside the control plane, so it accepts only **inline**
//! material: the API server URL (`https://` only), an optional CA bundle
//! (`certificate-authority-data`), an optional TLS server name, and either
//! a bearer token or a client certificate and key (`*-data`). Everything
//! else is refused with the field that caused it. The stored form is a
//! normalized kubeconfig with only the selected context.

use serde_yaml_ng::{Mapping, Value};

/// Largest accepted kubeconfig.
pub const MAX_BYTES: usize = 256 * 1024;

/// How Kubeify authenticates to the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    /// Bearer token (e.g. a service account token).
    Token,
    /// Client certificate and key.
    ClientCertificate,
}

impl AuthKind {
    /// Stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::ClientCertificate => "client_certificate",
        }
    }
}

/// The parts of a valid kubeconfig Kubeify uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validated {
    /// The selected context's name.
    pub context: String,
    /// API server URL as written.
    pub server: String,
    /// Host of the API server (IPv6 without brackets).
    pub host: String,
    /// Port (443 when the URL has none).
    pub port: u16,
    /// Whether a CA bundle pins the server certificate (else the public
    /// roots verify it).
    pub has_ca: bool,
    /// Credential kind.
    pub auth: AuthKind,
    /// Normalized kubeconfig (YAML): one cluster, user and context.
    pub normalized: String,
}

/// A refused kubeconfig: the offending field and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Path of the field, e.g. `users[admin].user.exec`.
    pub field: String,
    /// Plain-language reason.
    pub message: String,
}

fn problem(field: impl Into<String>, message: impl Into<String>) -> Problem {
    Problem {
        field: field.into(),
        message: message.into(),
    }
}

fn get<'a>(m: &'a Mapping, key: &str) -> Option<&'a Value> {
    m.get(Value::String(key.to_owned()))
}

fn get_str<'a>(m: &'a Mapping, key: &str) -> Option<&'a str> {
    get(m, key).and_then(Value::as_str)
}

/// Finds the named entry of a kubeconfig list (`clusters`, `users`,
/// `contexts`) and returns its inner mapping (`cluster`, `user`, `context`).
fn named<'a>(
    root: &'a Mapping,
    list: &str,
    inner: &str,
    name: &str,
) -> Result<&'a Mapping, Problem> {
    let items = get(root, list)
        .and_then(Value::as_sequence)
        .ok_or_else(|| problem(list, format!("The kubeconfig file has no {list} list.")))?;
    let mut found = None;
    for item in items {
        let Some(m) = item.as_mapping() else {
            continue;
        };
        if get_str(m, "name") == Some(name) {
            if found.is_some() {
                return Err(problem(
                    format!("{list}[{name}]"),
                    format!("“{name}” appears more than once. Give each entry a different name."),
                ));
            }
            found = Some(m);
        }
    }
    let m = found.ok_or_else(|| {
        problem(
            format!("{list}[{name}]"),
            format!("There’s no entry named “{name}” in {list}. Check the name."),
        )
    })?;
    get(m, inner).and_then(Value::as_mapping).ok_or_else(|| {
        problem(
            format!("{list}[{name}].{inner}"),
            "This setting is missing.",
        )
    })
}

/// Splits an `https://` URL into host (without brackets) and port.
///
/// # Errors
///
/// A sentence when the URL is not `https://host[:port][/path]`.
pub fn split_https_url(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("Use an address starting with https:// for the cluster’s API.")?;
    if rest.contains(['@', '?', '#', ' ', '\\']) || rest.chars().any(char::is_control) {
        return Err("Remove credentials, query parameters, fragments, backslashes and spaces from the cluster’s API address.".into());
    }
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r
            .split_once(']')
            .ok_or("Add the closing bracket after the IPv6 address.")?;
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("Check the IPv6 address.".into());
        }
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "Enter a port from 1 to 65535.")?,
            None if after.is_empty() => 443,
            None => return Err("Remove the unexpected characters after the address.".into()),
        };
        (h.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_owned(),
                p.parse().map_err(|_| "Enter a port from 1 to 65535.")?,
            ),
            None => (authority.to_owned(), 443),
        }
    };
    if host.is_empty() || port == 0 {
        return Err("The cluster’s API address has no host or uses port 0. Enter a server address with a valid port.".into());
    }
    let host = host.to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_err()
        && !host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(format!(
            "“{host}” isn’t a valid server name. Check the address."
        ));
    }
    Ok((host, port))
}

fn check_keys(m: &Mapping, field: &str, allowed: &[&str]) -> Result<(), Problem> {
    for k in m.keys() {
        let Some(k) = k.as_str() else {
            return Err(problem(field, "Use text for the setting names."));
        };
        if !allowed.contains(&k) {
            let why = match k {
                "exec" | "auth-provider" => {
                    "runs a program to get credentials. Use a token or client certificate instead."
                }
                "certificate-authority" | "client-certificate" | "client-key" | "tokenFile" => {
                    "points to a local file. Include the contents directly in the kubeconfig file using the matching *-data setting or token."
                }
                "insecure-skip-tls-verify" => {
                    "turns off certificate checks. Add `certificate-authority-data` instead."
                }
                "proxy-url" => "uses a proxy. Kubeify needs to connect directly.",
                "username" | "password" => {
                    "uses a username and password. Use a token or client certificate instead."
                }
                "as" | "as-uid" | "as-groups" | "as-user-extra" => {
                    "asks to act as another user. Kubeify doesn’t support this."
                }
                _ => "isn’t supported. Remove this setting.",
            };
            return Err(problem(format!("{field}.{k}"), format!("“{k}” {why}")));
        }
    }
    Ok(())
}

fn nonempty_str<'a>(m: &'a Mapping, key: &str) -> Option<&'a str> {
    get_str(m, key).filter(|s| !s.trim().is_empty())
}

/// Validates a kubeconfig and normalizes it to the selected context.
/// `context` picks one; default: `current-context`, or the only context.
///
/// # Errors
///
/// The first problem found.
pub fn validate(text: &str, context: Option<&str>) -> Result<Validated, Problem> {
    if text.len() > MAX_BYTES {
        return Err(problem(
            "kubeconfig",
            "Use a kubeconfig file no larger than 256 KiB.",
        ));
    }
    let root: Value = serde_yaml_ng::from_str(text).map_err(|e| {
        problem(
            "kubeconfig",
            format!("Check the YAML in the kubeconfig file. Details: {e}"),
        )
    })?;
    let root = root.as_mapping().ok_or_else(|| {
        problem(
            "kubeconfig",
            "Use a kubeconfig file with settings written as key-value pairs.",
        )
    })?;
    if let Some(kind) = get_str(root, "kind")
        && kind != "Config"
    {
        return Err(problem("kind", "Set kind to Config."));
    }
    let context_name = match context.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) => c.to_owned(),
        None => match nonempty_str(root, "current-context") {
            Some(c) => c.to_owned(),
            None => {
                let ctxs = get(root, "contexts").and_then(Value::as_sequence);
                match ctxs.map(Vec::as_slice) {
                    Some([only]) => only
                        .as_mapping()
                        .and_then(|m| get_str(m, "name"))
                        .map(ToOwned::to_owned)
                        .ok_or_else(|| problem("contexts", "Give the context a name."))?,
                    _ => {
                        return Err(problem(
                            "context",
                            "The file has no current-context. Choose which context to import.",
                        ));
                    }
                }
            }
        },
    };
    let ctx = named(root, "contexts", "context", &context_name)?;
    let cluster_name = nonempty_str(ctx, "cluster")
        .ok_or_else(|| {
            problem(
                format!("contexts[{context_name}].context.cluster"),
                "This setting is missing.",
            )
        })?
        .to_owned();
    let user_name = nonempty_str(ctx, "user")
        .ok_or_else(|| {
            problem(
                format!("contexts[{context_name}].context.user"),
                "This setting is missing.",
            )
        })?
        .to_owned();
    let cluster = named(root, "clusters", "cluster", &cluster_name)?;
    let user = named(root, "users", "user", &user_name)?;
    let cfield = format!("clusters[{cluster_name}].cluster");
    let ufield = format!("users[{user_name}].user");
    check_keys(
        cluster,
        &cfield,
        &[
            "server",
            "certificate-authority-data",
            "tls-server-name",
            "extensions",
            "disable-compression",
        ],
    )?;
    check_keys(
        user,
        &ufield,
        &[
            "token",
            "client-certificate-data",
            "client-key-data",
            "extensions",
        ],
    )?;
    let server = nonempty_str(cluster, "server")
        .ok_or_else(|| problem(format!("{cfield}.server"), "This setting is missing."))?
        .trim()
        .to_owned();
    let (host, port) =
        split_https_url(&server).map_err(|m| problem(format!("{cfield}.server"), m))?;
    let ca = nonempty_str(cluster, "certificate-authority-data");
    if let Some(ca) = ca
        && !is_base64(ca)
    {
        return Err(problem(
            format!("{cfield}.certificate-authority-data"),
            "Encode this value in Base64.",
        ));
    }
    let tls_server_name = nonempty_str(cluster, "tls-server-name");
    if let Some(n) = tls_server_name
        && split_https_url(&format!("https://{n}")).is_err()
    {
        return Err(problem(
            format!("{cfield}.tls-server-name"),
            "Enter a valid server name.",
        ));
    }
    let token = nonempty_str(user, "token");
    let cert = nonempty_str(user, "client-certificate-data");
    let key = nonempty_str(user, "client-key-data");
    let auth = match (token, cert, key) {
        (Some(_), None, None) => AuthKind::Token,
        (None, Some(c), Some(k)) => {
            for (f, v) in [("client-certificate-data", c), ("client-key-data", k)] {
                if !is_base64(v) {
                    return Err(problem(
                        format!("{ufield}.{f}"),
                        "Encode this value in Base64.",
                    ));
                }
            }
            AuthKind::ClientCertificate
        }
        (None, Some(_), None) | (None, None, Some(_)) => {
            return Err(problem(
                ufield,
                "Add both client-certificate-data and client-key-data to use a client certificate.",
            ));
        }
        (None, None, None) => {
            return Err(problem(
                ufield,
                "The file has no credentials. Add a token or a client certificate and key.",
            ));
        }
        _ => {
            return Err(problem(
                ufield,
                "Choose one way to connect. Use a token or a client certificate and key.",
            ));
        }
    };
    let normalized = normalize(
        &context_name,
        &server,
        ca,
        tls_server_name,
        token,
        cert.zip(key),
    );
    Ok(Validated {
        context: context_name,
        server,
        host,
        port,
        has_ca: ca.is_some(),
        auth,
        normalized,
    })
}

fn is_base64(s: &str) -> bool {
    use base64::Engine as _;
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .is_ok()
}

fn s(v: &str) -> Value {
    Value::String(v.to_owned())
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Mapping::new();
    for (k, v) in pairs {
        m.insert(s(k), v);
    }
    Value::Mapping(m)
}

/// Builds a kubeconfig with one cluster, user and context.
#[must_use]
pub fn normalize(
    context: &str,
    server: &str,
    ca_data: Option<&str>,
    tls_server_name: Option<&str>,
    token: Option<&str>,
    client: Option<(&str, &str)>,
) -> String {
    let compact = |v: &str| -> String { v.chars().filter(|c| !c.is_whitespace()).collect() };
    let mut cluster = vec![("server", s(server))];
    if let Some(ca) = ca_data {
        cluster.push(("certificate-authority-data", s(&compact(ca))));
    }
    if let Some(n) = tls_server_name {
        cluster.push(("tls-server-name", s(n)));
    }
    let mut user = Vec::new();
    if let Some(t) = token {
        user.push(("token", s(t.trim())));
    }
    if let Some((c, k)) = client {
        user.push(("client-certificate-data", s(&compact(c))));
        user.push(("client-key-data", s(&compact(k))));
    }
    let doc = map(vec![
        ("apiVersion", s("v1")),
        ("kind", s("Config")),
        (
            "clusters",
            Value::Sequence(vec![map(vec![
                ("name", s("kubeify")),
                ("cluster", map(cluster)),
            ])]),
        ),
        (
            "users",
            Value::Sequence(vec![map(vec![("name", s("kubeify")), ("user", map(user))])]),
        ),
        (
            "contexts",
            Value::Sequence(vec![map(vec![
                ("name", s(context)),
                (
                    "context",
                    map(vec![("cluster", s("kubeify")), ("user", s("kubeify"))]),
                ),
            ])]),
        ),
        ("current-context", s(context)),
    ]);
    serde_yaml_ng::to_string(&doc).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==";

    fn kc(cluster_extra: &str, user: &str) -> String {
        format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: dev\nclusters:\n- name: c1\n  cluster:\n    server: https://10.213.128.1:6443\n    certificate-authority-data: {CA}\n{cluster_extra}contexts:\n- name: dev\n  context:\n    cluster: c1\n    user: u1\nusers:\n- name: u1\n  user:\n{user}"
        )
    }

    const TOKEN_USER: &str = "    token: abc.def\n";

    #[test]
    fn accepts_inline_token_and_normalizes() {
        let v = validate(&kc("", TOKEN_USER), None).unwrap();
        assert_eq!(v.context, "dev");
        assert_eq!(v.host, "10.213.128.1");
        assert_eq!(v.port, 6443);
        assert!(v.has_ca);
        assert_eq!(v.auth, AuthKind::Token);
        // The normalized form validates again and keeps only one context.
        let again = validate(&v.normalized, None).unwrap();
        assert_eq!(again.server, v.server);
        assert_eq!(again.normalized, v.normalized);
    }

    #[test]
    fn accepts_client_certificates() {
        let user = format!("    client-certificate-data: {CA}\n    client-key-data: {CA}\n");
        let v = validate(&kc("", &user), None).unwrap();
        assert_eq!(v.auth, AuthKind::ClientCertificate);
        let half = format!("    client-certificate-data: {CA}\n");
        assert!(
            validate(&kc("", &half), None)
                .unwrap_err()
                .message
                .contains("both")
        );
    }

    #[test]
    fn refuses_programs_files_proxies_and_insecure_tls() {
        let cases = [
            (
                "",
                "    exec:\n      command: /bin/sh\n",
                "users[u1].user.exec",
            ),
            (
                "",
                "    auth-provider:\n      name: gcp\n",
                "users[u1].user.auth-provider",
            ),
            (
                "",
                "    tokenFile: /etc/shadow\n",
                "users[u1].user.tokenFile",
            ),
            (
                "",
                "    client-key: /root/key\n",
                "users[u1].user.client-key",
            ),
            (
                "",
                "    username: a\n    password: b\n",
                "users[u1].user.username",
            ),
            (
                "    insecure-skip-tls-verify: true\n",
                TOKEN_USER,
                "clusters[c1].cluster.insecure-skip-tls-verify",
            ),
            (
                "    proxy-url: http://10.0.0.1:3128\n",
                TOKEN_USER,
                "clusters[c1].cluster.proxy-url",
            ),
            (
                "    certificate-authority: /etc/ca.pem\n",
                TOKEN_USER,
                "clusters[c1].cluster.certificate-authority",
            ),
        ];
        for (cluster, user, field) in cases {
            let e = validate(&kc(cluster, user), None).unwrap_err();
            // username comes before password in the mapping order.
            assert!(e.field == field, "{field}: got {e:?}");
        }
    }

    #[test]
    fn refuses_bad_urls() {
        for (url, frag) in [
            ("http://10.0.0.1:6443", "https://"),
            ("https://user:pw@h:6443", "credentials"),
            ("https://h:notaport", "port"),
            ("https://[::1", "closing bracket"),
            ("https://bad_host:6443", "server name"),
            ("https://:6443", "no host"),
        ] {
            let e = split_https_url(url).unwrap_err();
            assert!(e.contains(frag), "{url}: {e}");
        }
        assert_eq!(
            split_https_url("https://[fd00::1]:6443/k8s/c1").unwrap(),
            ("fd00::1".to_owned(), 6443)
        );
        assert_eq!(
            split_https_url("https://API.Example.com").unwrap(),
            ("api.example.com".to_owned(), 443)
        );
    }

    #[test]
    fn context_selection() {
        let two = "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: https://h:6443\ncontexts:\n- name: a\n  context:\n    cluster: c\n    user: u\n- name: b\n  context:\n    cluster: c\n    user: u\nusers:\n- name: u\n  user:\n    token: t\n";
        assert!(
            validate(two, None)
                .unwrap_err()
                .message
                .contains("Choose which context to import")
        );
        let v = validate(two, Some("b")).unwrap();
        assert_eq!(v.context, "b");
        assert!(!v.has_ca);
        assert!(
            validate(two, Some("zz"))
                .unwrap_err()
                .message
                .contains("no entry")
        );
        assert!(validate("::: no", None).is_err());
        assert!(validate("- a\n- b\n", None).is_err());
        assert!(validate(&"x".repeat(MAX_BYTES + 1), None).is_err());
        let no_creds = kc("", "    extensions: []\n");
        assert!(
            validate(&no_creds, None)
                .unwrap_err()
                .message
                .contains("no credentials")
        );
    }
}
