//! Traefik dynamic configuration for [`ServerRouting`] (pure functions; the
//! agent writes the output into the edge and the control-plane Traefik).
//!
//! # Router priorities
//!
//! Traefik picks the matching router with the highest priority, so every
//! router Kubeify writes has an explicit one:
//!
//! | Router | Priority |
//! |---|---|
//! | `kubeify-acme-http01` (`/.well-known/acme-challenge/`, port 80) | [`PRIORITY_ACME`] |
//! | panel domain on port 80 (redirect to HTTPS) | [`PRIORITY_PANEL`] |
//! | exact host (+ path prefix length) | [`PRIORITY_EXACT`] + len |
//! | wildcard host `*.base` (+ path prefix length) | [`PRIORITY_WILDCARD`] + len |
//!
//! So the ACME challenge path always wins (no redirect, no auth in front of
//! it), an exact name always beats a wildcard, and among routes of the same
//! host the longest path prefix wins. On the control-plane Traefik the
//! agents' SNI routers (`*.kubeify.internal`) and the HTTPS routers with a
//! host (panel domain) keep precedence over the passthrough to the edge,
//! which has TCP priority 1 and excludes those names explicitly; requests
//! without SNI (an IP address) never match it.
//!
//! # Middleware chain (in order)
//!
//! IP allowlist → rate limit → basic auth → strip prefix → headers. Denied
//! clients are refused before they can spend rate-limit budget or guess
//! passwords; headers apply to what reaches the app.
//!
//! # Go templates
//!
//! Traefik's file provider renders every dynamic file as a Go template
//! before parsing it. Validation keeps `{`, `}` and backticks out of every
//! user string ([`super::model::template_safe`]); on top of that every file
//! Kubeify writes goes through [`to_file`], which escapes any `{{` so the
//! template engine prints it literally, and the agent refuses documents
//! containing `{{` at all ([`has_template_action`]).

use serde_json::{Map, Value, json};
use sha2::Digest as _;

use super::model::{AcmeTarget, ControlPlaneRouting, HttpRoute, ServerRouting, www_alias};

/// ACME HTTP-01 router priority.
pub const PRIORITY_ACME: u64 = 1_000_000;
/// Panel domain redirect on port 80.
pub const PRIORITY_PANEL: u64 = 900_000;
/// Exact host routers (plus the path prefix length).
pub const PRIORITY_EXACT: u64 = 200_000;
/// Wildcard host routers (plus the path prefix length).
pub const PRIORITY_WILDCARD: u64 = 100_000;
/// The path HTTP-01 challenges use.
pub const ACME_PREFIX: &str = "/.well-known/acme-challenge/";
/// Router name of the challenge route (shared contract with certificates).
pub const ACME_ROUTER: &str = "kubeify-acme-http01";
/// Path of the managed registry's token endpoint (k3s nodes exchange their
/// cluster's node credential for short-lived pull tokens). Routed only on
/// the control-plane Traefik's `mesh` entrypoint.
pub const REGISTRY_TOKEN_PATH: &str = "/registry/token";
/// Shared HTTP→HTTPS redirect middleware.
pub const HTTPS_REDIRECT: &str = "kubeify-https-redirect";

/// Escapes Go template actions in `s`: every `{{` becomes `{{"{{"}}`,
/// which the template engine renders back to `{{`. Applied to whole
/// serialized files (`{{` never occurs in Kubeify's own JSON structure,
/// only inside strings, where the inserted quotes stay inside the action).
#[must_use]
pub fn escape_template(s: &str) -> String {
    s.replace("{{", "{{\"{{\"}}")
}

/// Whether `bytes` contain a Go template action opener (`{{`).
#[must_use]
pub fn has_template_action(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|w| w == b"{{")
}

/// A Traefik dynamic file from `v` (JSON, which Traefik reads as YAML) with
/// template actions escaped. Every file Kubeify writes for Traefik's file
/// provider goes through this.
#[must_use]
pub fn to_file(v: &Value) -> String {
    escape_template(&v.to_string())
}

/// Letters and digits of `s` (router/service names).
#[must_use]
pub fn compact(s: &str) -> String {
    s.chars().filter(char::is_ascii_alphanumeric).collect()
}

/// Service name of a route key's container port. A resource's key is its
/// UUID (dashes at fixed places, so [`compact`] keeps keys apart). Keys of
/// compose services (`<resource>_<service>`) may differ only in `-`, `_`
/// or `.` (`web-a`, `weba`, `web.a`), which [`compact`] drops: those carry
/// a short hash of the full key so every key gets its own service.
#[must_use]
pub fn service_name(key: &str, port: u16) -> String {
    let c = compact(key);
    if !key.contains(['_', '.']) {
        return format!("h-{c}-{port}");
    }
    let digest = sha2::Sha256::digest(key.as_bytes());
    let tag: String = digest.iter().take(5).map(|b| format!("{b:02x}")).collect();
    format!("h-{c}-{tag}-{port}")
}

fn escape_regex(s: &str) -> String {
    s.replace('.', "\\.")
}

/// Host matcher of a validated host name.
#[must_use]
pub fn host_rule(host: &str) -> String {
    match host.strip_prefix("*.") {
        Some(base) => format!("HostRegexp(`^[a-z0-9-]+\\.{}$`)", escape_regex(base)),
        None => format!("Host(`{host}`)"),
    }
}

fn rule(host: &str, path: &str) -> String {
    if path == "/" {
        host_rule(host)
    } else {
        format!("{} && PathPrefix(`{path}`)", host_rule(host))
    }
}

/// Priority of a route on `host` under `path`.
#[must_use]
pub fn priority(host: &str, path: &str) -> u64 {
    let base = if host.starts_with("*.") {
        PRIORITY_WILDCARD
    } else {
        PRIORITY_EXACT
    };
    base + path.len() as u64
}

fn middlewares(r: &HttpRoute, mw: &mut Map<String, Value>) -> Vec<String> {
    let id = compact(&r.id);
    let mut chain = Vec::new();
    let mut add = |suffix: &str, v: Value, chain: &mut Vec<String>| {
        let name = format!("d-{id}-{suffix}");
        mw.insert(name.clone(), v);
        chain.push(name);
    };
    if !r.ip_allowlist.is_empty() {
        add(
            "allow",
            json!({"ipAllowList": {"sourceRange": r.ip_allowlist}}),
            &mut chain,
        );
    }
    if let Some(rl) = r.rate_limit {
        add(
            "rl",
            json!({"rateLimit": {"average": rl.average, "burst": rl.burst, "period": "1s"}}),
            &mut chain,
        );
    }
    if !r.basic_auth.is_empty() {
        add(
            "auth",
            json!({"basicAuth": {"users": r.basic_auth, "removeHeader": true,
                                 "realm": r.hostname}}),
            &mut chain,
        );
    }
    if r.strip_prefix && r.path_prefix != "/" {
        add(
            "strip",
            json!({"stripPrefix": {"prefixes": [r.path_prefix]}}),
            &mut chain,
        );
    }
    if !r.request_headers.is_empty() || !r.response_headers.is_empty() {
        let mut h = Map::new();
        if !r.request_headers.is_empty() {
            h.insert("customRequestHeaders".into(), json!(r.request_headers));
        }
        if !r.response_headers.is_empty() {
            h.insert("customResponseHeaders".into(), json!(r.response_headers));
        }
        add("hdr", json!({"headers": h}), &mut chain);
    }
    chain
}

fn redirect_to(target: &str, https: bool) -> Value {
    let scheme = if https { "https" } else { "http" };
    json!({"redirectRegex": {
        "regex": "^https?://[^/]+(.*)$",
        "replacement": format!("{scheme}://{target}${{1}}"),
        "permanent": true,
    }})
}

/// Middleware refusing every client (the deny routers of allowlisted
/// routes): no TCP client has the broadcast address.
pub const DENY_ALL: &str = "kubeify-deny-all";

/// `(ClientIP(`a`) || ClientIP(`b`))` over the valid CIDRs/addresses in
/// `ranges` (`None` when there are none).
fn client_ip_matcher(ranges: &[String]) -> Option<String> {
    let parts: Vec<String> = ranges
        .iter()
        .filter(|c| {
            !c.is_empty()
                && c.len() <= 64
                && c.bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
        })
        .map(|c| format!("ClientIP(`{c}`)"))
        .collect();
    (!parts.is_empty()).then(|| format!("({})", parts.join(" || ")))
}

/// Routers and middlewares of a server's edge (everything but the
/// services, which depend on the current replicas). `local_acme` is the
/// challenge upstream when [`AcmeTarget::Local`].
#[must_use]
pub fn edge_routing(spec: &ServerRouting, local_acme: Option<&str>) -> Value {
    edge_routing_guarded(spec, local_acme, &[])
}

/// [`edge_routing`], with the source ranges of this server's own
/// containers (`internal`: its Docker networks, loopback). The edge sits
/// on every environment network, so a container next to it reaches it
/// with an address from those ranges, and an IP allowlist that happens to
/// cover them would let another tenant's container in. A route with an
/// allowlist therefore never serves those sources: its router excludes
/// them (`!ClientIP(...)`) and a deny router with the same rule and
/// priority answers them with 403 (an exclusive pair, so a less specific
/// route on the same host cannot serve them either).
#[must_use]
pub fn edge_routing_guarded(
    spec: &ServerRouting,
    local_acme: Option<&str>,
    internal: &[String],
) -> Value {
    let mut routers = Map::new();
    let mut mw = Map::new();
    let mut services = Map::new();
    if !spec.http_enabled() {
        return json!({});
    }
    mw.insert(
        HTTPS_REDIRECT.into(),
        json!({"redirectScheme": {"scheme": "https", "permanent": true}}),
    );
    let internal_match = client_ip_matcher(internal);
    for r in &spec.routes {
        let id = compact(&r.id);
        let chain = middlewares(r, &mut mw);
        let svc = service_name(&r.key, r.target_port);
        let plain = rule(&r.hostname, &r.path_prefix);
        let prio = priority(&r.hostname, &r.path_prefix);
        // Allowlisted: this server's own containers never pass.
        let guard = internal_match
            .as_deref()
            .filter(|_| !r.ip_allowlist.is_empty());
        let rl = match guard {
            Some(m) => format!("({plain}) && !{m}"),
            None => plain.clone(),
        };
        if let Some(m) = guard {
            mw.insert(
                DENY_ALL.into(),
                json!({"ipAllowList": {"sourceRange": ["255.255.255.255/32"]}}),
            );
            let deny = format!("({plain}) && {m}");
            routers.insert(
                format!("d-{id}-tls-local"),
                json!({"entryPoints": ["websecure"], "rule": deny, "priority": prio,
                       "middlewares": [DENY_ALL], "service": "noop@internal", "tls": {}}),
            );
            if !r.https_redirect {
                routers.insert(
                    format!("d-{id}-web-local"),
                    json!({"entryPoints": ["web"], "rule": deny, "priority": prio,
                           "middlewares": [DENY_ALL], "service": "noop@internal"}),
                );
            }
        }
        routers.insert(
            format!("d-{id}-tls"),
            json!({"entryPoints": ["websecure"], "rule": rl, "priority": prio,
                   "middlewares": chain, "service": svc, "tls": {}}),
        );
        let web = if r.https_redirect {
            json!({"entryPoints": ["web"], "rule": plain, "priority": prio,
                   "middlewares": [HTTPS_REDIRECT], "service": "noop@internal"})
        } else {
            json!({"entryPoints": ["web"], "rule": rl, "priority": prio,
                   "middlewares": chain, "service": svc})
        };
        routers.insert(format!("d-{id}-web"), web);
        if let Some(alias) = www_alias(&r.hostname, r.www_redirect) {
            let arule = rule(&alias, &r.path_prefix);
            let aprio = priority(&alias, &r.path_prefix);
            mw.insert(format!("d-{id}-www"), redirect_to(&r.hostname, true));
            mw.insert(
                format!("d-{id}-www-web"),
                redirect_to(&r.hostname, r.https_redirect),
            );
            routers.insert(
                format!("d-{id}-alias-tls"),
                json!({"entryPoints": ["websecure"], "rule": arule, "priority": aprio,
                       "middlewares": [format!("d-{id}-www")], "service": "noop@internal",
                       "tls": {}}),
            );
            routers.insert(
                format!("d-{id}-alias-web"),
                json!({"entryPoints": ["web"], "rule": arule, "priority": aprio,
                       "middlewares": [format!("d-{id}-www-web")], "service": "noop@internal"}),
            );
        }
    }
    let acme_urls: Vec<String> = match &spec.acme {
        AcmeTarget::None => Vec::new(),
        AcmeTarget::Local => local_acme.map(str::to_owned).into_iter().collect(),
        AcmeTarget::Mesh { urls } => urls.clone(),
    };
    if !acme_urls.is_empty() {
        mw.insert(
            "kubeify-acme-rl".into(),
            json!({"rateLimit": {"average": 50, "burst": 100, "period": "1s"}}),
        );
        routers.insert(
            ACME_ROUTER.into(),
            json!({"entryPoints": ["web"], "rule": format!("PathPrefix(`{ACME_PREFIX}`)"),
                   "priority": PRIORITY_ACME, "middlewares": ["kubeify-acme-rl"],
                   "service": "kubeify-acme"}),
        );
        let servers: Vec<Value> = acme_urls.iter().map(|u| json!({"url": u})).collect();
        services.insert(
            "kubeify-acme".into(),
            json!({"loadBalancer": {"passHostHeader": true, "servers": servers}}),
        );
    }
    if let Some(cp) = spec.control_plane.as_ref() {
        for (name, panel) in [
            ("kubeify-panel-web", cp.panel_domain.as_deref()),
            ("kubeify-panel-next-web", cp.panel_pending.as_deref()),
        ] {
            if let Some(panel) = panel {
                routers.insert(
                    name.into(),
                    json!({"entryPoints": ["web"], "rule": host_rule(panel),
                           "priority": PRIORITY_PANEL,
                           "middlewares": [HTTPS_REDIRECT], "service": "noop@internal"}),
                );
            }
        }
    }
    let mut http = Map::new();
    http.insert("routers".into(), Value::Object(routers));
    http.insert("middlewares".into(), Value::Object(mw));
    if !services.is_empty() {
        http.insert("services".into(), Value::Object(services));
    }
    json!({ "http": http })
}

/// HTTP services of one route key: every container port the routing needs,
/// load-balanced over `backends` (container names). Empty backends give an
/// empty server list (Traefik answers 503 until replicas run).
#[must_use]
pub fn http_services(key: &str, ports: &[u16], backends: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for p in ports {
        let servers: Vec<Value> = backends
            .iter()
            .map(|b| json!({"url": format!("http://{b}:{p}")}))
            .collect();
        out.insert(
            service_name(key, *p),
            json!({"loadBalancer": {"passHostHeader": true, "servers": servers}}),
        );
    }
    out
}

/// Router and service of the control-plane names on an edge that owns 443.
pub const EDGE_CP_PASSTHROUGH: &str = "kubeify-control-plane-tls";

/// TCP section of an edge on a control-plane host whose installer Traefik
/// does not publish `websecure` (`--join-port 0` or another join port), so
/// the edge publishes 443 itself: the control plane's TLS names (panel
/// domain, pending panel domain, the public base URL's host) are passed
/// through, still encrypted, to the installer Traefik's `websecure`
/// entrypoint `upstream` on the stack network, which holds their routers
/// and certificates. `proxy`: send PROXY protocol v2 so the installer
/// Traefik (which trusts it from the stack's edge network) sees the client
/// address. `None` when there is nothing to pass through.
#[must_use]
pub fn edge_control_plane_passthrough(
    cp: &ControlPlaneRouting,
    upstream: &str,
    proxy: bool,
) -> Option<Value> {
    let mut names: Vec<&String> = cp
        .panel_domain
        .iter()
        .chain(cp.panel_pending.iter())
        .chain(cp.keep_sni.iter())
        .collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        return None;
    }
    let rule = names
        .iter()
        .map(|n| format!("HostSNI(`{n}`)"))
        .collect::<Vec<_>>()
        .join(" || ");
    let mut lb = json!({"servers": [{"address": upstream}]});
    let mut tcp = json!({
        "routers": {EDGE_CP_PASSTHROUGH: {"entryPoints": ["websecure"], "rule": rule,
                                          "service": EDGE_CP_PASSTHROUGH,
                                          "tls": {"passthrough": true}}},
    });
    if proxy {
        lb["serversTransport"] = json!("kubeify-control-plane-proxy");
        tcp["serversTransports"] =
            json!({"kubeify-control-plane-proxy": {"proxyProtocol": {"version": 2}}});
    }
    tcp["services"] = json!({EDGE_CP_PASSTHROUGH: {"loadBalancer": lb}});
    Some(tcp)
}

/// Router and service names of the control-plane Traefik file.
pub const CP_APPS_ROUTER: &str = "kubeify-apps";
/// The panel domain's `Strict-Transport-Security` middleware.
pub const PANEL_HSTS: &str = "kubeify-panel-hsts";

/// The control-plane Traefik's routing file (`kubeify-routing.yml`).
/// `edge` is the edge's `websecure` address on the stack network
/// (`kubeify-edge:443`) when app traffic on 443 must be passed through to
/// it. The services `kubeify-server` and `kubeify-web` and the middleware
/// `kubeify-headers` come from the installer's files (same provider).
#[must_use]
pub fn control_plane(cp: &ControlPlaneRouting, edge: Option<&str>) -> Value {
    let mut routers = Map::new();
    let mut mw = Map::new();
    // The panel domain and, while one is being prepared, the next one
    // (served the same way so its certificate and HTTPS can be checked
    // before it replaces the current name).
    for (prefix, panel) in [
        ("kubeify-panel", &cp.panel_domain),
        ("kubeify-panel-next", &cp.panel_pending),
    ] {
        let Some(panel) = panel else { continue };
        // HTTPS with a real domain (its own certificate): browsers are
        // told to use HTTPS only (never on the bootstrap port and its
        // self-signed certificate). No `includeSubDomains`: tenant apps
        // may live below the panel's domain.
        mw.insert(
            PANEL_HSTS.into(),
            json!({"headers": {"stsSeconds": 31_536_000}}),
        );
        routers.insert(
            format!("{prefix}-api"),
            json!({"entryPoints": ["websecure"],
                   "rule": format!("{} && PathPrefix(`/api`)", host_rule(panel)),
                   "priority": 200, "middlewares": ["kubeify-headers", PANEL_HSTS],
                   "service": "kubeify-server", "tls": {}}),
        );
        routers.insert(
            format!("{prefix}-web"),
            json!({"entryPoints": ["websecure"], "rule": host_rule(panel), "priority": 150,
                   "middlewares": ["kubeify-headers", PANEL_HSTS], "service": "kubeify-web", "tls": {}}),
        );
    }
    if cp.bootstrap_disabled {
        // Everything on the bootstrap port but the readiness probe the
        // installer uses answers 403. The agents' passthrough routes on the
        // same port are TCP routers and stay.
        mw.insert(
            "kubeify-bootstrap-closed".into(),
            json!({"ipAllowList": {"sourceRange": ["255.255.255.255/32"]}}),
        );
        routers.insert(
            "kubeify-bootstrap-closed".into(),
            json!({"entryPoints": ["bootstrap"],
                   "rule": "PathPrefix(`/`) && !Path(`/api/v1/ready`)",
                   "priority": 1_000_000, "middlewares": ["kubeify-bootstrap-closed"],
                   "service": "kubeify-web", "tls": {}}),
        );
    }
    // HTTP-01 challenges from other servers' edges over the mesh.
    mw.insert(
        "kubeify-acme-rl".into(),
        json!({"rateLimit": {"average": 50, "burst": 100, "period": "1s"}}),
    );
    routers.insert(
        "kubeify-acme-mesh".into(),
        json!({"entryPoints": ["mesh"], "rule": format!("PathPrefix(`{ACME_PREFIX}`)"),
               "priority": PRIORITY_ACME, "middlewares": ["kubeify-acme-rl"],
               "service": "kubeify-server"}),
    );
    // The registry token endpoint for k3s nodes: mesh only (no public
    // entrypoint routes the path to the server), rate limited here and
    // per credential in the server.
    mw.insert(
        "kubeify-registry-token-rl".into(),
        json!({"rateLimit": {"average": 20, "burst": 40, "period": "1s"}}),
    );
    routers.insert(
        "kubeify-registry-token-mesh".into(),
        json!({"entryPoints": ["mesh"], "rule": format!("Path(`{REGISTRY_TOKEN_PATH}`)"),
               "priority": PRIORITY_ACME, "middlewares": ["kubeify-registry-token-rl"],
               "service": "kubeify-server"}),
    );
    let mut out = json!({"http": {"routers": routers, "middlewares": mw}});
    if let Some(edge) = edge {
        let mut keep: Vec<String> = cp
            .panel_domain
            .iter()
            .chain(cp.panel_pending.iter())
            .cloned()
            .collect();
        keep.extend(cp.keep_sni.iter().cloned());
        keep.sort();
        keep.dedup();
        let mut r =
            "HostSNIRegexp(`^.+$`) && !HostSNIRegexp(`^.+\\.kubeify\\.internal$`)".to_owned();
        for k in &keep {
            r.push_str(&format!(" && !HostSNI(`{k}`)"));
        }
        out["tcp"] = json!({
            "routers": {CP_APPS_ROUTER: {"entryPoints": ["websecure"], "rule": r, "priority": 1,
                                         "service": CP_APPS_ROUTER,
                                         "tls": {"passthrough": true}}},
            "services": {CP_APPS_ROUTER: {"loadBalancer": {
                "serversTransport": "kubeify-apps-proxy",
                "servers": [{"address": edge}]}}},
            "serversTransports": {"kubeify-apps-proxy": {"proxyProtocol": {"version": 2}}},
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::routing::model::{RateLimit, WwwRedirect};

    fn route(id: &str, host: &str, path: &str) -> HttpRoute {
        HttpRoute {
            id: id.into(),
            key: "0190-res".into(),
            network: "kubeify-env-x".into(),
            hostname: host.into(),
            path_prefix: path.into(),
            strip_prefix: false,
            target_port: 8080,
            https_redirect: true,
            www_redirect: WwwRedirect::None,
            request_headers: BTreeMap::new(),
            response_headers: BTreeMap::new(),
            basic_auth: Vec::new(),
            ip_allowlist: Vec::new(),
            rate_limit: None,
        }
    }

    #[test]
    fn redirects_http_to_https_by_default() {
        let spec = ServerRouting {
            routes: vec![route("a-1", "app.example.com", "/")],
            ..ServerRouting::default()
        };
        let c = edge_routing(&spec, None);
        let r = &c["http"]["routers"];
        assert_eq!(
            r["d-a1-tls"],
            json!({"entryPoints": ["websecure"], "rule": "Host(`app.example.com`)",
                   "priority": 200_001, "middlewares": [], "service": "h-0190res-8080",
                   "tls": {}})
        );
        assert_eq!(r["d-a1-web"]["middlewares"], json!([HTTPS_REDIRECT]));
        assert_eq!(r["d-a1-web"]["service"], "noop@internal");
        assert_eq!(
            c["http"]["middlewares"][HTTPS_REDIRECT]["redirectScheme"]["scheme"],
            "https"
        );
        // No ACME target, no challenge router.
        assert!(r.get(ACME_ROUTER).is_none());
    }

    #[test]
    fn middleware_chain_order_and_plain_http() {
        let mut r = route("b", "app.example.com", "/api");
        r.strip_prefix = true;
        r.https_redirect = false;
        r.ip_allowlist = vec!["203.0.113.0/24".into()];
        r.rate_limit = Some(RateLimit {
            average: 10,
            burst: 20,
        });
        r.basic_auth = vec!["ops:$2y$05$abc".into()];
        r.request_headers = BTreeMap::from([("X-A".into(), "1".into())]);
        let spec = ServerRouting {
            routes: vec![r],
            ..ServerRouting::default()
        };
        let c = edge_routing(&spec, None);
        let tls = &c["http"]["routers"]["d-b-tls"];
        assert_eq!(
            tls["middlewares"],
            json!(["d-b-allow", "d-b-rl", "d-b-auth", "d-b-strip", "d-b-hdr"])
        );
        assert_eq!(tls["rule"], "Host(`app.example.com`) && PathPrefix(`/api`)");
        assert_eq!(tls["priority"], 200_004);
        // Without the HTTPS redirect, port 80 serves the app through the
        // same chain.
        assert_eq!(
            c["http"]["routers"]["d-b-web"]["middlewares"],
            tls["middlewares"]
        );
        let mw = &c["http"]["middlewares"];
        assert_eq!(mw["d-b-strip"]["stripPrefix"]["prefixes"], json!(["/api"]));
        assert_eq!(mw["d-b-auth"]["basicAuth"]["removeHeader"], true);
        assert_eq!(mw["d-b-rl"]["rateLimit"]["burst"], 20);
        assert_eq!(mw["d-b-hdr"]["headers"]["customRequestHeaders"]["X-A"], "1");
    }

    /// Security review (low): a route with an IP allowlist never serves
    /// this server's own containers (another tenant's container next to
    /// the edge has a private source address an allowlist may cover): an
    /// exclusive pair of routers with the same rule and priority, the deny
    /// one answering 403. Routes without an allowlist are unchanged.
    #[test]
    fn allowlisted_routes_refuse_local_containers() {
        let mut a = route("a", "app.example.com", "/admin");
        a.ip_allowlist = vec!["10.0.0.0/8".into()];
        a.https_redirect = false;
        let open = route("o", "app.example.com", "/");
        let spec = ServerRouting {
            routes: vec![a, open],
            ..ServerRouting::default()
        };
        let internal = vec![
            "172.18.0.0/16".to_owned(),
            "fd00:1::/64".to_owned(),
            "bad`) || Host(`x".to_owned(),
        ];
        let c = edge_routing_guarded(&spec, None, &internal);
        let r = &c["http"]["routers"];
        let m = "(ClientIP(`172.18.0.0/16`) || ClientIP(`fd00:1::/64`))";
        let plain = "Host(`app.example.com`) && PathPrefix(`/admin`)";
        assert_eq!(r["d-a-tls"]["rule"], format!("({plain}) && !{m}"));
        assert_eq!(r["d-a-web"]["rule"], format!("({plain}) && !{m}"));
        for name in ["d-a-tls-local", "d-a-web-local"] {
            assert_eq!(r[name]["rule"], format!("({plain}) && {m}"), "{name}");
            assert_eq!(r[name]["priority"], r["d-a-tls"]["priority"], "{name}");
            assert_eq!(r[name]["middlewares"], json!([DENY_ALL]), "{name}");
        }
        assert_eq!(
            c["http"]["middlewares"][DENY_ALL]["ipAllowList"]["sourceRange"],
            json!(["255.255.255.255/32"])
        );
        // The route without an allowlist is untouched.
        assert_eq!(r["d-o-tls"]["rule"], "Host(`app.example.com`)");
        assert!(r.get("d-o-tls-local").is_none());
        // Without known ranges nothing changes.
        let plain_c = edge_routing(&spec, None);
        assert_eq!(plain_c["http"]["routers"]["d-a-tls"]["rule"], plain);
        assert!(plain_c["http"]["routers"].get("d-a-tls-local").is_none());
    }

    #[test]
    fn priorities_order_exact_wildcard_and_paths() {
        assert!(priority("a.example.com", "/") > priority("*.example.com", "/very/long/path"));
        assert!(priority("a.example.com", "/api") > priority("a.example.com", "/"));
        const { assert!(PRIORITY_ACME > PRIORITY_PANEL && PRIORITY_PANEL > PRIORITY_EXACT + 300) };
        assert_eq!(
            host_rule("*.apps.example.com"),
            "HostRegexp(`^[a-z0-9-]+\\.apps\\.example\\.com$`)"
        );
    }

    #[test]
    fn www_aliases_redirect_permanently() {
        let mut r = route("c", "example.com", "/");
        r.www_redirect = WwwRedirect::WwwToApex;
        let c = edge_routing(
            &ServerRouting {
                routes: vec![r],
                ..ServerRouting::default()
            },
            None,
        );
        let routers = &c["http"]["routers"];
        assert_eq!(routers["d-c-alias-tls"]["rule"], "Host(`www.example.com`)");
        assert_eq!(routers["d-c-alias-tls"]["middlewares"], json!(["d-c-www"]));
        let mw = &c["http"]["middlewares"];
        assert_eq!(
            mw["d-c-www"]["redirectRegex"]["replacement"],
            "https://example.com${1}"
        );
        assert_eq!(mw["d-c-www"]["redirectRegex"]["permanent"], true);
        assert_eq!(
            mw["d-c-www-web"]["redirectRegex"]["replacement"],
            "https://example.com${1}"
        );
    }

    #[test]
    fn acme_and_panel_routers() {
        let spec = ServerRouting {
            routes: vec![route("a", "app.example.com", "/")],
            acme: AcmeTarget::Mesh {
                urls: vec!["http://10.213.128.1:8445".into()],
            },
            control_plane: Some(ControlPlaneRouting {
                panel_domain: Some("panel.example.com".into()),
                ..ControlPlaneRouting::default()
            }),
            ..ServerRouting::default()
        };
        let c = edge_routing(&spec, None);
        let acme = &c["http"]["routers"][ACME_ROUTER];
        assert_eq!(acme["priority"], PRIORITY_ACME);
        assert_eq!(acme["entryPoints"], json!(["web"]));
        assert_eq!(acme["middlewares"], json!(["kubeify-acme-rl"]));
        assert_eq!(
            c["http"]["services"]["kubeify-acme"]["loadBalancer"]["servers"][0]["url"],
            "http://10.213.128.1:8445"
        );
        let panel = &c["http"]["routers"]["kubeify-panel-web"];
        assert_eq!(panel["rule"], "Host(`panel.example.com`)");
        assert_eq!(panel["middlewares"], json!([HTTPS_REDIRECT]));
        let local = edge_routing(
            &ServerRouting {
                acme: AcmeTarget::Local,
                ..spec
            },
            Some("http://kubeify-server:8080"),
        );
        assert_eq!(
            local["http"]["services"]["kubeify-acme"]["loadBalancer"]["servers"][0]["url"],
            "http://kubeify-server:8080"
        );
        assert_eq!(edge_routing(&ServerRouting::default(), None), json!({}));
    }

    #[test]
    fn services_follow_backends() {
        let s = http_services(
            "0190-res",
            &[80, 8080],
            &["web-a-0".into(), "web-a-1".into()],
        );
        assert_eq!(
            s["h-0190res-8080"]["loadBalancer"]["servers"],
            json!([{"url": "http://web-a-0:8080"}, {"url": "http://web-a-1:8080"}])
        );
        let empty = http_services("k", &[80], &[]);
        assert_eq!(empty["h-k-80"]["loadBalancer"]["servers"], json!([]));
    }

    #[test]
    fn control_plane_keeps_agent_names_and_the_panel() {
        let cp = ControlPlaneRouting {
            panel_domain: Some("panel.example.com".into()),
            panel_pending: None,
            bootstrap_disabled: true,
            keep_sni: vec!["cp.example.com".into()],
        };
        let c = control_plane(&cp, Some("kubeify-edge:443"));
        let apps = &c["tcp"]["routers"][CP_APPS_ROUTER];
        assert_eq!(apps["priority"], 1);
        assert_eq!(
            apps["rule"],
            "HostSNIRegexp(`^.+$`) && !HostSNIRegexp(`^.+\\.kubeify\\.internal$`) && !HostSNI(`cp.example.com`) && !HostSNI(`panel.example.com`)"
        );
        assert_eq!(apps["tls"]["passthrough"], true);
        assert_eq!(
            c["tcp"]["serversTransports"]["kubeify-apps-proxy"]["proxyProtocol"]["version"],
            2
        );
        assert_eq!(
            c["http"]["routers"]["kubeify-panel-api"]["rule"],
            "Host(`panel.example.com`) && PathPrefix(`/api`)"
        );
        // HSTS on the panel domain (real certificate), never on the
        // bootstrap port (Phase 10 security review A #5).
        for r in ["kubeify-panel-api", "kubeify-panel-web"] {
            assert_eq!(
                c["http"]["routers"][r]["middlewares"],
                json!(["kubeify-headers", PANEL_HSTS]),
                "{r}"
            );
        }
        assert_eq!(
            c["http"]["middlewares"][PANEL_HSTS]["headers"]["stsSeconds"],
            31_536_000
        );
        for (name, r) in c["http"]["routers"].as_object().unwrap() {
            if r["entryPoints"].to_string().contains("bootstrap") {
                assert!(!r["middlewares"].to_string().contains(PANEL_HSTS), "{name}");
            }
        }
        let closed = &c["http"]["routers"]["kubeify-bootstrap-closed"];
        assert_eq!(closed["entryPoints"], json!(["bootstrap"]));
        assert_eq!(closed["rule"], "PathPrefix(`/`) && !Path(`/api/v1/ready`)");
        assert_eq!(
            c["http"]["routers"]["kubeify-acme-mesh"]["entryPoints"],
            json!(["mesh"])
        );
        // The registry token endpoint: only on the mesh entrypoint, exact
        // path, rate limited; no router on a public entrypoint matches it.
        let tok = &c["http"]["routers"]["kubeify-registry-token-mesh"];
        assert_eq!(tok["entryPoints"], json!(["mesh"]));
        assert_eq!(tok["rule"], "Path(`/registry/token`)");
        assert_eq!(tok["middlewares"], json!(["kubeify-registry-token-rl"]));
        for (name, r) in c["http"]["routers"].as_object().unwrap() {
            if r["rule"].as_str().unwrap_or_default().contains("/registry") {
                assert_eq!(r["entryPoints"], json!(["mesh"]), "{name}");
            }
        }
        // Without an edge to forward to, no TCP router.
        let none = control_plane(&ControlPlaneRouting::default(), None);
        assert!(none.get("tcp").is_none());
        assert!(none["http"]["routers"].get("kubeify-panel-api").is_none());
        assert!(none["http"]["middlewares"].get(PANEL_HSTS).is_none());
        assert!(
            none["http"]["routers"]
                .get("kubeify-bootstrap-closed")
                .is_none()
        );
    }

    #[test]
    fn template_actions_are_escaped_in_files() {
        assert_eq!(escape_template("a{{b}}c"), "a{{\"{{\"}}b}}c");
        assert_eq!(escape_template("{{{"), "{{\"{{\"}}{");
        assert_eq!(escape_template("{}"), "{}");
        assert!(has_template_action(b"x{{y"));
        assert!(!has_template_action(b"{\"a\":{}}"));
        // Kubeify's own structure never contains `{{`, so escaping a
        // document without user braces is the identity.
        let spec = ServerRouting {
            routes: vec![route("a", "app.example.com", "/")],
            acme: AcmeTarget::Mesh {
                urls: vec!["http://10.0.0.1:8445".into()],
            },
            control_plane: Some(ControlPlaneRouting {
                panel_domain: Some("panel.example.com".into()),
                panel_pending: Some("next.example.com".into()),
                bootstrap_disabled: true,
                keep_sni: vec!["cp.example.com".into()],
            }),
            ..ServerRouting::default()
        };
        for v in [
            edge_routing(&spec, None),
            control_plane(
                spec.control_plane.as_ref().unwrap(),
                Some("kubeify-edge:443"),
            ),
        ] {
            assert_eq!(to_file(&v), v.to_string());
            assert!(!has_template_action(to_file(&v).as_bytes()));
        }
        // A string that slipped through validation is printed literally.
        let mut r = route("b", "app.example.com", "/");
        r.response_headers = BTreeMap::from([("X-A".into(), "{{env `HOME`}}".into())]);
        let file = to_file(&edge_routing(
            &ServerRouting {
                routes: vec![r],
                ..ServerRouting::default()
            },
            None,
        ));
        assert!(file.contains("{{\"{{\"}}env `HOME`}}"), "{file}");
    }

    #[test]
    fn pending_panel_domain_is_served_next_to_the_current_one() {
        let cp = ControlPlaneRouting {
            panel_domain: Some("old.example.com".into()),
            panel_pending: Some("new.example.com".into()),
            bootstrap_disabled: true,
            keep_sni: Vec::new(),
        };
        let c = control_plane(&cp, Some("kubeify-edge:443"));
        let r = &c["http"]["routers"];
        assert_eq!(r["kubeify-panel-web"]["rule"], "Host(`old.example.com`)");
        assert_eq!(
            r["kubeify-panel-next-web"]["rule"],
            "Host(`new.example.com`)"
        );
        assert_eq!(
            r["kubeify-panel-next-api"]["rule"],
            "Host(`new.example.com`) && PathPrefix(`/api`)"
        );
        assert!(
            c["tcp"]["routers"][CP_APPS_ROUTER]["rule"]
                .as_str()
                .unwrap()
                .contains("!HostSNI(`new.example.com`)")
        );
        let edge = edge_routing(
            &ServerRouting {
                control_plane: Some(cp),
                ..ServerRouting::default()
            },
            None,
        );
        assert_eq!(
            edge["http"]["routers"]["kubeify-panel-next-web"]["middlewares"],
            json!([HTTPS_REDIRECT])
        );
    }

    #[test]
    fn compose_service_names_never_collide() {
        let names: Vec<String> = [
            "0190-res_web-a",
            "0190-res_weba",
            "0190-res_web.a",
            "0190-res_web_a",
        ]
        .iter()
        .map(|k| service_name(k, 80))
        .collect();
        let unique: std::collections::BTreeSet<&String> = names.iter().collect();
        assert_eq!(unique.len(), names.len(), "{names:?}");
        // Stable, and a plain resource key keeps its historical name.
        assert_eq!(service_name("0190-res_web-a", 80), names[0]);
        assert_eq!(service_name("0190-res", 8080), "h-0190res-8080");
        for n in &names {
            assert!(n.starts_with("h-0190resweba-") && n.ends_with("-80"), "{n}");
        }
    }

    #[test]
    fn control_plane_names_pass_through_an_edge_that_owns_443() {
        let cp = ControlPlaneRouting {
            panel_domain: Some("panel.example.com".into()),
            panel_pending: Some("next.example.com".into()),
            bootstrap_disabled: false,
            keep_sni: vec!["kubeify.example.com".into(), "panel.example.com".into()],
        };
        let t = edge_control_plane_passthrough(&cp, "kubeify-traefik:443", true).unwrap();
        let r = &t["routers"][EDGE_CP_PASSTHROUGH];
        assert_eq!(
            r["rule"],
            "HostSNI(`kubeify.example.com`) || HostSNI(`next.example.com`) || HostSNI(`panel.example.com`)"
        );
        assert_eq!(r["entryPoints"], json!(["websecure"]));
        assert_eq!(r["tls"]["passthrough"], true);
        let lb = &t["services"][EDGE_CP_PASSTHROUGH]["loadBalancer"];
        assert_eq!(lb["servers"], json!([{"address": "kubeify-traefik:443"}]));
        assert_eq!(lb["serversTransport"], "kubeify-control-plane-proxy");
        assert_eq!(
            t["serversTransports"]["kubeify-control-plane-proxy"]["proxyProtocol"]["version"],
            2
        );
        let plain = edge_control_plane_passthrough(&cp, "kubeify-traefik:443", false).unwrap();
        assert!(plain.get("serversTransports").is_none());
        assert!(
            plain["services"][EDGE_CP_PASSTHROUGH]["loadBalancer"]
                .get("serversTransport")
                .is_none()
        );
        assert!(
            edge_control_plane_passthrough(&ControlPlaneRouting::default(), "x:443", true)
                .is_none()
        );
    }
}
