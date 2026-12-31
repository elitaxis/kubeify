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
//! | a customer domain's `/.well-known/kubeify-origin-check/` (HTTPS) | [`PRIORITY_ACME`] |
//! | panel domain on port 80 (redirect to HTTPS) | [`PRIORITY_PANEL`] |
//! | exact host (+ path prefix length) | [`PRIORITY_EXACT`] + len |
//! | wildcard host `*.base` (+ path prefix length) | [`PRIORITY_WILDCARD`] + len |
//! | unknown host names: the "no site here" page (decision n65) | [`PRIORITY_NOT_FOUND`] |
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
//! # Behind Cloudflare (decision n77)
//!
//! With [`ServerRouting::cloudflare`], the public entrypoints (and
//! `meshsecure`) trust `X-Forwarded-For` from Cloudflare's ranges (static
//! configuration, `kubeify_agent::docker::edge::traefik_args`). Each
//! local route then has two routers per entrypoint with the same priority
//! and disjoint rules: `… && !ClientIP(<Cloudflare>)` with
//! [`STRIP_CDN_HEADERS`] first (a direct client cannot claim a visitor
//! address in `CF-Connecting-IP`), and `… && ClientIP(<Cloudflare>)` (`-cf`)
//! with [`CLOUDFLARE_SANITIZE`] first and the address-based middlewares
//! reading the right-most `X-Forwarded-For` entry that is not a Cloudflare
//! address. Traefik's `ipStrategy` reads only `X-Forwarded-For` (an empty
//! one for a direct client, which it does not fill in), so one chain cannot
//! serve both. Port 80 forwards and relays (n60) are split the same way
//! before the request crosses the mesh; on `meshweb` the excluded sources
//! are the peers and Cloudflare.
//!
//! # Behind Tailscale (decision n94)
//!
//! With [`ServerRouting::tailscale`], the edge has two more entrypoints,
//! `tailweb` and `tailsecure`, which `tailscale serve` on the host forwards
//! the tailnet address's ports 80 and 443 to. A Tailscale-only route has
//! routers (`t-…`) on those two and nowhere else, and they also require the
//! client to have a tailnet address (`ClientIP`). Because the tailnet
//! address's ports now lead there, everything that answered on them before
//! listens there too: the public routes, the forwards of other servers'
//! names, the control plane's names and the page of unknown names.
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

use super::middleware::MiddlewareConfig;
use super::model::{
    AcmeTarget, ControlPlaneRouting, Forwarding, HttpForward, HttpRoute, MESH_WEB_PORT,
    MESH_WEBSECURE_PORT, ServerRouting, Upstream, UpstreamScheme, www_alias,
};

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
/// The path of the end-to-end check of customer domains (decision n79,
/// review round 2): on a customer domain's HTTPS routers the edge sends
/// it to the control plane (the challenge route's upstreams), which
/// answers a proof only Kubeify's route can carry.
pub const ORIGIN_CHECK_PREFIX: &str = "/.well-known/kubeify-origin-check/";
/// Path of the managed registry's token endpoint (k3s nodes exchange their
/// cluster's node credential for short-lived pull tokens). Routed only on
/// the control-plane Traefik's `mesh` entrypoint.
pub const REGISTRY_TOKEN_PATH: &str = "/registry/token";
/// Shared HTTP→HTTPS redirect middleware.
pub const HTTPS_REDIRECT: &str = "kubeify-https-redirect";
/// The edge's plain-HTTP mesh entrypoint (decision n60).
pub const MESH_WEB: &str = "meshweb";
/// The edge's TLS mesh entrypoint (PROXY protocol from peers).
pub const MESH_WEBSECURE: &str = "meshsecure";
/// The edge's plain-HTTP Tailscale entrypoint (decision n94).
pub const TAIL_WEB: &str = "tailweb";
/// The edge's TLS Tailscale entrypoint (PROXY protocol from the host's
/// `tailscale serve`).
pub const TAIL_WEBSECURE: &str = "tailsecure";
/// TCP serversTransport of TLS passthrough to peers (PROXY v2, short dial
/// timeout so an unreachable owner fails fast instead of hanging).
pub const MESH_TCP_TRANSPORT: &str = "kubeify-mesh-tcp";
/// HTTP serversTransport of forwards to peers (short dial timeout: an
/// unreachable owner answers 502 at once).
pub const MESH_HTTP_TRANSPORT: &str = "kubeify-mesh-http";
/// How long an edge tries to reach a peer before giving up.
pub const MESH_DIAL_TIMEOUT: &str = "3s";
/// HTTP serversTransport of HTTPS backends that skip certificate checks.
pub const INSECURE_TRANSPORT: &str = "kubeify-upstream-insecure";
/// TCP router priorities: the control plane's names first, then exact
/// names, then wildcards (Traefik matches TCP routers before HTTP ones).
pub const TCP_PRIORITY_PANEL: u64 = 300;
/// See [`TCP_PRIORITY_PANEL`].
pub const TCP_PRIORITY_EXACT: u64 = 200;
/// See [`TCP_PRIORITY_PANEL`].
pub const TCP_PRIORITY_WILDCARD: u64 = 100;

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

/// Service name of a route key's port with backend options: plain HTTP
/// keeps [`service_name`]; HTTPS backends get their own service (`hs-`,
/// or `hk-` when certificates are not verified).
#[must_use]
pub fn upstream_service_name(key: &str, port: u16, up: Upstream) -> String {
    let base = service_name(key, port);
    match (up.scheme, up.insecure_skip_verify) {
        (UpstreamScheme::Http, _) => base,
        (UpstreamScheme::Https, false) => format!("hs-{}", &base[2..]),
        (UpstreamScheme::Https, true) => format!("hk-{}", &base[2..]),
    }
}

/// Name of a named middleware in the edge's file (and its mesh variant).
#[must_use]
pub fn named_middleware_name(key: &str, mesh: bool) -> String {
    let c = compact(key);
    if mesh {
        format!("m-{c}-mesh")
    } else {
        format!("m-{c}")
    }
}

/// `ipStrategy` reading the client from `X-Forwarded-For` behind a peer
/// edge (mesh entrypoint): the rightmost address that is not a mesh peer.
fn mesh_ip_strategy(trusted: &[String]) -> Value {
    json!({"excludedIPs": trusted})
}

/// Traefik options of a named middleware. `mesh`: the variant for routers
/// on `meshweb`, where the client address is in `X-Forwarded-For` (set by
/// the peer edge, trusted from the mesh only).
#[must_use]
pub fn render_named(cfg: &MiddlewareConfig, mesh: Option<&[String]>) -> Value {
    match cfg {
        MiddlewareConfig::ForwardAuth {
            address,
            auth_response_headers,
            auth_request_headers,
            ..
        } => {
            // Always: the `X-Forwarded-*` headers reaching a router were set
            // by this edge (public entrypoints drop the client's own) or by
            // a peer edge (`meshweb` trusts the mesh peers only). Without
            // it, a request relayed as HTTP over the mesh would reach the
            // service as `http` from the peer's address (decision n61).
            let mut fa = json!({"address": address, "trustForwardHeader": true});
            if !auth_response_headers.is_empty() {
                fa["authResponseHeaders"] = json!(auth_response_headers);
            }
            if !auth_request_headers.is_empty() {
                fa["authRequestHeaders"] = json!(auth_request_headers);
            }
            json!({"forwardAuth": fa})
        }
        MiddlewareConfig::BasicAuth { users } => {
            json!({"basicAuth": {"users": users, "removeHeader": true, "realm": "kubeify"}})
        }
        MiddlewareConfig::IpAllowList { source_range } => {
            let mut a = json!({"sourceRange": source_range});
            if let Some(t) = mesh {
                a["ipStrategy"] = mesh_ip_strategy(t);
            }
            json!({"ipAllowList": a})
        }
        MiddlewareConfig::Headers { request, response } => {
            let mut h = Map::new();
            if !request.is_empty() {
                h.insert("customRequestHeaders".into(), json!(request));
            }
            if !response.is_empty() {
                h.insert("customResponseHeaders".into(), json!(response));
            }
            json!({"headers": h})
        }
        MiddlewareConfig::RateLimit { average, burst } => {
            let mut rl = json!({"average": average, "burst": burst, "period": "1s"});
            if let Some(t) = mesh {
                rl["sourceCriterion"] = json!({"ipStrategy": mesh_ip_strategy(t)});
            }
            json!({"rateLimit": rl})
        }
        MiddlewareConfig::RedirectRegex {
            regex,
            replacement,
            permanent,
        } => json!({"redirectRegex": {"regex": regex, "replacement": replacement,
                                      "permanent": permanent}}),
    }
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
    route_rule(host, &[], path)
}

/// Rule of a route's own name plus its customer domains (decision n79:
/// Cloudflare connects with the route's name as SNI, so the certificate and
/// the TLS options are the route's, and Traefik's domain-fronting check
/// passes: every name of one router shares its TLS options) under `path`.
fn route_rule(host: &str, customers: &[String], path: &str) -> String {
    let hosts = if customers.is_empty() {
        host_rule(host)
    } else {
        let all: Vec<String> = std::iter::once(host_rule(host))
            .chain(customers.iter().map(|c| format!("Host(`{c}`)")))
            .collect();
        format!("({})", all.join(" || "))
    };
    if path == "/" {
        hosts
    } else {
        format!("{hosts} && PathPrefix(`{path}`)")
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

/// The middleware chains of one route, by where the client address comes
/// from.
#[derive(Debug, Default)]
struct Chains {
    /// Public and `meshsecure` entrypoints: the connection's address (or
    /// PROXY protocol's).
    direct: Vec<String>,
    /// `meshweb`: the client is in `X-Forwarded-For` (set by a peer edge).
    mesh: Vec<String>,
    /// Requests from Cloudflare's ranges (decision n77): the visitor is in
    /// `X-Forwarded-For`.
    cloudflare: Vec<String>,
}

/// The middleware chains of a route. `mesh`: the sources excluded when
/// reading the client from `X-Forwarded-For` on `meshweb` (the peers, plus
/// Cloudflare's ranges behind Cloudflare); `cf`: Cloudflare's ranges, for
/// the variant serving requests from Cloudflare.
///
/// Order: the domain's IP allowlist → rate limit → basic auth, then its
/// named middlewares in their order (decision n61; a forward-auth sees the
/// original path), then strip prefix → headers.
fn middlewares(
    r: &HttpRoute,
    named: &std::collections::BTreeMap<String, MiddlewareConfig>,
    mesh: Option<&[String]>,
    cf: Option<&[String]>,
    mw: &mut Map<String, Value>,
) -> Chains {
    let id = compact(&r.id);
    let mut c = Chains::default();
    // `v`, and the mesh / Cloudflare variants when they differ.
    let add = |mw: &mut Map<String, Value>,
               suffix: &str,
               v: Value,
               mv: Option<Value>,
               cv: Option<Value>,
               c: &mut Chains| {
        let name = format!("d-{id}-{suffix}");
        mw.insert(name.clone(), v);
        c.direct.push(name.clone());
        match mv {
            Some(m) if mesh.is_some() => {
                let mname = format!("{name}-mesh");
                mw.insert(mname.clone(), m);
                c.mesh.push(mname);
            }
            _ => c.mesh.push(name.clone()),
        }
        match cv {
            Some(v) if cf.is_some() => {
                let cname = format!("{name}-cf");
                mw.insert(cname.clone(), v);
                c.cloudflare.push(cname);
            }
            _ => c.cloudflare.push(name),
        }
    };
    if !r.ip_allowlist.is_empty() {
        let variant = |t: &[String]| json!({"ipAllowList": {"sourceRange": r.ip_allowlist, "ipStrategy": mesh_ip_strategy(t)}});
        add(
            mw,
            "allow",
            json!({"ipAllowList": {"sourceRange": r.ip_allowlist}}),
            mesh.map(variant),
            cf.map(variant),
            &mut c,
        );
    }
    if let Some(rl) = r.rate_limit {
        let variant = |t: &[String]| {
            json!({"rateLimit": {"average": rl.average, "burst": rl.burst, "period": "1s",
                                 "sourceCriterion": {"ipStrategy": mesh_ip_strategy(t)}}})
        };
        add(
            mw,
            "rl",
            json!({"rateLimit": {"average": rl.average, "burst": rl.burst, "period": "1s"}}),
            mesh.map(variant),
            cf.map(variant),
            &mut c,
        );
    }
    if !r.basic_auth.is_empty() {
        add(
            mw,
            "auth",
            json!({"basicAuth": {"users": r.basic_auth, "removeHeader": true,
                                 "realm": r.hostname}}),
            None,
            None,
            &mut c,
        );
    }
    for key in &r.middlewares {
        let Some(cfg) = named.get(key) else { continue };
        let name = named_middleware_name(key, false);
        mw.insert(name.clone(), render_named(cfg, None));
        c.direct.push(name.clone());
        match mesh {
            Some(t) if cfg.uses_client_ip() => {
                let mname = named_middleware_name(key, true);
                mw.insert(mname.clone(), render_named(cfg, Some(t)));
                c.mesh.push(mname);
            }
            _ => c.mesh.push(name.clone()),
        }
        match cf {
            Some(t) if cfg.uses_client_ip() => {
                let cname = named_cloudflare_middleware_name(key);
                mw.insert(cname.clone(), render_named(cfg, Some(t)));
                c.cloudflare.push(cname);
            }
            _ => c.cloudflare.push(name),
        }
    }
    if r.strip_prefix && r.path_prefix != "/" {
        add(
            mw,
            "strip",
            json!({"stripPrefix": {"prefixes": [r.path_prefix]}}),
            None,
            None,
            &mut c,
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
        add(mw, "hdr", json!({"headers": h}), None, None, &mut c);
    }
    c
}

/// Middleware removing, from requests that do not come from Cloudflare,
/// the headers in which Cloudflare names the visitor (decision n77): an app
/// behind Cloudflare may then trust `CF-Connecting-IP`.
pub const STRIP_CDN_HEADERS: &str = "kubeify-strip-cdn-headers";
/// Middleware removing, from requests that come from Cloudflare, the
/// forwarded headers a visitor could have passed through Cloudflare (the
/// edge trusts Cloudflare's `X-Forwarded-For` and `X-Forwarded-Proto`,
/// which Cloudflare sets itself; a forward-auth would believe a forged
/// `X-Forwarded-Host` or `X-Forwarded-Uri`).
pub const CLOUDFLARE_SANITIZE: &str = "kubeify-cloudflare-sanitize";
/// Headers [`STRIP_CDN_HEADERS`] removes.
pub const CDN_CLIENT_HEADERS: &[&str] = &[
    "Cf-Connecting-Ip",
    "Cf-Connecting-Ipv6",
    "Cf-Pseudo-Ipv4",
    "True-Client-Ip",
];
/// Headers [`CLOUDFLARE_SANITIZE`] removes.
pub const UNTRUSTED_FORWARDED_HEADERS: &[&str] = &[
    "X-Forwarded-Host",
    "X-Forwarded-Port",
    "X-Forwarded-Server",
    "X-Forwarded-Uri",
    "X-Forwarded-Method",
    "X-Forwarded-Prefix",
    "X-Forwarded-Tls-Client-Cert",
    "X-Forwarded-Tls-Client-Cert-Info",
];

/// A headers middleware removing `names` from requests.
fn remove_request_headers(names: &[&str]) -> Value {
    let h: Map<String, Value> = names.iter().map(|n| ((*n).to_owned(), json!(""))).collect();
    json!({"headers": {"customRequestHeaders": h}})
}

/// Name of the variant of a named middleware for requests from Cloudflare.
#[must_use]
pub fn named_cloudflare_middleware_name(key: &str) -> String {
    format!("m-{}-cf", compact(key))
}

/// `base` with more conditions (`(base) && a && b`); `base` alone without
/// any.
fn and_rule(base: &str, extra: &[String]) -> String {
    if extra.is_empty() {
        return base.to_owned();
    }
    format!("({base}) && {}", extra.join(" && "))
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
    // Behind Cloudflare (decision n77): requests from its ranges get their
    // own router variants; everyone else's lose the CDN's client headers.
    let cf = spec
        .cloudflare
        .as_ref()
        .map(|c| c.ranges.as_slice())
        .filter(|r| !r.is_empty());
    let cf_match = cf.and_then(client_ip_matcher);
    let cf = cf.filter(|_| cf_match.is_some());
    if cf.is_some() {
        mw.insert(
            STRIP_CDN_HEADERS.into(),
            remove_request_headers(CDN_CLIENT_HEADERS),
        );
        mw.insert(
            CLOUDFLARE_SANITIZE.into(),
            remove_request_headers(UNTRUSTED_FORWARDED_HEADERS),
        );
    }
    // On `meshweb` the client is the right-most `X-Forwarded-For` entry
    // that is neither a peer edge nor (behind Cloudflare) Cloudflare.
    let mesh_excluded: Option<Vec<String>> = spec.mesh.as_ref().map(|m| {
        let mut v = m.trusted.clone();
        v.extend(cf.unwrap_or_default().iter().cloned());
        v
    });
    let mesh = mesh_excluded.as_deref();
    // Local routers listen on the public entrypoints and, with a mesh
    // address, on the mesh ones (what peers forward); forwarding routers
    // only ever on the public ones (no loops, decision n60).
    let tail = spec.tailscale.is_some();
    let mut tls_eps: Vec<&str> = if mesh.is_some() {
        vec!["websecure", MESH_WEBSECURE]
    } else {
        vec!["websecure"]
    };
    // The tailnet address's ports lead to the Tailscale entrypoints: what
    // is public answers there too (decision n94).
    let mut web_eps: Vec<&str> = vec!["web"];
    if tail {
        tls_eps.push(TAIL_WEBSECURE);
        web_eps.push(TAIL_WEB);
    }
    let acme_urls: Vec<String> = match &spec.acme {
        AcmeTarget::None => Vec::new(),
        AcmeTarget::Local => local_acme.map(str::to_owned).into_iter().collect(),
        AcmeTarget::Mesh { urls } => urls.clone(),
    };
    // The end-to-end check of customer domains (n79): their HTTPS routers'
    // names (so the same TLS options) under the check's path, to the
    // challenge route's upstreams, before anything of the app's.
    let origin_check = |hostname: &str, customers: &[String]| {
        json!({"entryPoints": tls_eps,
               "rule": format!("{} && PathPrefix(`{ORIGIN_CHECK_PREFIX}`)",
                               route_rule(hostname, customers, "/")),
               "priority": PRIORITY_ACME, "middlewares": ["kubeify-acme-rl"],
               "service": "kubeify-acme", "tls": {}})
    };
    let mut insecure = false;
    for r in &spec.routes {
        let id = compact(&r.id);
        let chains = middlewares(r, &spec.middlewares, mesh, cf, &mut mw);
        let svc = upstream_service_name(&r.key, r.target_port, r.upstream);
        insecure |= r.upstream.insecure_skip_verify;
        let plain = route_rule(&r.hostname, &r.customer_hosts, &r.path_prefix);
        let prio = priority(&r.hostname, &r.path_prefix);
        if !r.customer_hosts.is_empty() && !acme_urls.is_empty() {
            routers.insert(
                format!("d-{id}-origin-check"),
                origin_check(&r.hostname, &r.customer_hosts),
            );
        }
        // Allowlisted: this server's own containers never pass.
        let guard = internal_match
            .as_deref()
            .filter(|_| !r.ip_allowlist.is_empty());
        let mut direct_conds: Vec<String> = guard.iter().map(|m| format!("!{m}")).collect();
        let mut direct_chain = chains.direct.clone();
        if let Some(m) = &cf_match {
            direct_conds.push(format!("!{m}"));
            direct_chain.insert(0, STRIP_CDN_HEADERS.to_owned());
        }
        let rl = and_rule(&plain, &direct_conds);
        // Requests from Cloudflare (disjoint from the guard's sources:
        // Cloudflare's ranges are global addresses only).
        let cf_router = cf_match.as_ref().map(|m| {
            let mut chain = vec![CLOUDFLARE_SANITIZE.to_owned()];
            chain.extend(chains.cloudflare.iter().cloned());
            (format!("({plain}) && {m}"), chain)
        });
        if let Some(m) = guard {
            mw.insert(
                DENY_ALL.into(),
                json!({"ipAllowList": {"sourceRange": ["255.255.255.255/32"]}}),
            );
            let deny = format!("({plain}) && {m}");
            routers.insert(
                format!("d-{id}-tls-local"),
                json!({"entryPoints": tls_eps, "rule": deny, "priority": prio,
                       "middlewares": [DENY_ALL], "service": "noop@internal", "tls": {}}),
            );
            if !r.https_redirect {
                routers.insert(
                    format!("d-{id}-web-local"),
                    json!({"entryPoints": web_eps, "rule": deny, "priority": prio,
                           "middlewares": [DENY_ALL], "service": "noop@internal"}),
                );
            }
        }
        routers.insert(
            format!("d-{id}-tls"),
            json!({"entryPoints": tls_eps, "rule": rl, "priority": prio,
                   "middlewares": direct_chain, "service": svc, "tls": {}}),
        );
        if let Some((crule, cchain)) = &cf_router {
            routers.insert(
                format!("d-{id}-tls-cf"),
                json!({"entryPoints": tls_eps, "rule": crule, "priority": prio,
                       "middlewares": cchain, "service": svc, "tls": {}}),
            );
        }
        let web = if r.https_redirect {
            json!({"entryPoints": web_eps, "rule": plain, "priority": prio,
                   "middlewares": [HTTPS_REDIRECT], "service": "noop@internal"})
        } else {
            if let Some((crule, cchain)) = &cf_router {
                routers.insert(
                    format!("d-{id}-web-cf"),
                    json!({"entryPoints": web_eps, "rule": crule, "priority": prio,
                           "middlewares": cchain, "service": svc}),
                );
            }
            json!({"entryPoints": web_eps, "rule": rl, "priority": prio,
                   "middlewares": direct_chain, "service": svc})
        };
        routers.insert(format!("d-{id}-web"), web);
        if mesh.is_some() {
            // What a peer edge forwards as HTTP: its port 80 traffic (the
            // peer answered the HTTPS redirect itself) or HTTPS it
            // terminated for a host split across servers. Never redirects.
            // The peer already removed what the client may not send.
            routers.insert(
                format!("d-{id}-mesh"),
                json!({"entryPoints": [MESH_WEB], "rule": plain, "priority": prio,
                       "middlewares": chains.mesh, "service": svc}),
            );
        }
        if let Some(alias) = www_alias(&r.hostname, r.www_redirect) {
            let arule = rule(&alias, &r.path_prefix);
            let aprio = priority(&alias, &r.path_prefix);
            mw.insert(format!("d-{id}-www"), redirect_to(&r.hostname, true));
            mw.insert(
                format!("d-{id}-www-web"),
                redirect_to(&r.hostname, r.https_redirect),
            );
            let mut alias_eps = web_eps.clone();
            if mesh.is_some() {
                alias_eps.insert(1, MESH_WEB);
            }
            routers.insert(
                format!("d-{id}-alias-tls"),
                json!({"entryPoints": tls_eps, "rule": arule, "priority": aprio,
                       "middlewares": [format!("d-{id}-www")], "service": "noop@internal",
                       "tls": {}}),
            );
            routers.insert(
                format!("d-{id}-alias-web"),
                json!({"entryPoints": alias_eps, "rule": arule, "priority": aprio,
                       "middlewares": [format!("d-{id}-www-web")], "service": "noop@internal"}),
            );
        }
    }
    if let Some(t) = &spec.tailscale {
        insecure |= tailscale_routers(
            t,
            &spec.middlewares,
            internal_match.as_deref(),
            &mut routers,
            &mut mw,
        );
    }
    if !acme_urls.is_empty() {
        mw.insert(
            "kubeify-acme-rl".into(),
            json!({"rateLimit": {"average": 50, "burst": 100, "period": "1s"}}),
        );
        routers.insert(
            ACME_ROUTER.into(),
            json!({"entryPoints": web_eps, "rule": format!("PathPrefix(`{ACME_PREFIX}`)"),
                   "priority": PRIORITY_ACME, "middlewares": ["kubeify-acme-rl"],
                   "service": "kubeify-acme"}),
        );
        let servers: Vec<Value> = acme_urls.iter().map(|u| json!({"url": u})).collect();
        services.insert(
            "kubeify-acme".into(),
            json!({"loadBalancer": {"passHostHeader": true, "servers": servers}}),
        );
        // A customer domain this edge relays (TLS ends here): the check
        // is answered here too (this edge routes the name for Kubeify).
        if mesh.is_some() {
            for h in spec
                .forwarding
                .relay
                .iter()
                .filter(|h| !h.customer_hosts.is_empty())
            {
                routers.insert(
                    format!("f-{}-origin-check", tag(&[&h.hostname, &h.path_prefix])),
                    origin_check(&h.hostname, &h.customer_hosts),
                );
            }
        }
    }
    let mut panel_names: Vec<&str> = Vec::new();
    if let Some(cp) = spec.control_plane.as_ref() {
        panel_names.extend(cp.panel_domain.as_deref());
        panel_names.extend(cp.panel_pending.as_deref());
    }
    if let Some(p) = spec.forwarding.panel.as_ref() {
        panel_names.extend(p.names.iter().map(String::as_str));
    }
    panel_names.sort_unstable();
    panel_names.dedup();
    for (i, panel) in panel_names.iter().enumerate() {
        // The historical names first (control-plane hosts' edges).
        let name = match (spec.control_plane.as_ref(), i) {
            (Some(cp), _) if cp.panel_domain.as_deref() == Some(*panel) => {
                "kubeify-panel-web".to_owned()
            }
            (Some(cp), _) if cp.panel_pending.as_deref() == Some(*panel) => {
                "kubeify-panel-next-web".to_owned()
            }
            _ => format!("kubeify-panel-fwd-{}-web", compact(panel)),
        };
        routers.insert(
            name,
            json!({"entryPoints": web_eps, "rule": host_rule(panel),
                   "priority": PRIORITY_PANEL,
                   "middlewares": [HTTPS_REDIRECT], "service": "noop@internal"}),
        );
    }
    let mut tcp = Map::new();
    if mesh.is_some() {
        forwarding_routers(
            spec,
            internal_match.as_deref(),
            cf_match.as_deref(),
            &mut routers,
            &mut services,
            &mut tcp,
        );
    }
    // Authenticated Origin Pulls (decision n78): names Cloudflare proxies
    // accept only Cloudflare's client certificate.
    let tls_options = client_auth_options(spec, &mut routers);
    let mut http = Map::new();
    http.insert("routers".into(), Value::Object(routers));
    http.insert("middlewares".into(), Value::Object(mw));
    if !services.is_empty() {
        http.insert("services".into(), Value::Object(services));
    }
    let mut transports = Map::new();
    if insecure {
        transports.insert(
            INSECURE_TRANSPORT.into(),
            json!({"insecureSkipVerify": true}),
        );
    }
    if http
        .get("services")
        .is_some_and(|s| s.to_string().contains(MESH_HTTP_TRANSPORT))
    {
        transports.insert(
            MESH_HTTP_TRANSPORT.into(),
            json!({"forwardingTimeouts": {"dialTimeout": MESH_DIAL_TIMEOUT}}),
        );
    }
    if !transports.is_empty() {
        http.insert("serversTransports".into(), Value::Object(transports));
    }
    let mut out = json!({ "http": http });
    if !tcp.is_empty() {
        out["tcp"] = Value::Object(tcp);
    }
    if !tls_options.is_empty() {
        out["tls"] = json!({ "options": Value::Object(tls_options) });
    }
    out
}

/// The routers of the Tailscale-only routes (decision n94): on
/// [`TAIL_WEB`] and [`TAIL_WEBSECURE`] only, for clients with a tailnet
/// address that are not this server's own containers. Everyone else falls
/// through to the page of unknown names. Without a usable client range no
/// router is rendered. Returns whether a backend skips certificate checks.
fn tailscale_routers(
    t: &super::model::TailscaleIngress,
    named: &std::collections::BTreeMap<String, MiddlewareConfig>,
    internal: Option<&str>,
    routers: &mut Map<String, Value>,
    mw: &mut Map<String, Value>,
) -> bool {
    let Some(clients) = client_ip_matcher(&t.clients) else {
        return false;
    };
    let mut conds = vec![clients];
    conds.extend(internal.map(|m| format!("!{m}")));
    let mut insecure = false;
    for r in &t.routes {
        let id = compact(&r.id);
        let chain = middlewares(r, named, None, None, mw).direct;
        let svc = upstream_service_name(&r.key, r.target_port, r.upstream);
        insecure |= r.upstream.insecure_skip_verify;
        let only = and_rule(&rule(&r.hostname, &r.path_prefix), &conds);
        let prio = priority(&r.hostname, &r.path_prefix);
        routers.insert(
            format!("t-{id}-tls"),
            json!({"entryPoints": [TAIL_WEBSECURE], "rule": only, "priority": prio,
                   "middlewares": chain, "service": svc, "tls": {}}),
        );
        let web = if r.https_redirect {
            json!({"entryPoints": [TAIL_WEB], "rule": only, "priority": prio,
                   "middlewares": [HTTPS_REDIRECT], "service": "noop@internal"})
        } else {
            json!({"entryPoints": [TAIL_WEB], "rule": only, "priority": prio,
                   "middlewares": chain, "service": svc})
        };
        routers.insert(format!("t-{id}-web"), web);
        if let Some(alias) = www_alias(&r.hostname, r.www_redirect) {
            let arule = and_rule(&rule(&alias, &r.path_prefix), &conds);
            let aprio = priority(&alias, &r.path_prefix);
            mw.insert(format!("d-{id}-www"), redirect_to(&r.hostname, true));
            mw.insert(
                format!("d-{id}-www-web"),
                redirect_to(&r.hostname, r.https_redirect),
            );
            routers.insert(
                format!("t-{id}-alias-tls"),
                json!({"entryPoints": [TAIL_WEBSECURE], "rule": arule, "priority": aprio,
                       "middlewares": [format!("d-{id}-www")], "service": "noop@internal",
                       "tls": {}}),
            );
            routers.insert(
                format!("t-{id}-alias-web"),
                json!({"entryPoints": [TAIL_WEB], "rule": arule, "priority": aprio,
                       "middlewares": [format!("d-{id}-www-web")], "service": "noop@internal"}),
            );
        }
    }
    insecure
}

/// TLS options of the names whose requests must carry Cloudflare's client
/// certificate (Authenticated Origin Pulls, decision n78).
pub const CLOUDFLARE_CLIENT_AUTH: &str = "kubeify-cloudflare-aop";

/// The exact host names a router rule matches (`Host(`…`)`; wildcard
/// `HostRegexp` rules name none).
fn rule_hosts(rule: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = rule;
    while let Some(i) = rest.find("Host(`") {
        let after = &rest[i + "Host(`".len()..];
        let Some(end) = after.find("`)") else { break };
        // `HostSNI(` / `HostRegexp(` never match `Host(` + backtick.
        out.push(&after[..end]);
        rest = &after[end..];
    }
    out
}

/// TLS options requiring a client certificate signed by `ca`.
fn client_auth_option(ca: &str) -> Value {
    json!({
        "minVersion": "VersionTLS12",
        "sniStrict": false,
        "clientAuth": {
            "caFiles": [ca],
            "clientAuthType": "RequireAndVerifyClientCert",
        },
    })
}

/// Points every TLS-terminating router whose host names all need a
/// Cloudflare client certificate at the TLS options of their CA:
/// [`CLOUDFLARE_CLIENT_AUTH`] for Cloudflare's shared one (`client_auth`),
/// `kubeify-cloudflare-aop-<tag>` per group of `client_auth_groups`
/// (Kubeify's own CA), and returns those options (empty: nothing to
/// require). Traefik picks TLS options by SNI, so every router of such a
/// name (direct, `-cf`, `-local`, mesh, relay, alias) carries them; a
/// router that mixes names of different lists, or such a name with
/// others, keeps the default options (Traefik then serves those names
/// without the requirement rather than refusing the others).
fn client_auth_options(
    spec: &ServerRouting,
    routers: &mut Map<String, Value>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(cf) = spec.cloudflare.as_ref() else {
        return out;
    };
    let mut lists: Vec<(String, &str, &[String])> = Vec::new();
    if let Some(ca) = cf.origin_pull_ca.as_deref()
        && !cf.client_auth.is_empty()
    {
        lists.push((CLOUDFLARE_CLIENT_AUTH.to_owned(), ca, &cf.client_auth));
    }
    for g in &cf.client_auth_groups {
        lists.push((
            format!("{CLOUDFLARE_CLIENT_AUTH}-{}", tag(&[&g.ca])),
            &g.ca,
            &g.hosts,
        ));
    }
    for (name, ca, hosts) in &lists {
        if client_auth_routers(routers, name, hosts).is_some() {
            out.insert(name.clone(), client_auth_option(ca));
        }
    }
    out
}

/// Points the TLS-terminating routers whose host names are all in `list`
/// at the TLS options `name`; `Some` when one was.
fn client_auth_routers(
    routers: &mut Map<String, Value>,
    name: &str,
    list: &[String],
) -> Option<()> {
    let mut used = false;
    for r in routers.values_mut() {
        let Some(tls) = r.get("tls").and_then(Value::as_object) else {
            continue;
        };
        if tls
            .get("passthrough")
            .is_some_and(|p| p == &Value::Bool(true))
        {
            continue;
        }
        let hosts = rule_hosts(r["rule"].as_str().unwrap_or_default());
        if !hosts.is_empty() && hosts.iter().all(|h| list.iter().any(|c| c == h)) {
            r["tls"] = json!({ "options": name });
            used = true;
        }
    }
    used.then_some(())
}

/// `host` with brackets for IPv6.
fn host_port(ip: std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(a) => format!("{a}:{port}"),
        std::net::IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

/// HTTP service of a peer's `meshweb` entrypoint.
pub fn peer_web_service(key: &str) -> String {
    format!("kubeify-peer-{}-web", compact(key))
}

/// TCP service of a peer's `meshsecure` entrypoint.
pub fn peer_tls_service(key: &str) -> String {
    format!("kubeify-peer-{}-tls", compact(key))
}

/// Short stable tag of a forwarded name (router names).
fn tag(parts: &[&str]) -> String {
    let digest = sha2::Sha256::digest(parts.join("\n").as_bytes());
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// The routers and services of [`Forwarding`] (decision n60): TCP
/// passthrough of other edges' TLS names, port 80 forwards, relays of a
/// split host's paths, and the control plane's names.
fn forwarding_routers(
    spec: &ServerRouting,
    internal: Option<&str>,
    cf: Option<&str>,
    routers: &mut Map<String, Value>,
    services: &mut Map<String, Value>,
    tcp: &mut Map<String, Value>,
) {
    let f: &Forwarding = &spec.forwarding;
    // Also for people using the tailnet address (decision n94).
    let (mut tcp_eps, mut web_eps) = (vec!["websecure"], vec!["web"]);
    let mut relay_eps = vec!["websecure", MESH_WEBSECURE];
    if spec.tailscale.is_some() {
        tcp_eps.push(TAIL_WEBSECURE);
        web_eps.push(TAIL_WEB);
        relay_eps.push(TAIL_WEBSECURE);
    }
    let addr = |key: &str| f.peers.iter().find(|p| p.key == key).map(|p| p.address);
    let mut tcp_routers = Map::new();
    let mut tcp_services = Map::new();
    let need_tcp = |key: &str, tcp_services: &mut Map<String, Value>| {
        let ip = addr(key)?;
        let name = peer_tls_service(key);
        tcp_services.insert(
            name.clone(),
            json!({"loadBalancer": {"serversTransport": MESH_TCP_TRANSPORT,
                   "servers": [{"address": host_port(ip, MESH_WEBSECURE_PORT)}]}}),
        );
        Some(name)
    };
    let need_web = |key: &str, services: &mut Map<String, Value>| {
        let ip = addr(key)?;
        let name = peer_web_service(key);
        services.insert(
            name.clone(),
            json!({"loadBalancer": {"passHostHeader": true, "serversTransport": MESH_HTTP_TRANSPORT,
                   "servers": [{"url": format!("http://{}", host_port(ip, MESH_WEB_PORT))}]}}),
        );
        Some(name)
    };
    // Names this edge terminates itself: a wildcard forward must not
    // swallow them (TCP routers are matched before HTTP routers).
    let forwarded: std::collections::BTreeSet<&str> =
        f.tls.iter().map(|t| t.hostname.as_str()).collect();
    let mut local: Vec<String> = spec
        .all_routes()
        .flat_map(HttpRoute::tls_names)
        .filter(|n| !forwarded.contains(n.as_str()))
        .collect();
    if let Some(cp) = &spec.control_plane {
        local.extend(cp.panel_domain.iter().cloned());
        local.extend(cp.panel_pending.iter().cloned());
        local.extend(cp.keep_sni.iter().cloned());
    }
    if let Some(p) = &f.panel {
        local.extend(p.names.iter().cloned());
    }
    local.sort();
    local.dedup();
    let guard = |restricted: bool| internal.filter(|_| restricted);
    for t in &f.tls {
        let Some(svc) = need_tcp(&t.peer, &mut tcp_services) else {
            continue;
        };
        let (mut r, prio) = match t.hostname.strip_prefix("*.") {
            Some(base) => {
                let mut r = format!("HostSNIRegexp(`^[a-z0-9-]+\\.{}$`)", escape_regex(base));
                for n in local.iter().filter(|n| one_label_under(n, base)) {
                    r.push_str(&format!(" && !HostSNI(`{n}`)"));
                }
                (r, TCP_PRIORITY_WILDCARD)
            }
            None => (format!("HostSNI(`{}`)", t.hostname), TCP_PRIORITY_EXACT),
        };
        if let Some(m) = guard(t.restricted) {
            r = format!("({r}) && !{m}");
        }
        tcp_routers.insert(
            format!("x-{}", tag(&[&t.hostname])),
            json!({"entryPoints": tcp_eps, "rule": r, "priority": prio,
                   "service": svc, "tls": {"passthrough": true}}),
        );
    }
    // Behind Cloudflare (n77): requests from Cloudflare lose the forwarded
    // headers a visitor may have passed through it, everyone else's the
    // CDN's client headers, before they cross the mesh (the owner's
    // `meshweb` trusts what a peer sends).
    let fwd_rule = |h: &HttpForward| {
        let plain = route_rule(&h.hostname, &h.customer_hosts, &h.path_prefix);
        let mut conds: Vec<String> = guard(h.restricted)
            .into_iter()
            .map(|m| format!("!{m}"))
            .collect();
        if let Some(m) = cf {
            conds.push(format!("!{m}"));
        }
        and_rule(&plain, &conds)
    };
    let direct_mw: Vec<&str> = cf.map(|_| STRIP_CDN_HEADERS).into_iter().collect();
    let cf_rule = |h: &HttpForward| {
        cf.map(|m| {
            format!(
                "({}) && {m}",
                route_rule(&h.hostname, &h.customer_hosts, &h.path_prefix)
            )
        })
    };
    for h in &f.http {
        let prio = priority(&h.hostname, &h.path_prefix);
        let name = format!("f-{}-web", tag(&[&h.hostname, &h.path_prefix]));
        if h.https_redirect {
            routers.insert(
                name,
                json!({"entryPoints": web_eps,
                       "rule": route_rule(&h.hostname, &h.customer_hosts, &h.path_prefix),
                       "priority": prio, "middlewares": [HTTPS_REDIRECT],
                       "service": "noop@internal"}),
            );
            continue;
        }
        let Some(svc) = need_web(&h.peer, services) else {
            continue;
        };
        if let Some(crule) = cf_rule(h) {
            routers.insert(
                format!("{name}-cf"),
                json!({"entryPoints": web_eps, "rule": crule, "priority": prio,
                       "middlewares": [CLOUDFLARE_SANITIZE], "service": svc}),
            );
        }
        let mut r = json!({"entryPoints": web_eps, "rule": fwd_rule(h), "priority": prio,
                           "service": svc});
        if !direct_mw.is_empty() {
            r["middlewares"] = json!(direct_mw);
        }
        routers.insert(name, r);
    }
    for h in &f.relay {
        let Some(svc) = need_web(&h.peer, services) else {
            continue;
        };
        let name = format!("f-{}-relay", tag(&[&h.hostname, &h.path_prefix]));
        let prio = priority(&h.hostname, &h.path_prefix);
        if let Some(crule) = cf_rule(h) {
            routers.insert(
                format!("{name}-cf"),
                json!({"entryPoints": relay_eps, "rule": crule,
                       "priority": prio, "middlewares": [CLOUDFLARE_SANITIZE],
                       "service": svc, "tls": {}}),
            );
        }
        let mut r = json!({"entryPoints": relay_eps, "rule": fwd_rule(h),
                           "priority": prio, "service": svc, "tls": {}});
        if !direct_mw.is_empty() {
            r["middlewares"] = json!(direct_mw);
        }
        routers.insert(name, r);
    }
    if let Some(p) = &f.panel {
        let servers: Vec<Value> = p
            .peers
            .iter()
            .filter_map(|k| addr(k))
            .map(|ip| json!({"address": host_port(ip, MESH_WEBSECURE_PORT)}))
            .collect();
        if !p.names.is_empty() && !servers.is_empty() {
            let r = p
                .names
                .iter()
                .map(|n| format!("HostSNI(`{n}`)"))
                .collect::<Vec<_>>()
                .join(" || ");
            tcp_routers.insert(
                PANEL_FORWARD.into(),
                json!({"entryPoints": tcp_eps, "rule": r, "priority": TCP_PRIORITY_PANEL,
                       "service": PANEL_FORWARD, "tls": {"passthrough": true}}),
            );
            tcp_services.insert(
                PANEL_FORWARD.into(),
                json!({"loadBalancer": {"serversTransport": MESH_TCP_TRANSPORT, "servers": servers}}),
            );
        }
    }
    if !tcp_routers.is_empty() {
        tcp.insert("routers".into(), Value::Object(tcp_routers));
        tcp.insert("services".into(), Value::Object(tcp_services));
        tcp.insert(
            "serversTransports".into(),
            json!({MESH_TCP_TRANSPORT: {"proxyProtocol": {"version": 2},
                                        "dialTimeout": MESH_DIAL_TIMEOUT}}),
        );
    }
}

/// Router and service of the control plane's names forwarded from an edge
/// that is not on a control-plane host.
pub const PANEL_FORWARD: &str = "kubeify-panel-forward";

/// Whether `name` is one label under `base`.
fn one_label_under(name: &str, base: &str) -> bool {
    name.strip_suffix(base)
        .and_then(|p| p.strip_suffix('.'))
        .is_some_and(|l| !l.is_empty() && !l.contains('.') && l != "*")
}

/// HTTP services of one route key: every container port the routing needs,
/// load-balanced over `backends` (container names). Empty backends give an
/// empty server list (Traefik answers 503 until replicas run).
#[must_use]
pub fn http_services(
    key: &str,
    ports: &[(u16, Upstream)],
    backends: &[String],
) -> Map<String, Value> {
    let mut out = Map::new();
    for (p, up) in ports {
        let scheme = up.scheme.as_str();
        let servers: Vec<Value> = backends
            .iter()
            .map(|b| json!({"url": format!("{scheme}://{b}:{p}")}))
            .collect();
        let mut lb = json!({"passHostHeader": true, "servers": servers});
        if up.insecure_skip_verify && up.scheme == UpstreamScheme::Https {
            // Defined in the routing file (one shared transport).
            lb["serversTransport"] = json!(INSECURE_TRANSPORT);
        }
        out.insert(
            upstream_service_name(key, *p, *up),
            json!({ "loadBalancer": lb }),
        );
    }
    out
}

/// The backend URLs of [`http_services`] (the agent's confirmation).
#[must_use]
pub fn backend_url(backend: &str, port: u16, up: Upstream) -> String {
    format!("{}://{backend}:{port}", up.scheme.as_str())
}

/// Router and service of the control-plane names on an edge that owns 443.
pub const EDGE_CP_PASSTHROUGH: &str = "kubeify-control-plane-tls";
/// Router of the agents' SNI names (`*.kubeify.internal`) on an edge's
/// Tailscale entrypoint (decision n94).
pub const EDGE_CP_AGENTS: &str = "kubeify-control-plane-agents";

/// TCP section of an edge on a control-plane host whose installer Traefik
/// does not publish `websecure` (`--join-port 0` or another join port), so
/// the edge publishes 443 itself: the control plane's TLS names (panel
/// domain, pending panel domain, the public base URL's host) are passed
/// through, still encrypted, to the installer Traefik's `websecure`
/// entrypoint `upstream` on the stack network, which holds their routers
/// and certificates. `proxy`: send PROXY protocol v2 so the installer
/// Traefik (which trusts it from the stack's edge network) sees the client
/// address. `agents`: the entrypoints that also pass the agents' own names
/// (`*.kubeify.internal`: join, control, relay) through, for a host whose
/// installer Traefik answers them on 443: on the tailnet address,
/// `tailscale serve` sends that port to the edge instead (decision n94).
/// `None` when there is nothing to pass through.
#[must_use]
pub fn edge_control_plane_passthrough(
    cp: &ControlPlaneRouting,
    upstream: &str,
    proxy: bool,
    entrypoints: &[&str],
    agents: &[&str],
) -> Option<Value> {
    let mut names: Vec<&String> = cp
        .panel_domain
        .iter()
        .chain(cp.panel_pending.iter())
        .chain(cp.keep_sni.iter())
        .collect();
    names.sort();
    names.dedup();
    let mut routers = Map::new();
    let mut add = |name: &str, eps: &[&str], rule: String| {
        routers.insert(
            name.to_owned(),
            json!({"entryPoints": eps, "rule": rule, "priority": TCP_PRIORITY_PANEL,
                   "service": EDGE_CP_PASSTHROUGH, "tls": {"passthrough": true}}),
        );
    };
    if !names.is_empty() && !entrypoints.is_empty() {
        let rule = names
            .iter()
            .map(|n| format!("HostSNI(`{n}`)"))
            .collect::<Vec<_>>()
            .join(" || ");
        add(EDGE_CP_PASSTHROUGH, entrypoints, rule);
    }
    if !agents.is_empty() {
        add(
            EDGE_CP_AGENTS,
            agents,
            "HostSNIRegexp(`^.+\\.kubeify\\.internal$`)".to_owned(),
        );
    }
    if routers.is_empty() {
        return None;
    }
    let mut lb = json!({"servers": [{"address": upstream}]});
    let mut tcp = json!({ "routers": routers });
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
    // The end-to-end check of customer domains (n79) from other servers'
    // edges over the mesh, like the challenges.
    routers.insert(
        "kubeify-origin-check-mesh".into(),
        json!({"entryPoints": ["mesh"], "rule": format!("PathPrefix(`{ORIGIN_CHECK_PREFIX}`)"),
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

/// Where the agent's "no site here" responder listens, inside the network
/// namespace of the Traefik that routes to it (the edge, the installer's
/// Traefik): container loopback, reachable by nothing else (decision n65).
pub const NOT_FOUND_ADDR: &str = "127.0.0.1:9181";
/// Dynamic file of the catch-all (in the edge and the installer's Traefik).
pub const NOT_FOUND_FILE: &str = "kubeify-not-found.yml";
/// Router, service and middleware names of the catch-all.
pub const NOT_FOUND: &str = "kubeify-not-found";
/// The catch-all's priority: the lowest explicit one (Traefik treats 0 as
/// "unset" and falls back to the rule's length), so every other router
/// outranks it.
pub const PRIORITY_NOT_FOUND: u64 = 1;
/// Rule of the catch-all: every request whose host is a name. Literal
/// addresses (an IPv4 address, or anything with a colon, which only IPv6
/// addresses have once Traefik removed the port) keep Traefik's own 404,
/// so a server visited by its address answers as before.
pub const NOT_FOUND_RULE: &str = "PathPrefix(`/`) && !HostRegexp(`^[0-9.]+$|:`)";

/// The catch-all of an edge (decision n65): unknown host names on `web`
/// and `websecure` (and, with `mesh`, `meshweb`/`meshsecure`, where a peer
/// may still forward a name this server stopped serving, and with `tail`
/// the Tailscale entrypoints, n94) go to the agent's
/// responder at `upstream` (`127.0.0.1:9181` in production), which answers
/// 404 with a small page. Lowest priority, so it never shadows a route,
/// the ACME challenge route, a redirect or a forward; TCP routers (TLS
/// passthrough of other servers' names, the control plane's names) are
/// matched before any HTTP router anyway. HTTPS for a name without a
/// certificate here is served with Traefik's default certificate.
#[must_use]
pub fn not_found_routing(upstream: &str, mesh: bool, tail: bool) -> Value {
    let (mut web, mut tls): (Vec<&str>, Vec<&str>) = if mesh {
        (vec!["web", MESH_WEB], vec!["websecure", MESH_WEBSECURE])
    } else {
        (vec!["web"], vec!["websecure"])
    };
    if tail {
        web.push(TAIL_WEB);
        tls.push(TAIL_WEBSECURE);
    }
    json!({"http": {
        "routers": {
            format!("{NOT_FOUND}-web"): {"entryPoints": web, "rule": NOT_FOUND_RULE,
                "priority": PRIORITY_NOT_FOUND, "middlewares": [format!("{NOT_FOUND}-rl")],
                "service": NOT_FOUND},
            format!("{NOT_FOUND}-tls"): {"entryPoints": tls, "rule": NOT_FOUND_RULE,
                "priority": PRIORITY_NOT_FOUND, "middlewares": [format!("{NOT_FOUND}-rl")],
                "service": NOT_FOUND, "tls": {}},
        },
        "middlewares": not_found_middlewares(),
        "services": not_found_service(upstream),
    }})
}

/// The catch-all of the installer's Traefik on a control-plane host: its
/// `websecure` (port 443) keeps every name it is not told about when the
/// edge does not take them (no domain on the host yet). Same rule and
/// priority as on the edge: the panel domain, the agents' SNI routes (TCP)
/// and the webhook route outrank it, and requests by address (no SNI, an
/// IP literal as host) keep their current answers.
#[must_use]
pub fn control_plane_not_found(upstream: &str) -> Value {
    json!({"http": {
        "routers": {
            NOT_FOUND: {"entryPoints": ["websecure"], "rule": NOT_FOUND_RULE,
                "priority": PRIORITY_NOT_FOUND, "middlewares": [format!("{NOT_FOUND}-rl")],
                "service": NOT_FOUND, "tls": {}},
        },
        "middlewares": not_found_middlewares(),
        "services": not_found_service(upstream),
    }})
}

fn not_found_middlewares() -> Value {
    // Per client address, like the challenge route: one scanner cannot keep
    // the responder busy for everyone.
    json!({format!("{NOT_FOUND}-rl"): {"rateLimit": {"average": 50, "burst": 100, "period": "1s"}}})
}

fn not_found_service(upstream: &str) -> Value {
    json!({NOT_FOUND: {"loadBalancer": {"passHostHeader": true,
        "servers": [{"url": format!("http://{upstream}")}]}}})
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
            middlewares: Vec::new(),
            upstream: Upstream::default(),
            customer_hosts: Vec::new(),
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
            &[(80, Upstream::default()), (8080, Upstream::default())],
            &["web-a-0".into(), "web-a-1".into()],
        );
        assert_eq!(
            s["h-0190res-8080"]["loadBalancer"]["servers"],
            json!([{"url": "http://web-a-0:8080"}, {"url": "http://web-a-1:8080"}])
        );
        let empty = http_services("k", &[(80, Upstream::default())], &[]);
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
        assert_eq!(
            c["http"]["routers"]["kubeify-origin-check-mesh"]["rule"],
            "PathPrefix(`/.well-known/kubeify-origin-check/`)"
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
        let t =
            edge_control_plane_passthrough(&cp, "kubeify-traefik:443", true, &["websecure"], &[])
                .unwrap();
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
        let plain =
            edge_control_plane_passthrough(&cp, "kubeify-traefik:443", false, &["websecure"], &[])
                .unwrap();
        assert!(plain.get("serversTransports").is_none());
        assert!(
            plain["services"][EDGE_CP_PASSTHROUGH]["loadBalancer"]
                .get("serversTransport")
                .is_none()
        );
        assert!(
            edge_control_plane_passthrough(
                &ControlPlaneRouting::default(),
                "x:443",
                true,
                &["websecure"],
                &[],
            )
            .is_none()
        );
        // The tailnet address of a host whose installer Traefik owns 443
        // (n94): the agents' names pass too, on the Tailscale entrypoint
        // only; without panel names there is still that router.
        let t = edge_control_plane_passthrough(
            &ControlPlaneRouting::default(),
            "x:443",
            true,
            &[TAIL_WEBSECURE],
            &[TAIL_WEBSECURE],
        )
        .unwrap();
        let routers = t["routers"].as_object().unwrap();
        assert_eq!(routers.len(), 1);
        assert_eq!(
            routers[EDGE_CP_AGENTS]["rule"],
            "HostSNIRegexp(`^.+\\.kubeify\\.internal$`)"
        );
        assert_eq!(
            routers[EDGE_CP_AGENTS]["entryPoints"],
            json!([TAIL_WEBSECURE])
        );
        assert_eq!(
            t["services"][EDGE_CP_PASSTHROUGH]["loadBalancer"]["servers"][0]["address"],
            "x:443"
        );
    }

    fn mesh_spec(routes: Vec<HttpRoute>) -> ServerRouting {
        use crate::routing::model::{MeshIngress, Peer};
        ServerRouting {
            routes,
            mesh: Some(MeshIngress {
                address: "10.213.128.2".parse().unwrap(),
                trusted: vec!["10.213.128.0/17".into()],
            }),
            forwarding: Forwarding {
                peers: vec![
                    Peer {
                        key: "srv-a".into(),
                        address: "10.213.128.1".parse().unwrap(),
                    },
                    Peer {
                        key: "srv-c".into(),
                        address: "10.213.128.3".parse().unwrap(),
                    },
                ],
                ..Forwarding::default()
            },
            ..ServerRouting::default()
        }
    }

    /// Route from any server (n60): other edges' TLS names go through by
    /// SNI to the owner's `meshsecure` with PROXY v2; port 80 is forwarded
    /// as HTTP to its `meshweb`, or redirected here.
    #[test]
    fn other_servers_names_are_passed_through_over_the_mesh() {
        use crate::routing::model::{HttpForward, TlsForward};
        let mut spec = mesh_spec(vec![route("l", "local.example.com", "/")]);
        spec.forwarding.tls = vec![
            TlsForward {
                hostname: "app.example.com".into(),
                peer: "srv-a".into(),
                restricted: false,
            },
            TlsForward {
                hostname: "*.example.com".into(),
                peer: "srv-c".into(),
                restricted: true,
            },
        ];
        spec.forwarding.http = vec![
            HttpForward {
                hostname: "app.example.com".into(),
                path_prefix: "/".into(),
                https_redirect: true,
                peer: "srv-a".into(),
                restricted: false,
                customer_hosts: Vec::new(),
            },
            HttpForward {
                hostname: "plain.example.com".into(),
                path_prefix: "/api".into(),
                https_redirect: false,
                peer: "srv-a".into(),
                restricted: false,
                customer_hosts: Vec::new(),
            },
        ];
        let c = edge_routing_guarded(&spec, None, &["172.18.0.0/16".to_owned()]);
        let tcp = &c["tcp"];
        let routers = tcp["routers"].as_object().unwrap();
        let exact = routers
            .values()
            .find(|r| r["rule"] == "HostSNI(`app.example.com`)")
            .unwrap();
        assert_eq!(exact["entryPoints"], json!(["websecure"]));
        assert_eq!(exact["tls"]["passthrough"], true);
        assert_eq!(exact["priority"], TCP_PRIORITY_EXACT);
        assert_eq!(exact["service"], peer_tls_service("srv-a"));
        // The wildcard leaves the names this edge terminates alone, and
        // (allowlisted) never forwards this server's own containers.
        let wild = routers
            .values()
            .find(|r| r["priority"] == TCP_PRIORITY_WILDCARD)
            .unwrap();
        assert_eq!(
            wild["rule"],
            "(HostSNIRegexp(`^[a-z0-9-]+\\.example\\.com$`) && !HostSNI(`local.example.com`)) && !(ClientIP(`172.18.0.0/16`))"
        );
        let svc = &tcp["services"][peer_tls_service("srv-a")]["loadBalancer"];
        assert_eq!(svc["servers"], json!([{"address": "10.213.128.1:8451"}]));
        assert_eq!(svc["serversTransport"], MESH_TCP_TRANSPORT);
        let tr = &tcp["serversTransports"][MESH_TCP_TRANSPORT];
        assert_eq!(tr["proxyProtocol"]["version"], 2);
        assert_eq!(tr["dialTimeout"], MESH_DIAL_TIMEOUT);
        // Port 80: the redirect is answered here, plain HTTP goes on.
        let http = c["http"]["routers"].as_object().unwrap();
        let redirect = http
            .values()
            .find(|r| r["rule"] == "Host(`app.example.com`)")
            .unwrap();
        assert_eq!(redirect["middlewares"], json!([HTTPS_REDIRECT]));
        assert_eq!(redirect["entryPoints"], json!(["web"]));
        let fwd = http
            .values()
            .find(|r| r["rule"] == "Host(`plain.example.com`) && PathPrefix(`/api`)")
            .unwrap();
        assert_eq!(fwd["service"], peer_web_service("srv-a"));
        assert_eq!(fwd["entryPoints"], json!(["web"]));
        let web = &c["http"]["services"][peer_web_service("srv-a")]["loadBalancer"];
        assert_eq!(web["servers"], json!([{"url": "http://10.213.128.1:8450"}]));
        assert_eq!(
            c["http"]["serversTransports"][MESH_HTTP_TRANSPORT]["forwardingTimeouts"]["dialTimeout"],
            MESH_DIAL_TIMEOUT
        );
    }

    /// Loop prevention (n60): the mesh entrypoints carry this edge's own
    /// routes only; every forwarding router is on a public entrypoint.
    #[test]
    fn mesh_entrypoints_never_forward() {
        use crate::routing::model::{HttpForward, PanelForward, TlsForward};
        let mut spec = mesh_spec(vec![route("l", "local.example.com", "/")]);
        spec.forwarding.tls = vec![TlsForward {
            hostname: "a.example.com".into(),
            peer: "srv-a".into(),
            restricted: false,
        }];
        let fwd = HttpForward {
            hostname: "a.example.com".into(),
            path_prefix: "/".into(),
            https_redirect: false,
            peer: "srv-a".into(),
            restricted: false,
            customer_hosts: Vec::new(),
        };
        spec.forwarding.http = vec![fwd.clone()];
        spec.forwarding.panel = Some(PanelForward {
            names: vec!["cloud.example.com".into()],
            peers: vec!["srv-c".into()],
        });
        let c = edge_routing(&spec, None);
        let peer_services = |r: &Value| {
            r["service"].as_str().unwrap_or_default().contains("peer")
                || r["service"] == PANEL_FORWARD
        };
        for section in ["http", "tcp"] {
            for (name, r) in c[section]["routers"].as_object().unwrap() {
                let eps = r["entryPoints"].to_string();
                if peer_services(r) {
                    assert!(!eps.contains("mesh"), "{section} {name}: {eps}");
                }
                if eps.contains(MESH_WEB) || eps.contains(MESH_WEBSECURE) {
                    assert!(!peer_services(r), "{section} {name}");
                }
            }
        }
        // The local route is on both mesh entrypoints; on `meshweb` it
        // never redirects (the forwarding edge answered port 80 itself).
        let r = &c["http"]["routers"];
        assert_eq!(
            r["d-l-tls"]["entryPoints"],
            json!(["websecure", MESH_WEBSECURE])
        );
        assert_eq!(r["d-l-mesh"]["entryPoints"], json!([MESH_WEB]));
        assert_eq!(r["d-l-mesh"]["service"], r["d-l-tls"]["service"]);
        assert_eq!(r["d-l-web"]["middlewares"], json!([HTTPS_REDIRECT]));
        assert_ne!(r["d-l-mesh"]["middlewares"], json!([HTTPS_REDIRECT]));
        // A relay (primary of a split host) terminates TLS here, on the
        // public and mesh TLS entrypoints, to the owner's `meshweb`.
        spec.forwarding.relay = vec![fwd];
        let c = edge_routing(&spec, None);
        let relay = c["http"]["routers"]
            .as_object()
            .unwrap()
            .iter()
            .find(|(n, _)| n.ends_with("-relay"))
            .unwrap()
            .1;
        assert_eq!(relay["entryPoints"], json!(["websecure", MESH_WEBSECURE]));
        assert_eq!(relay["service"], peer_web_service("srv-a"));
        assert_eq!(relay["tls"], json!({}));
        // The panel goes to the control-plane hosts' edges, by SNI, before
        // any wildcard; port 80 redirects here.
        let p = &c["tcp"]["routers"][PANEL_FORWARD];
        assert_eq!(p["rule"], "HostSNI(`cloud.example.com`)");
        assert_eq!(p["priority"], TCP_PRIORITY_PANEL);
        assert_eq!(
            c["tcp"]["services"][PANEL_FORWARD]["loadBalancer"]["servers"],
            json!([{"address": "10.213.128.3:8451"}])
        );
        let pw = c["http"]["routers"]
            .as_object()
            .unwrap()
            .values()
            .find(|r| r["rule"] == "Host(`cloud.example.com`)")
            .unwrap();
        assert_eq!(pw["middlewares"], json!([HTTPS_REDIRECT]));
        // Without a mesh address nothing listens on the mesh entrypoints.
        let plain = edge_routing(
            &ServerRouting {
                routes: vec![route("l", "local.example.com", "/")],
                ..ServerRouting::default()
            },
            None,
        );
        assert!(!plain.to_string().contains("mesh"));
    }

    /// Named middlewares (n61) follow the domain's own allowlist, rate
    /// limit and basic auth, in their order, before strip prefix and
    /// headers; on `meshweb` the address-based ones read the client from
    /// `X-Forwarded-For` (excluding mesh peers).
    #[test]
    fn named_middleware_chains() {
        let mut r = route("d", "app.example.com", "/api");
        r.strip_prefix = true;
        r.ip_allowlist = vec!["203.0.113.0/24".into()];
        r.request_headers = BTreeMap::from([("X-A".into(), "1".into())]);
        r.middlewares = vec!["mw-auth".into(), "mw-allow".into()];
        let mut spec = mesh_spec(vec![r]);
        spec.middlewares = BTreeMap::from([
            (
                "mw-auth".to_owned(),
                MiddlewareConfig::ForwardAuth {
                    address: "https://auth.example.com/api/auth/traefik".into(),
                    trust_forward_header: true,
                    auth_response_headers: vec!["Remote-User".into()],
                    auth_request_headers: Vec::new(),
                },
            ),
            (
                "mw-allow".to_owned(),
                MiddlewareConfig::IpAllowList {
                    source_range: vec!["198.51.100.0/24".into()],
                },
            ),
        ]);
        let c = edge_routing(&spec, None);
        let r = &c["http"]["routers"];
        assert_eq!(
            r["d-d-tls"]["middlewares"],
            json!(["d-d-allow", "m-mwauth", "m-mwallow", "d-d-strip", "d-d-hdr"])
        );
        assert_eq!(
            r["d-d-mesh"]["middlewares"],
            json!([
                "d-d-allow-mesh",
                "m-mwauth",
                "m-mwallow-mesh",
                "d-d-strip",
                "d-d-hdr"
            ])
        );
        // The stored switch is ignored (an old row with it off).
        assert_eq!(
            render_named(
                &MiddlewareConfig::ForwardAuth {
                    address: "https://auth.example.com/".into(),
                    trust_forward_header: false,
                    auth_response_headers: Vec::new(),
                    auth_request_headers: Vec::new(),
                },
                None,
            )["forwardAuth"]["trustForwardHeader"],
            true
        );
        let mw = &c["http"]["middlewares"];
        assert_eq!(
            mw["m-mwauth"],
            json!({"forwardAuth": {"address": "https://auth.example.com/api/auth/traefik",
                                   "trustForwardHeader": true,
                                   "authResponseHeaders": ["Remote-User"]}})
        );
        assert_eq!(
            mw["m-mwallow-mesh"]["ipAllowList"]["ipStrategy"]["excludedIPs"],
            json!(["10.213.128.0/17"])
        );
        assert!(mw["m-mwallow"]["ipAllowList"].get("ipStrategy").is_none());
        assert_eq!(
            mw["d-d-allow-mesh"]["ipAllowList"]["ipStrategy"]["excludedIPs"],
            json!(["10.213.128.0/17"])
        );
        // Every other kind renders typed options only.
        let rl = render_named(
            &MiddlewareConfig::RateLimit {
                average: 5,
                burst: 10,
            },
            Some(&["10.0.0.0/8".to_owned()]),
        );
        assert_eq!(
            rl["rateLimit"]["sourceCriterion"]["ipStrategy"]["excludedIPs"],
            json!(["10.0.0.0/8"])
        );
        let rr = render_named(
            &MiddlewareConfig::RedirectRegex {
                regex: "^https://a/(.*)".into(),
                replacement: "https://b/${1}".into(),
                permanent: true,
            },
            None,
        );
        assert_eq!(rr["redirectRegex"]["permanent"], true);
        let ba = render_named(
            &MiddlewareConfig::BasicAuth {
                users: vec!["ops:$2y$05$abc".into()],
            },
            None,
        );
        assert_eq!(ba["basicAuth"]["removeHeader"], true);
    }

    /// Per-domain upstream (n62): HTTPS backends get their own service, and
    /// skipping certificate checks goes through one shared
    /// serversTransport.
    #[test]
    fn https_upstreams_and_skip_verify() {
        let mut a = route("a", "warp.example.com", "/");
        a.upstream = Upstream {
            scheme: UpstreamScheme::Https,
            insecure_skip_verify: true,
        };
        let mut b = route("b", "plain.example.com", "/");
        b.target_port = a.target_port;
        let spec = ServerRouting {
            routes: vec![a.clone(), b],
            ..ServerRouting::default()
        };
        let c = edge_routing(&spec, None);
        assert_eq!(
            c["http"]["routers"]["d-a-tls"]["service"],
            "hk-0190res-8080"
        );
        assert_eq!(c["http"]["routers"]["d-b-tls"]["service"], "h-0190res-8080");
        assert_eq!(
            c["http"]["serversTransports"][INSECURE_TRANSPORT]["insecureSkipVerify"],
            true
        );
        let ports = spec.ports_by_key()["0190-res"].clone();
        let s = http_services("0190-res", &ports, &["web-0".into()]);
        assert_eq!(
            s["hk-0190res-8080"]["loadBalancer"]["servers"],
            json!([{"url": "https://web-0:8080"}])
        );
        assert_eq!(
            s["hk-0190res-8080"]["loadBalancer"]["serversTransport"],
            INSECURE_TRANSPORT
        );
        assert_eq!(
            s["h-0190res-8080"]["loadBalancer"]["servers"],
            json!([{"url": "http://web-0:8080"}])
        );
        let verified = Upstream {
            scheme: UpstreamScheme::Https,
            insecure_skip_verify: false,
        };
        assert_eq!(upstream_service_name("k", 443, verified), "hs-k-443");
        // Without skip-verify no transport is written.
        a.upstream = verified;
        let c = edge_routing(
            &ServerRouting {
                routes: vec![a],
                ..ServerRouting::default()
            },
            None,
        );
        assert!(c["http"].get("serversTransports").is_none());
    }
    #[test]
    fn the_not_found_catch_all_is_the_lowest_router() {
        let c = not_found_routing(NOT_FOUND_ADDR, false, false);
        let r = &c["http"]["routers"];
        assert_eq!(r["kubeify-not-found-web"]["entryPoints"], json!(["web"]));
        assert_eq!(
            r["kubeify-not-found-tls"]["entryPoints"],
            json!(["websecure"])
        );
        assert_eq!(r["kubeify-not-found-tls"]["tls"], json!({}));
        assert!(r["kubeify-not-found-web"].get("tls").is_none());
        for name in ["kubeify-not-found-web", "kubeify-not-found-tls"] {
            assert_eq!(r[name]["priority"], 1);
            assert_eq!(r[name]["rule"], NOT_FOUND_RULE);
            assert_eq!(r[name]["service"], NOT_FOUND);
            assert_eq!(r[name]["middlewares"], json!(["kubeify-not-found-rl"]));
        }
        assert_eq!(
            c["http"]["services"][NOT_FOUND]["loadBalancer"]["servers"],
            json!([{"url": "http://127.0.0.1:9181"}])
        );
        assert_eq!(
            c["http"]["services"][NOT_FOUND]["loadBalancer"]["passHostHeader"],
            true
        );
        // Every router Kubeify writes outranks it (the lowest real one is
        // a wildcard host's at 100 000; the passthrough on the installer's
        // Traefik is a TCP router, matched before any HTTP router).
        const { assert!(PRIORITY_NOT_FOUND < PRIORITY_WILDCARD) };
        const { assert!(PRIORITY_NOT_FOUND > 0, "0 means the rule's length") };
        // Peers forwarding a name this server no longer serves get the page.
        let m = not_found_routing("10.0.0.1:9181", true, false);
        assert_eq!(
            m["http"]["routers"]["kubeify-not-found-web"]["entryPoints"],
            json!(["web", MESH_WEB])
        );
        assert_eq!(
            m["http"]["routers"]["kubeify-not-found-tls"]["entryPoints"],
            json!(["websecure", MESH_WEBSECURE])
        );
        // No template actions.
        assert!(!has_template_action(to_file(&m).as_bytes()));
    }

    #[test]
    fn the_control_plane_catch_all_takes_websecure_only() {
        let c = control_plane_not_found(NOT_FOUND_ADDR);
        let r = &c["http"]["routers"][NOT_FOUND];
        assert_eq!(r["entryPoints"], json!(["websecure"]));
        assert_eq!(r["priority"], 1);
        assert_eq!(r["rule"], NOT_FOUND_RULE);
        assert_eq!(r["tls"], json!({}));
        // The panel routers it must never shadow.
        let cp = control_plane(
            &ControlPlaneRouting {
                panel_domain: Some("panel.example.com".into()),
                ..ControlPlaneRouting::default()
            },
            None,
        );
        for (_, router) in cp["http"]["routers"].as_object().unwrap() {
            assert!(router["priority"].as_u64().unwrap() > PRIORITY_NOT_FOUND);
        }
    }

    fn cloudflare() -> crate::routing::origin::CloudflareOrigin {
        crate::routing::origin::CloudflareOrigin {
            ranges: crate::routing::origin::document_ranges(
                &crate::routing::cloudflare_ips::builtin_ranges(),
            ),
            firewall_only: false,
            client_auth: Vec::new(),
            origin_pull_ca: None,
            client_auth_groups: Vec::new(),
        }
    }

    /// Opus M5: names whose zone presents Kubeify's own client certificate
    /// get TLS options with that CA only; shared-CA names keep theirs; a
    /// router mixing both lists keeps the default options.
    #[test]
    fn own_ca_groups_get_their_own_tls_options() {
        let a = route("a", "app.example.com", "/");
        let b = route("b", "shared.example.com", "/");
        let mut spec = mesh_spec(vec![a, b]);
        let own = "-----BEGIN CERTIFICATE-----\nOWN\n-----END CERTIFICATE-----\n".to_owned();
        let mut c = cloudflare();
        c.client_auth = vec!["shared.example.com".into()];
        c.origin_pull_ca = Some(crate::routing::origin::CLOUDFLARE_ORIGIN_PULL_CA.into());
        c.client_auth_groups = vec![crate::routing::origin::ClientAuthGroup {
            ca: own.clone(),
            hosts: vec!["app.example.com".into()],
        }];
        assert!(c.validate().is_ok());
        spec.cloudflare = Some(c.clone());
        let out = edge_routing(&spec, None);
        let routers = out["http"]["routers"].as_object().unwrap();
        let own_opt = routers["d-a-tls"]["tls"]["options"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(own_opt.starts_with(CLOUDFLARE_CLIENT_AUTH) && own_opt != CLOUDFLARE_CLIENT_AUTH);
        assert_eq!(
            out["tls"]["options"][&own_opt]["clientAuth"]["caFiles"][0],
            own
        );
        assert_eq!(routers["d-b-tls"]["tls"]["options"], CLOUDFLARE_CLIENT_AUTH);
        // A name in two lists is refused.
        let mut twice = c;
        twice.client_auth_groups[0]
            .hosts
            .push("shared.example.com".into());
        assert!(twice.validate().is_err());
    }

    /// Authenticated Origin Pulls (n78): every TLS router of a proxied name
    /// (direct, Cloudflare, mesh, alias) requires Cloudflare's client
    /// certificate; other names, passthrough and the catch-all keep the
    /// default options, so direct visitors of grey-cloud names on the same
    /// edge are unaffected.
    #[test]
    fn proxied_names_require_cloudflare_client_certificates() {
        let mut a = route("a", "app.example.com", "/");
        a.www_redirect = WwwRedirect::ApexToWww;
        let b = route("b", "grey.example.com", "/");
        let mut spec = mesh_spec(vec![a, b]);
        spec.forwarding.tls = vec![crate::routing::model::TlsForward {
            hostname: "other.example.com".into(),
            peer: "srv-a".into(),
            restricted: false,
        }];
        let mut c = cloudflare();
        c.client_auth = vec![
            "app.example.com".into(),
            "www.app.example.com".into(),
            "other.example.com".into(),
        ];
        // Without the CA nothing is required.
        spec.cloudflare = Some(c.clone());
        let none = edge_routing(&spec, None);
        assert!(none.get("tls").is_none());
        c.origin_pull_ca = Some(crate::routing::origin::CLOUDFLARE_ORIGIN_PULL_CA.into());
        assert!(c.validate().is_ok());
        spec.cloudflare = Some(c);
        let out = edge_routing(&spec, None);
        let opts = &out["tls"]["options"][CLOUDFLARE_CLIENT_AUTH];
        assert_eq!(
            opts["clientAuth"]["clientAuthType"],
            "RequireAndVerifyClientCert"
        );
        assert!(
            opts["clientAuth"]["caFiles"][0]
                .as_str()
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        let routers = out["http"]["routers"].as_object().unwrap();
        let mut required = 0;
        for (name, r) in routers {
            let Some(tls) = r.get("tls") else { continue };
            let rule = r["rule"].as_str().unwrap();
            if rule.contains("Host(`app.example.com`)")
                || rule.contains("Host(`www.app.example.com`)")
            {
                assert_eq!(tls["options"], CLOUDFLARE_CLIENT_AUTH, "{name}");
                required += 1;
            } else {
                assert!(tls.get("options").is_none(), "{name}: {tls}");
            }
        }
        // The route and its alias (one router each, on the public and mesh
        // entrypoints).
        assert_eq!(required, 2, "{required}");
        assert_eq!(routers["d-a-tls"]["tls"]["options"], CLOUDFLARE_CLIENT_AUTH);
        assert!(routers["d-b-tls"]["tls"].get("options").is_none());
        // Passthrough of another server's proxied name: untouched (the
        // owner's edge asks for the certificate end to end).
        let tcp = out["tcp"]["routers"].as_object().unwrap();
        assert!(tcp.values().all(|r| r["tls"].get("options").is_none()));
        assert_eq!(
            rule_hosts(
                "(Host(`a.b`) && PathPrefix(`/x`)) && !ClientIP(`1.2.3.4`) || HostRegexp(`x`)"
            ),
            vec!["a.b"]
        );
    }

    #[test]
    fn client_auth_sections_are_validated() {
        let mut c = cloudflare();
        c.client_auth = vec!["app.example.com".into()];
        assert!(c.validate().is_err(), "needs the CA");
        c.origin_pull_ca =
            Some("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into());
        assert!(c.validate().is_ok());
        c.origin_pull_ca =
            Some("-----BEGIN CERTIFICATE-----\n{{ x }}\n-----END CERTIFICATE-----".into());
        assert!(c.validate().is_err());
        c.origin_pull_ca = Some(crate::routing::origin::CLOUDFLARE_ORIGIN_PULL_CA.into());
        c.client_auth = vec!["*.example.com".into()];
        assert!(c.validate().is_err(), "exact names only");
        // Unset fields keep earlier documents' serialization (and hash).
        let plain = serde_json::to_value(cloudflare()).unwrap();
        assert!(plain.get("client_auth").is_none() && plain.get("origin_pull_ca").is_none());
        assert!(plain.get("client_auth_groups").is_none());
    }

    /// Behind Cloudflare (n77): requests from Cloudflare's ranges get their
    /// own routers, whose address-based middlewares read the visitor from
    /// `X-Forwarded-For` (right-most entry that is not Cloudflare) and which
    /// first drop the forwarded headers a visitor could pass through
    /// Cloudflare; every other client keeps the connection's address and
    /// loses the CDN's client headers. `meshweb` excludes the peers and
    /// Cloudflare.
    #[test]
    fn requests_from_cloudflare_get_their_own_routers() {
        let mut r = route("d", "app.example.com", "/");
        r.https_redirect = false;
        r.ip_allowlist = vec!["203.0.113.0/24".into()];
        r.rate_limit = Some(RateLimit {
            average: 5,
            burst: 10,
        });
        r.middlewares = vec!["mw-auth".into(), "mw-allow".into()];
        let mut spec = mesh_spec(vec![r, route("e", "other.example.com", "/")]);
        spec.middlewares = BTreeMap::from([
            (
                "mw-auth".to_owned(),
                MiddlewareConfig::ForwardAuth {
                    address: "https://auth.example.com/api/auth/traefik".into(),
                    trust_forward_header: true,
                    auth_response_headers: Vec::new(),
                    auth_request_headers: Vec::new(),
                },
            ),
            (
                "mw-allow".to_owned(),
                MiddlewareConfig::IpAllowList {
                    source_range: vec!["198.51.100.0/24".into()],
                },
            ),
        ]);
        spec.cloudflare = Some(cloudflare());
        assert_eq!(spec.validate(), Ok(()));
        let cf = cloudflare().ranges;
        let internal = vec!["172.18.0.0/16".to_owned()];
        let c = edge_routing_guarded(&spec, None, &internal);
        let routers = &c["http"]["routers"];
        let mws = &c["http"]["middlewares"];
        let cf_match = client_ip_matcher(&cf).unwrap();
        assert!(cf_match.contains("ClientIP(`173.245.48.0/20`)"));
        assert!(cf_match.contains("ClientIP(`2400:cb00::/32`)"));
        // Everyone else: the connection's address, CDN headers removed, the
        // own-containers guard kept.
        let direct = &routers["d-d-tls"];
        assert_eq!(
            direct["rule"],
            format!("(Host(`app.example.com`)) && !(ClientIP(`172.18.0.0/16`)) && !{cf_match}")
        );
        assert_eq!(
            direct["middlewares"],
            json!([
                STRIP_CDN_HEADERS,
                "d-d-allow",
                "d-d-rl",
                "m-mwauth",
                "m-mwallow"
            ])
        );
        assert_eq!(direct["entryPoints"], json!(["websecure", MESH_WEBSECURE]));
        // Cloudflare: same priority, disjoint rule, sanitized first, the
        // visitor read from X-Forwarded-For.
        for (name, eps) in [
            ("d-d-tls-cf", json!(["websecure", MESH_WEBSECURE])),
            ("d-d-web-cf", json!(["web"])),
        ] {
            let v = &routers[name];
            assert_eq!(
                v["rule"],
                format!("(Host(`app.example.com`)) && {cf_match}")
            );
            assert_eq!(v["priority"], direct["priority"]);
            assert_eq!(v["entryPoints"], eps);
            assert_eq!(
                v["middlewares"],
                json!([
                    CLOUDFLARE_SANITIZE,
                    "d-d-allow-cf",
                    "d-d-rl-cf",
                    "m-mwauth",
                    "m-mwallow-cf"
                ]),
                "{name}"
            );
        }
        assert_eq!(
            mws["d-d-allow-cf"]["ipAllowList"]["ipStrategy"]["excludedIPs"],
            json!(cf)
        );
        assert_eq!(
            mws["d-d-rl-cf"]["rateLimit"]["sourceCriterion"]["ipStrategy"]["excludedIPs"],
            json!(cf)
        );
        assert_eq!(
            mws["m-mwallow-cf"]["ipAllowList"]["ipStrategy"]["excludedIPs"],
            json!(cf)
        );
        // The forward-auth itself needs no variant: it reads the headers the
        // sanitizer left (Host, URI and method from the request itself).
        assert!(mws.get("m-mwauth-cf").is_none());
        // meshweb: peers and Cloudflare are skipped in X-Forwarded-For.
        let mut excluded = vec!["10.213.128.0/17".to_owned()];
        excluded.extend(cf.iter().cloned());
        assert_eq!(
            mws["d-d-allow-mesh"]["ipAllowList"]["ipStrategy"]["excludedIPs"],
            json!(excluded)
        );
        assert_eq!(
            routers["d-d-mesh"]["middlewares"],
            json!([
                "d-d-allow-mesh",
                "d-d-rl-mesh",
                "m-mwauth",
                "m-mwallow-mesh"
            ])
        );
        // The sanitizer keeps X-Forwarded-For and -Proto (Cloudflare sets
        // them) and removes the rest; the CDN headers go for everyone else.
        let sanitize = &mws[CLOUDFLARE_SANITIZE]["headers"]["customRequestHeaders"];
        for h in UNTRUSTED_FORWARDED_HEADERS {
            assert_eq!(sanitize[*h], "", "{h}");
        }
        assert!(sanitize.get("X-Forwarded-For").is_none());
        assert!(sanitize.get("X-Forwarded-Proto").is_none());
        let strip = &mws[STRIP_CDN_HEADERS]["headers"]["customRequestHeaders"];
        assert_eq!(strip["Cf-Connecting-Ip"], "");
        assert_eq!(strip["True-Client-Ip"], "");
        // A route without address-based middlewares is split too (the
        // headers differ); its HTTPS redirect is not.
        assert_eq!(
            routers["d-e-tls-cf"]["middlewares"],
            json!([CLOUDFLARE_SANITIZE])
        );
        assert_eq!(
            routers["d-e-tls"]["middlewares"],
            json!([STRIP_CDN_HEADERS])
        );
        assert_eq!(routers["d-e-web"]["middlewares"], json!([HTTPS_REDIRECT]));
        assert!(routers.get("d-e-web-cf").is_none());
        // Not behind Cloudflare: nothing of this.
        spec.cloudflare = None;
        let plain = edge_routing_guarded(&spec, None, &internal).to_string();
        for s in [
            "-cf\"",
            STRIP_CDN_HEADERS,
            CLOUDFLARE_SANITIZE,
            "173.245.48.0",
        ] {
            assert!(!plain.contains(s), "{s}");
        }
    }

    /// Forwarded names (n60) behind Cloudflare: the receiving edge cleans
    /// the headers before the request crosses the mesh (the owner's
    /// `meshweb` believes its peers). TLS passthrough stays TCP: the owner
    /// sees Cloudflare's address through PROXY protocol and splits there.
    #[test]
    fn forwarded_requests_are_cleaned_before_the_mesh() {
        use crate::routing::model::{HttpForward, TlsForward};
        let mut spec = mesh_spec(Vec::new());
        spec.forwarding.http = vec![
            HttpForward {
                hostname: "a.example.com".into(),
                path_prefix: "/".into(),
                https_redirect: false,
                peer: "srv-a".into(),
                restricted: true,
                customer_hosts: Vec::new(),
            },
            HttpForward {
                hostname: "b.example.com".into(),
                path_prefix: "/".into(),
                https_redirect: true,
                peer: "srv-a".into(),
                restricted: false,
                customer_hosts: Vec::new(),
            },
        ];
        spec.forwarding.relay = vec![HttpForward {
            hostname: "c.example.com".into(),
            path_prefix: "/api".into(),
            https_redirect: false,
            peer: "srv-c".into(),
            restricted: false,
            customer_hosts: Vec::new(),
        }];
        spec.forwarding.tls = vec![TlsForward {
            hostname: "a.example.com".into(),
            peer: "srv-a".into(),
            restricted: true,
        }];
        spec.cloudflare = Some(cloudflare());
        assert_eq!(spec.validate(), Ok(()));
        let cf_match = client_ip_matcher(&cloudflare().ranges).unwrap();
        let c = edge_routing_guarded(&spec, None, &["127.0.0.0/8".to_owned()]);
        let routers = c["http"]["routers"].as_object().unwrap();
        let web = |suffix: &str| {
            routers
                .iter()
                .find(|(k, v)| {
                    k.ends_with(suffix) && v["rule"].as_str().unwrap().contains("a.example.com")
                })
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        let direct = web("-web");
        assert_eq!(
            direct["rule"],
            format!("(Host(`a.example.com`)) && !(ClientIP(`127.0.0.0/8`)) && !{cf_match}")
        );
        assert_eq!(direct["middlewares"], json!([STRIP_CDN_HEADERS]));
        let from_cf = web("-web-cf");
        assert_eq!(
            from_cf["rule"],
            format!("(Host(`a.example.com`)) && {cf_match}")
        );
        assert_eq!(from_cf["middlewares"], json!([CLOUDFLARE_SANITIZE]));
        assert_eq!(from_cf["service"], direct["service"]);
        let relay_cf = routers
            .iter()
            .find(|(k, _)| k.ends_with("-relay-cf"))
            .unwrap()
            .1;
        assert_eq!(relay_cf["middlewares"], json!([CLOUDFLARE_SANITIZE]));
        assert_eq!(relay_cf["tls"], json!({}));
        // The HTTPS redirect of a forwarded name is answered here, once.
        assert_eq!(
            routers
                .iter()
                .filter(|(_, v)| v["rule"].as_str().unwrap().contains("b.example.com"))
                .count(),
            1
        );
        // TLS passthrough is unchanged (no HTTP-level split possible).
        let tcp = c["tcp"]["routers"].to_string();
        assert!(!tcp.contains("173.245.48.0"), "{tcp}");
    }

    /// Customer domains (decision n79) join the route's HTTP routers (one
    /// router per entrypoint, so they share its TLS options and Traefik's
    /// domain-fronting check passes) and its port 80 forwards, never its
    /// TLS names.
    #[test]
    fn customer_domains_match_the_routes_http_routers() {
        use crate::routing::model::HttpForward;
        let mut r = route("a-1", "shop.example.com", "/");
        r.customer_hosts = vec!["store.alice.test".into(), "shop.bob.test".into()];
        r.validate().unwrap();
        let mut spec = mesh_spec(vec![r.clone()]);
        spec.forwarding.http = vec![HttpForward {
            hostname: "api.example.com".into(),
            path_prefix: "/v1".into(),
            https_redirect: false,
            peer: "srv-a".into(),
            restricted: false,
            customer_hosts: vec!["api.carol.test".into()],
        }];
        let c = edge_routing(&spec, None);
        let routers = &c["http"]["routers"];
        let both =
            "(Host(`shop.example.com`) || Host(`store.alice.test`) || Host(`shop.bob.test`))";
        assert_eq!(routers["d-a1-tls"]["rule"], both);
        assert_eq!(routers["d-a1-web"]["rule"], both);
        assert_eq!(routers["d-a1-mesh"]["rule"], both);
        let fwd = routers
            .as_object()
            .unwrap()
            .values()
            .find(|v| v["service"] == peer_web_service("srv-a"))
            .unwrap();
        assert_eq!(
            fwd["rule"],
            "(Host(`api.example.com`) || Host(`api.carol.test`)) && PathPrefix(`/v1`)"
        );
        // No TLS name of their own.
        assert_eq!(spec.tls_names(), ["shop.example.com"]);
        // Validation: exact names only, never on a wildcard route.
        let mut bad = r.clone();
        bad.customer_hosts = vec!["*.alice.test".into()];
        assert!(bad.validate().is_err());
        let mut bad = r.clone();
        bad.customer_hosts = vec!["shop.example.com".into()];
        assert!(bad.validate().is_err());
        let mut wild = route("w", "*.example.com", "/");
        wild.customer_hosts = vec!["store.alice.test".into()];
        assert!(wild.validate().is_err());
        // An empty list stays out of the JSON (hashes of documents
        // without customer domains do not change).
        let plain = serde_json::to_value(route("p", "p.example.com", "/")).unwrap();
        assert!(plain.get("customer_hosts").is_none());
    }

    /// Review round 2 (Opus M-a, Sol R2-10): a customer domain's HTTPS
    /// routers send the end-to-end check's path to the control plane
    /// (the challenge route's upstreams), on the local route and on a
    /// relay, with the route's names (so the same TLS options); nothing
    /// without customer domains or without a challenge upstream.
    #[test]
    fn customer_domains_answer_the_origin_check() {
        use crate::routing::model::HttpForward;
        let mut r = route("a-1", "shop.example.com", "/");
        r.customer_hosts = vec!["store.alice.test".into()];
        let mut spec = mesh_spec(vec![r.clone(), route("b-2", "plain.example.com", "/")]);
        spec.acme = AcmeTarget::Mesh {
            urls: vec!["http://10.0.0.1:8445".into()],
        };
        spec.forwarding.relay = vec![HttpForward {
            hostname: "api.example.com".into(),
            path_prefix: "/".into(),
            https_redirect: false,
            peer: "srv-a".into(),
            restricted: false,
            customer_hosts: vec!["api.carol.test".into()],
        }];
        let c = edge_routing(&spec, None);
        let routers = c["http"]["routers"].as_object().unwrap();
        let local = &routers["d-a1-origin-check"];
        assert_eq!(
            local["rule"],
            "(Host(`shop.example.com`) || Host(`store.alice.test`)) && PathPrefix(`/.well-known/kubeify-origin-check/`)"
        );
        assert_eq!(local["service"], "kubeify-acme");
        assert_eq!(local["priority"], PRIORITY_ACME);
        assert_eq!(local["entryPoints"], json!(["websecure", MESH_WEBSECURE]));
        assert!(local.get("tls").is_some());
        let relay = routers
            .iter()
            .find(|(k, _)| k.starts_with("f-") && k.ends_with("-origin-check"))
            .unwrap()
            .1;
        assert!(relay["rule"].as_str().unwrap().contains("api.carol.test"));
        assert_eq!(relay["service"], "kubeify-acme");
        assert!(!routers.contains_key("d-b2-origin-check"));
        // No challenge upstream: no check route either.
        spec.acme = AcmeTarget::None;
        let c = edge_routing(&spec, None);
        assert!(
            !c["http"]["routers"]
                .as_object()
                .unwrap()
                .keys()
                .any(|k| k.ends_with("-origin-check"))
        );
    }

    fn private(routes: Vec<HttpRoute>) -> crate::routing::model::TailscaleIngress {
        crate::routing::model::TailscaleIngress {
            routes,
            clients: crate::routing::model::TAILNET_RANGES
                .iter()
                .map(|r| (*r).to_owned())
                .collect(),
        }
    }

    /// Decision n94: a Tailscale-only route's routers exist on the
    /// Tailscale entrypoints only and ask for a tailnet address, whatever
    /// else the document has; nothing about it reaches a forward.
    #[test]
    fn tailscale_only_routes_never_reach_another_entrypoint() {
        use crate::routing::model::HttpForward;
        let mut plain_http = route("priv-1", "wiki.example.com", "/docs");
        plain_http.https_redirect = false;
        plain_http.www_redirect = WwwRedirect::WwwToApex;
        plain_http.ip_allowlist = vec!["100.64.0.9/32".into()];
        let mut spec = mesh_spec(vec![
            route("pub-1", "app.example.com", "/"),
            route("pub-2", "*.example.com", "/"),
        ]);
        spec.tailscale = Some(private(vec![
            plain_http,
            route("priv-2", "*.int.example.com", "/"),
        ]));
        spec.acme = AcmeTarget::Mesh {
            urls: vec!["http://10.0.0.1:8445".into()],
        };
        spec.cloudflare = Some(crate::routing::origin::CloudflareOrigin {
            ranges: vec!["173.245.48.0/20".into(), "2400:cb00::/32".into()],
            ..crate::routing::origin::CloudflareOrigin::default()
        });
        spec.forwarding.http.push(HttpForward {
            hostname: "other.example.com".into(),
            path_prefix: "/".into(),
            https_redirect: false,
            peer: "srv-a".into(),
            restricted: false,
            customer_hosts: Vec::new(),
        });
        assert_eq!(spec.validate(), Ok(()));
        let internal = vec!["172.18.0.0/16".to_owned()];
        let c = edge_routing_guarded(&spec, None, &internal);
        let routers = c["http"]["routers"].as_object().unwrap();
        let mut found = 0;
        for (name, r) in routers {
            let rule = r["rule"].as_str().unwrap();
            let eps: Vec<&str> = r["entryPoints"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e.as_str().unwrap())
                .collect();
            if rule.contains("wiki.example.com") || rule.contains("int\\.example") {
                found += 1;
                assert!(
                    eps == [TAIL_WEB] || eps == [TAIL_WEBSECURE],
                    "{name}: {eps:?}"
                );
                assert!(rule.contains("&& (ClientIP(`100.64.0.0/10`)"), "{rule}");
                assert!(rule.contains("ClientIP(`fd7a:115c:a1e0::/48`)"), "{rule}");
                assert!(rule.contains("!(ClientIP(`172.18.0.0/16`))"), "{rule}");
            } else {
                // Everything public answers on the tailnet address too.
                assert!(
                    eps.contains(&TAIL_WEB) || eps.contains(&TAIL_WEBSECURE) || eps == [MESH_WEB],
                    "{name}: {eps:?}"
                );
            }
        }
        // Two routes with two routers each, and one www alias.
        assert_eq!(found, 6);
        assert_eq!(
            routers["t-priv1-web"]["middlewares"],
            json!(["d-priv1-allow"])
        );
        let tcp = c["tcp"].to_string();
        assert!(!tcp.contains("int.example"), "{tcp}");
        // Without a usable range nothing private is rendered.
        if let Some(t) = spec.tailscale.as_mut() {
            t.clients = vec!["bad`)".into()];
        }
        assert!(spec.validate().is_err());
        let c = edge_routing(&spec, None).to_string();
        assert!(!c.contains("wiki.example.com"), "{c}");
    }

    /// A wildcard another server owns must not swallow a private name on
    /// the Tailscale entrypoint (TCP routers are matched first).
    #[test]
    fn a_forwarded_wildcard_leaves_private_names_alone() {
        use crate::routing::model::TlsForward;
        let mut spec = mesh_spec(Vec::new());
        spec.forwarding.tls = vec![TlsForward {
            hostname: "*.example.com".into(),
            peer: "srv-a".into(),
            restricted: false,
        }];
        spec.tailscale = Some(private(vec![route("p", "wiki.example.com", "/")]));
        let c = edge_routing(&spec, None);
        let r = c["tcp"]["routers"]
            .as_object()
            .unwrap()
            .values()
            .find(|r| r["rule"].as_str().unwrap().contains("HostSNIRegexp"))
            .unwrap();
        assert!(
            r["rule"]
                .as_str()
                .unwrap()
                .contains("!HostSNI(`wiki.example.com`)"),
            "{r}"
        );
        assert_eq!(r["entryPoints"], json!(["websecure", TAIL_WEBSECURE]));
    }

    /// Without the section the rendered configuration names no Tailscale
    /// entrypoint (the edge has none).
    #[test]
    fn without_the_section_nothing_names_the_tailscale_entrypoints() {
        let spec = mesh_spec(vec![route("a", "app.example.com", "/")]);
        assert!(!edge_routing(&spec, None).to_string().contains("tail"));
        assert!(
            !not_found_routing(NOT_FOUND_ADDR, true, false)
                .to_string()
                .contains("tail")
        );
        let with = not_found_routing(NOT_FOUND_ADDR, false, true).to_string();
        assert!(with.contains(TAIL_WEB) && with.contains(TAIL_WEBSECURE));
    }
}
