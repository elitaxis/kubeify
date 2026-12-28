//! Origin protection behind Cloudflare (decision n77): the control plane's
//! side of `kubeify_core::routing::origin`.
//!
//! ```text
//!  routing_settings.behind_cloudflare ─┐
//!  servers.cloudflare_only (auto/on/off)├─▶ document(server): ServerRouting.cloudflare
//!  Cloudflare's ranges (cloudflare_ranges)┘     { ranges, firewall_only }
//!        │                                     ─▶ agent: edge trusts X-Forwarded-For from
//!        │                                        the ranges; firewall restricts 80/443
//!        └─▶ CloudflareTrust (every instance, refreshed every 30 s and on
//!            change): the panel reads CF-Connecting-IP from them
//! ```
//!
//! The ranges are the Cloudflare connection's stored, daily-fetched list
//! (decision n76; the built-in one until a fetch succeeded), held in memory
//! by `crate::cloudflare::ranges::Cache` ([`cloudflare_ranges`]); a change
//! on any instance reaches every instance's [`ranges_changed`] through
//! `NOTIFY kubeify_cloudflare_ips`.
//!
//! Which names are proxied comes from the records Kubeify manages
//! (decision n78, [`crate::cloudflare::proxied::Proxied`]): a managed name
//! is proxied when its record is proxied at Cloudflare now (or is meant to
//! be and not published yet). The instance is behind Cloudflare once any
//! managed record is proxied, or when the instance setting says so
//! ([`behind_cloudflare`]): the setting decides whose `X-Forwarded-For`
//! the edges trust, never whether a name counts as proxied. A name Kubeify
//! does not manage counts as proxied only on evidence (it resolves only to
//! Cloudflare, `crate::cloudflare::evidence`; [`name_proxied`]). Names
//! Cloudflare proxies through Kubeify's records require a Cloudflare
//! client certificate at the edges that terminate them: Kubeify's own CA
//! per zone (`client_auth_groups`), or Cloudflare's shared one
//! (`client_auth`, [`client_auth_names`]).

use std::collections::BTreeSet;
use std::time::Duration;

use ipnet::IpNet;
use kubeify_core::routing::ServerRouting;
use kubeify_core::routing::model::CLOUDFLARE_ORIGIN_CAPABILITY;
use kubeify_core::routing::origin::{
    ClientAuthGroup, CloudflareOnly, CloudflareOrigin, ControlPlaneInputs, InstallerHost,
    OriginFinding, OriginInputs, OriginPlan, ServedName, document_ranges,
};
use kubeify_core::{Error as CoreError, ServerId};
use kubeify_db::routing as db;
use sqlx::PgConnection;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::cloudflare::proxied::{AopCa, Proxied};
use crate::state::AppState;

/// How often every instance re-reads whether it is behind Cloudflare (the
/// instance that saved a change updates at once).
pub const TRUST_REFRESH: Duration = Duration::from_secs(30);

/// Cloudflare's address ranges the control plane uses: whom the edges
/// trust for `X-Forwarded-For`, whom a Cloudflare-only firewall admits,
/// whom the panel believes for `CF-Connecting-IP`.
///
/// The ranges in force (`crate::cloudflare::ranges::current`: the stored,
/// daily-fetched list, else the built-in one) as this instance last loaded
/// them.
#[must_use]
pub fn cloudflare_ranges(state: &AppState) -> Vec<IpNet> {
    state.cloudflare_ranges.get().nets.clone()
}

/// Cloudflare's ranges changed (a new fetched list; called on every
/// instance by `crate::cloudflare::ranges::listen`): every server's
/// document carries them (its hash changes, so every edge and firewall is
/// re-planned) and this instance's panel trust follows at once.
pub fn ranges_changed(state: &AppState) {
    let s = state.clone();
    tokio::spawn(async move {
        if let Err(e) = refresh_trust(&s).await {
            tracing::warn!(error = %e, "Cloudflare trust");
        }
    });
    super::kick_all(state);
}

/// Whether the instance is behind Cloudflare: some managed record is
/// proxied through a connection (decision n78), or the instance setting
/// says so (an explicit override for DNS kept at Cloudflare by hand).
#[must_use]
pub fn behind_cloudflare(settings: &db::RoutingSettings, proxied: &Proxied) -> bool {
    settings.behind_cloudflare || proxied.any_live()
}

/// Whether `host` is an sslip.io-style name (it embeds a server address).
#[must_use]
pub fn sslip_name(settings: &db::RoutingSettings, host: &str) -> bool {
    let suffix = settings.sslip_suffix.trim_matches('.');
    !suffix.is_empty() && host.ends_with(&format!(".{suffix}"))
}

/// Whether `host` counts as proxied by Cloudflare (orange cloud) for the
/// firewall's `auto` and the exposure report: a managed record's state at
/// Cloudflare (n78; a name meant to be proxied and not published yet
/// counts: no record reveals an address), and for a name Kubeify does not
/// manage, evidence that it resolves only to Cloudflare. sslip.io-style
/// names never are. The *Behind Cloudflare* setting does not make names
/// count (it only decides header trust).
#[must_use]
pub fn name_proxied(settings: &db::RoutingSettings, proxied: &Proxied, host: &str) -> bool {
    !sslip_name(settings, host) && proxied.counts_proxied(host)
}

/// Every HTTP(S) name `spec`'s edge answers: its routes (and www
/// aliases), the names it forwards (n60) and the control plane's.
/// `installer_only`: the installer's `--host` when visitors do not reach
/// it on ports 80/443 ([`installer_host_served`]): the edges keep its SNI
/// for the installer's Traefik, but it is not counted (live test
/// 2026-12-12, second run: it kept Auto off on every server).
#[must_use]
pub fn served_names(
    spec: &ServerRouting,
    settings: &db::RoutingSettings,
    proxied: &Proxied,
    here: &[String],
    installer_only: Option<&str>,
) -> Vec<ServedName> {
    let mut names: BTreeSet<String> = spec
        .routes
        .iter()
        .flat_map(kubeify_core::routing::HttpRoute::tls_names)
        .collect();
    let f = &spec.forwarding;
    names.extend(f.tls.iter().map(|t| t.hostname.clone()));
    names.extend(f.http.iter().chain(&f.relay).map(|h| h.hostname.clone()));
    if let Some(p) = &f.panel {
        names.extend(p.names.iter().cloned());
    }
    if let Some(cp) = &spec.control_plane {
        names.extend(cp.panel_domain.iter().cloned());
        names.extend(cp.panel_pending.iter().cloned());
        names.extend(cp.keep_sni.iter().cloned());
    }
    // Customer domains (n79) only ever arrive through Cloudflare.
    let customers: BTreeSet<String> = spec
        .routes
        .iter()
        .flat_map(|r| r.customer_hosts.iter().cloned())
        .chain(
            f.http
                .iter()
                .chain(&f.relay)
                .flat_map(|h| h.customer_hosts.iter().cloned()),
        )
        .filter(|h| !names.contains(h))
        .collect();
    if let Some(h) = installer_only {
        names.remove(h);
    }
    names
        .into_iter()
        .map(|h| ServedName {
            proxied: name_proxied(settings, proxied, &h),
            sslip: sslip_name(settings, &h),
            elsewhere: proxied.dns_elsewhere(&h, here),
            hostname: h,
        })
        .chain(customers.into_iter().map(|h| ServedName {
            hostname: h,
            proxied: true,
            sslip: false,
            elsewhere: Vec::new(),
        }))
        .collect()
}

/// Whether visitors reach the installer's `--host` (the public base URL's
/// host) on the edges' ports 80/443: only when the public base URL itself
/// is on 443 or 80. By default it names the bootstrap dashboard
/// (`https://host:8443`) and the join endpoint; on 443 the installer's
/// Traefik answers it with nothing but GitHub webhook deliveries, which
/// go to the public base URL (with its port).
#[must_use]
pub fn installer_host_served(state: &AppState) -> bool {
    public_base_port(state).is_some_and(|p| p == 443 || p == 80)
}

fn public_base_port(state: &AppState) -> Option<u16> {
    let url = state.config.server.public_base_url.as_deref()?;
    url::Url::parse(url).ok()?.port_or_known_default()
}

/// A server's origin protection: its setting, what decided, and the
/// section its routing document carries.
#[derive(Debug, Clone, Default)]
pub struct ServerOrigin {
    /// What [`kubeify_core::routing::origin::plan`] decided from.
    pub inputs: OriginInputs,
    /// The decision and the exposure list.
    pub plan: OriginPlan,
    /// The document's section (`None`: not behind Cloudflare and not
    /// forced on).
    pub section: Option<CloudflareOrigin>,
}

/// Decides `srv`'s origin protection from its document `spec` (built
/// without the section) and the database.
pub async fn server_origin(
    state: &AppState,
    conn: &mut PgConnection,
    srv: &kubeify_db::servers::Server,
    settings: &db::RoutingSettings,
    spec: &ServerRouting,
) -> Result<ServerOrigin, CoreError> {
    let mode = CloudflareOnly::parse(
        db::server_cloudflare_only(&mut *conn, srv.id)
            .await?
            .as_deref()
            .unwrap_or_default(),
    );
    let ranges = document_ranges(&cloudflare_ranges(state));
    let ranges_ok =
        ranges.iter().any(|r| !r.contains(':')) && ranges.iter().any(|r| r.contains(':'));
    let row = db::server_routing(&mut *conn, srv.id).await?;
    let deploy = &state.config.deploy;
    let web_ports = [
        format!("{}/tcp", deploy.edge_web_port),
        format!("{}/tcp", deploy.edge_websecure_port),
    ];
    let raw_ports: Vec<String> = row
        .as_ref()
        .map(|r| {
            r.published
                .iter()
                .filter(|p| !web_ports.contains(p))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let database_domains = db::database_domains_on_server(&mut *conn, srv.id)
        .await?
        .into_iter()
        .map(|(_, _, _, h)| h)
        .collect();
    let capable = kubeify_db::servers::with_capability(&mut *conn, CLOUDFLARE_ORIGIN_CAPABILITY)
        .await?
        .contains(&srv.id);
    let kubernetes_node = db::cluster_node_servers(&mut *conn)
        .await?
        .contains(&srv.id);
    let firewall_managed = kubeify_db::mesh::network_status(&mut *conn, srv.id)
        .await?
        .and_then(|s| s.firewall_status)
        .and_then(|v| v["managed"].as_bool());
    let control_plane = srv.is_control_plane.then(|| ControlPlaneInputs {
        // Unknown until the agent reported an applied revision: refusing
        // then is the safe side (the join endpoint may share 443).
        edge_owns_443: row
            .as_ref()
            .filter(|r| r.applied_at.is_some())
            .map(|r| !r.front_door),
    });
    let proxied = Proxied::load_all(&mut *conn).await?;
    // This server's addresses (what its DNS would show).
    let mut here: Vec<String> = crate::routing::public_address(state, srv.id)
        .await
        .map(|a| a.to_string())
        .into_iter()
        .collect();
    if let Some(r) = row.as_ref().and_then(|r| r.public_address.clone()) {
        here.push(r);
    }
    let installer = crate::routing::public_base_host(state).filter(|h| {
        Some(h) != settings.panel_domain.as_ref()
            && Some(h) != settings.panel_domain_pending.as_ref()
    });
    let served = installer_host_served(state);
    let installer_host = installer
        .as_ref()
        .filter(|_| srv.is_control_plane)
        .map(|h| InstallerHost {
            hostname: h.clone(),
            port: public_base_port(state).unwrap_or(443),
            served,
            proxied: name_proxied(settings, &proxied, h),
        });
    let inputs = OriginInputs {
        mode,
        behind_cloudflare: behind_cloudflare(settings, &proxied),
        ranges_ok,
        names: served_names(
            spec,
            settings,
            &proxied,
            &here,
            installer.as_deref().filter(|_| !served),
        ),
        raw_ports,
        database_domains,
        control_plane,
        installer_host,
        kubernetes_node,
        agent_capable: capable,
        firewall_managed,
    };
    let plan = kubeify_core::routing::origin::plan(&inputs);
    let (client_auth, client_auth_groups) = client_auth_names(state, spec, &proxied);
    let section = (inputs.behind_cloudflare || mode == CloudflareOnly::On)
        .then(|| CloudflareOrigin {
            ranges,
            firewall_only: plan.firewall_only,
            origin_pull_ca: (!client_auth.is_empty())
                .then(|| crate::cloudflare::dns::origin_pull_ca(state)),
            client_auth,
            client_auth_groups,
        })
        .filter(|c| c.validate().is_ok());
    Ok(ServerOrigin {
        inputs,
        plan,
        section,
    })
}

/// The names `spec`'s edge terminates TLS for (its routes, their www
/// aliases, the names it relays) whose requests must carry a Cloudflare
/// client certificate (decision n78; `cloudflare.authenticated_origin_pulls`):
/// those checked against Cloudflare's shared CA alone (`client_auth`) and
/// groups per CA bundle (Kubeify's own per-zone CA, with the shared one
/// while it deploys). Names passed through to their owner (n60) are not
/// listed: the owner's edge asks for the certificate end to end.
///
/// Customer domains (n79) ride on their origin domain's router (Cloudflare
/// connects with the origin's name as SNI and the customer's as `Host`);
/// they are listed with an origin that is, in its group, so the router
/// keeps the requirement (Traefik attaches it only when every `Host` of a
/// router is listed). Which certificate their requests present is not
/// documented, so such an origin also accepts Cloudflare's shared one.
#[must_use]
pub fn client_auth_names(
    state: &AppState,
    spec: &ServerRouting,
    proxied: &Proxied,
) -> (Vec<String>, Vec<ClientAuthGroup>) {
    if !state.config.cloudflare.authenticated_origin_pulls {
        return (Vec::new(), Vec::new());
    }
    let shared = crate::cloudflare::dns::origin_pull_ca(state);
    split_groups(
        client_auth_list(spec, |h, customers| proxied.client_auth_cas(h, customers)),
        &shared,
    )
}

/// Names by the CAs they require (empty lists left out).
type ByCas = std::collections::BTreeMap<Vec<AopCa>, BTreeSet<String>>;

/// [`client_auth_names`] for a given test (`requires(host, carries
/// customer domains)` → the CAs to trust).
fn client_auth_list(spec: &ServerRouting, requires: impl Fn(&str, bool) -> Vec<AopCa>) -> ByCas {
    let mut out: ByCas = ByCas::new();
    let mut add = |cas: Vec<AopCa>, names: &mut dyn Iterator<Item = String>| {
        if !cas.is_empty() {
            out.entry(cas).or_default().extend(names);
        }
    };
    for r in &spec.routes {
        for h in r.tls_names() {
            let origin = h == r.hostname && !r.customer_hosts.is_empty();
            let cas = requires(&h, origin);
            if origin {
                add(
                    cas,
                    &mut std::iter::once(h.clone()).chain(r.customer_hosts.iter().cloned()),
                );
            } else {
                add(cas, &mut std::iter::once(h));
            }
        }
    }
    for h in &spec.forwarding.relay {
        let cas = requires(&h.hostname, !h.customer_hosts.is_empty());
        add(
            cas,
            &mut std::iter::once(h.hostname.clone()).chain(h.customer_hosts.iter().cloned()),
        );
    }
    out
}

/// The shared-CA list and the CA-bundle groups. A name required twice
/// (an alias of one route that is another's name) keeps its first list.
/// Past the document's limit a router loses the requirement (its names are
/// no longer all listed) rather than the whole section failing.
fn split_groups(by: ByCas, shared_ca: &str) -> (Vec<String>, Vec<ClientAuthGroup>) {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut budget = kubeify_core::routing::origin::MAX_CLIENT_AUTH;
    let mut shared = Vec::new();
    let mut groups = Vec::new();
    for (cas, names) in by {
        let names: Vec<String> = names
            .into_iter()
            .filter(|n| seen.insert(n.clone()))
            .take(budget)
            .collect();
        budget -= names.len();
        if names.is_empty() {
            continue;
        }
        if cas == [AopCa::Shared] {
            shared = names;
            continue;
        }
        let ca: String = cas
            .iter()
            .map(|c| match c {
                AopCa::Own(pem) => pem.clone(),
                AopCa::Shared => shared_ca.to_owned(),
            })
            .collect();
        groups.push(ClientAuthGroup { ca, hosts: names });
    }
    (shared, groups)
}

/// What reveals the instance (rather than one server): the panel domain
/// and the ingress host name not proxied, sslip.io-style names on.
#[must_use]
pub fn instance_findings(settings: &db::RoutingSettings, proxied: &Proxied) -> Vec<OriginFinding> {
    let mut out = Vec::new();
    let finding = |kind: &str, subject: &str, message: String| OriginFinding {
        kind: kind.into(),
        subject: subject.into(),
        message,
    };
    if let Some(p) = &settings.panel_domain
        && !name_proxied(settings, proxied, p)
    {
        out.push(finding(
            "panel_unproxied",
            p,
            format!("The dashboard domain {p} points directly to the main Kubeify servers instead of going through Cloudflare."),
        ));
    }
    if let Some(h) = &settings.ingress_hostname
        && !name_proxied(settings, proxied, h)
    {
        out.push(finding(
            "ingress_unproxied",
            h,
            format!("the ingress host name {h} is not proxied by Cloudflare: its records list the servers' addresses. Kubeify's proxied names point at the servers directly, not through it; turn its proxy on to hide them (names outside your Cloudflare account that CNAME to it would then stop working)"),
        ));
    }
    if settings.sslip_enabled {
        out.push(finding(
            "sslip_enabled",
            &settings.sslip_suffix,
            "sslip.io-style names are on: generated names contain the servers' addresses and cannot go through Cloudflare".into(),
        ));
    }
    out
}

/// Reads whether the instance is behind Cloudflare and sets this
/// instance's [`crate::http::rate_limit::CloudflareTrust`]. After a change,
/// call it once the change is committed.
pub async fn refresh_trust(state: &AppState) -> Result<(), CoreError> {
    state
        .cloudflare_trust
        .refresh(async {
            let settings = db::settings(&state.pool).await?;
            let proxied = Proxied::load(&state.pool).await?;
            Ok::<_, CoreError>(if behind_cloudflare(&settings, &proxied) {
                cloudflare_ranges(state)
            } else {
                Vec::new()
            })
        })
        .await
}

/// Keeps this instance's panel trust current (every instance runs it).
pub fn start(state: &AppState, stop: &CancellationToken) -> JoinHandle<()> {
    let state = state.clone();
    let stop = stop.clone();
    tokio::spawn(async move {
        loop {
            if let Err(e) = refresh_trust(&state).await {
                tracing::debug!(error = %e, "Cloudflare trust refresh");
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(TRUST_REFRESH) => {}
            }
        }
    })
}

/// Whether a server's setting may be `on` (see
/// [`kubeify_core::routing::origin::on_refused`]).
pub async fn refuse_on(
    state: &AppState,
    server: ServerId,
) -> Result<Option<OriginFinding>, CoreError> {
    let mut conn = state
        .pool
        .acquire()
        .await
        .map_err(kubeify_db::DbError::from)?;
    let doc = super::document(state, &mut conn, server).await?;
    Ok(kubeify_core::routing::origin::on_refused(
        &doc.origin.inputs,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubeify_core::routing::model::{
        ControlPlaneRouting, Forwarding, HttpForward, PanelForward, TlsForward,
    };

    fn settings(behind: bool) -> db::RoutingSettings {
        db::RoutingSettings {
            panel_domain: Some("panel.example.com".into()),
            panel_domain_pending: None,
            bootstrap_disabled: false,
            preview_base_domain: None,
            sslip_enabled: true,
            sslip_suffix: "sslip.io".into(),
            route_from_any_server: true,
            ingress_hostname: Some("ingress.example.com".into()),
            behind_cloudflare: behind,
        }
    }

    /// Every name the edge answers counts: its own (and aliases), the
    /// forwarded ones (n60), the panel's; sslip.io-style names are never
    /// proxied.
    #[test]
    fn served_names_cover_routes_forwards_and_the_panel() {
        let spec = ServerRouting {
            control_plane: Some(ControlPlaneRouting {
                panel_domain: Some("panel.example.com".into()),
                keep_sni: vec!["hooks.example.com".into()],
                ..ControlPlaneRouting::default()
            }),
            forwarding: Forwarding {
                tls: vec![TlsForward {
                    hostname: "*.apps.example.com".into(),
                    peer: "p".into(),
                    restricted: false,
                }],
                http: vec![HttpForward {
                    hostname: "web.203-0-113-7.sslip.io".into(),
                    path_prefix: "/".into(),
                    https_redirect: false,
                    peer: "p".into(),
                    restricted: false,
                    customer_hosts: Vec::new(),
                }],
                panel: Some(PanelForward {
                    names: vec!["panel.example.com".into()],
                    peers: vec!["p".into()],
                }),
                ..Forwarding::default()
            },
            ..ServerRouting::default()
        };
        // Names Kubeify does not manage count as proxied on evidence only
        // (Sol #13), never because of the setting.
        let now = time::OffsetDateTime::now_utc();
        let evidence = Proxied::default().with_evidence([
            ("*.apps.example.com".to_owned(), true, now),
            ("web.203-0-113-7.sslip.io".to_owned(), true, now),
        ]);
        let names = served_names(&spec, &settings(true), &evidence, &[], None);
        let hosts: Vec<&str> = names.iter().map(|n| n.hostname.as_str()).collect();
        assert_eq!(
            hosts,
            [
                "*.apps.example.com",
                "hooks.example.com",
                "panel.example.com",
                "web.203-0-113-7.sslip.io"
            ]
        );
        assert!(names[0].proxied && !names[0].sslip);
        assert!(!names[3].proxied && names[3].sslip);
        assert!(
            served_names(&spec, &settings(false), &Proxied::default(), &[], None)
                .iter()
                .all(|n| !n.proxied)
        );
    }

    /// Customer domains keep their origin router's client certificate
    /// requirement (n79 on n78): listed with an origin that requires it.
    #[test]
    fn customer_domains_follow_their_origin_into_client_auth() {
        use kubeify_core::routing::model::HttpRoute;
        let route = |host: &str, customers: &[&str]| -> HttpRoute {
            serde_json::from_value(serde_json::json!({
                "id": host, "key": host, "hostname": host, "path_prefix": "/",
                "strip_prefix": false, "target_port": 80, "https_redirect": true,
                "www_redirect": "none", "request_headers": {}, "response_headers": {},
                "basic_auth": [], "ip_allowlist": [], "rate_limit": null,
                "customer_hosts": customers,
            }))
            .unwrap()
        };
        let spec = ServerRouting {
            routes: vec![
                route("shop.example.com", &["store.alice.test"]),
                route("grey.example.com", &["store.bob.test"]),
            ],
            forwarding: Forwarding {
                relay: vec![HttpForward {
                    hostname: "relay.example.com".into(),
                    path_prefix: "/api".into(),
                    https_redirect: true,
                    peer: "p".into(),
                    restricted: false,
                    customer_hosts: vec!["api.carol.test".into()],
                }],
                ..Forwarding::default()
            },
            ..ServerRouting::default()
        };
        let requires = |h: &str, customers: bool| -> Vec<AopCa> {
            match h {
                "shop.example.com" | "relay.example.com" if customers => {
                    vec![AopCa::Own("OWN".into()), AopCa::Shared]
                }
                "shop.example.com" | "relay.example.com" => vec![AopCa::Own("OWN".into())],
                _ => Vec::new(),
            }
        };
        let (shared, groups) = split_groups(client_auth_list(&spec, requires), "SHARED");
        assert!(shared.is_empty());
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].ca, "OWNSHARED");
        assert_eq!(
            groups[0].hosts,
            [
                "api.carol.test",
                "relay.example.com",
                "shop.example.com",
                "store.alice.test"
            ]
        );
        let (shared, groups) = split_groups(
            client_auth_list(&spec, |h, _| {
                if h == "shop.example.com" {
                    vec![AopCa::Shared]
                } else {
                    Vec::new()
                }
            }),
            "SHARED",
        );
        assert_eq!(shared, ["shop.example.com", "store.alice.test"]);
        assert!(groups.is_empty());
        assert!(client_auth_list(&spec, |_, _| Vec::new()).is_empty());
    }

    #[test]
    fn instance_findings_name_what_reveals_the_servers() {
        let kinds = |s: &db::RoutingSettings| -> Vec<String> {
            instance_findings(s, &Proxied::default())
                .into_iter()
                .map(|f| f.kind)
                .collect()
        };
        assert_eq!(
            kinds(&settings(false)),
            ["panel_unproxied", "ingress_unproxied", "sslip_enabled"]
        );
        // Sol #13: the setting alone is no evidence.
        assert_eq!(
            kinds(&settings(true)),
            ["panel_unproxied", "ingress_unproxied", "sslip_enabled"]
        );
        let mut s = settings(true);
        s.panel_domain = Some("x.1-2-3-4.sslip.io".into());
        s.sslip_enabled = false;
        s.ingress_hostname = None;
        assert_eq!(kinds(&s), ["panel_unproxied"]);
    }
}
