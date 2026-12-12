//! Authenticated Origin Pulls (decision n78) against the pinned edge
//! Traefik: a name Cloudflare proxies (in the document's `client_auth`)
//! accepts only TLS connections that present a client certificate signed
//! by the origin-pull CA (here a test CA standing in for Cloudflare's, as
//! `cloudflare.origin_pull_ca_file` would); a grey-cloud name on the same
//! edge, and the edge's catch-all, keep accepting everyone. Through a
//! second edge that passes the name's TLS through to its owner over the
//! mesh (route from any server, n60) the certificate is checked end to end
//! by the owner. A customer domain (Cloudflare for SaaS, n79) rides on the
//! proxied name's router: Cloudflare connects with the origin's name as SNI
//! and the customer's as `Host`, and the requirement holds for it too (the
//! customer name is in `client_auth` with its origin), directly and passed
//! through. A name in a group of its own (`client_auth_groups`: Kubeify's
//! per-zone CA for per-hostname Authenticated Origin Pulls) accepts only
//! the client certificate Kubeify generated for it
//! (`cloudflare::aop::generate`), not the shared one. A customer domain
//! on such an origin is in the origin's group with both CAs (the group's
//! bundle: which certificate Cloudflare presents on the custom origin is
//! not documented, `routing::origin::client_auth_names`): Kubeify's and
//! the shared certificate pass, nothing else. The routers, TLS options and
//! static arguments are the product's own.
//! Needs Docker; skipped without the CLI.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::print_stderr, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use kubeify_agent::docker::edge::{Layout, MeshLayout, traefik_args};
use kubeify_core::routing::forward::{self, OwnedRoute};
use kubeify_core::routing::model::{Forwarding, MeshIngress, Peer};
use kubeify_core::routing::origin::CloudflareOrigin;
use kubeify_core::routing::traefik as render;
use kubeify_core::routing::{HttpRoute, ServerRouting, Upstream, WwwRedirect};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker").args(args).output().unwrap();
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

fn must(args: &[&str]) -> String {
    let (ok, out) = docker(args);
    assert!(ok, "docker {args:?}: {out}");
    out
}

struct Cleanup {
    containers: Vec<String>,
    networks: Vec<String>,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        for c in &self.containers {
            let _ = docker(&["rm", "-f", c]);
        }
        for n in &self.networks {
            let _ = docker(&["network", "rm", n]);
        }
    }
}

/// A network with a `/24` of its own (`10.<second>.x.0/24`); its prefix.
fn network(name: &str, second: u8) -> String {
    let seed = uuid::Uuid::now_v7().as_u128();
    for i in 0..20_u128 {
        let x = ((seed >> 8) + i * 37) % 250 + 2;
        let subnet = format!("10.{second}.{x}.0/24");
        if docker(&["network", "create", "--subnet", &subnet, name]).0 {
            return subnet.trim_end_matches(".0/24").to_owned();
        }
    }
    panic!("no free 10.{second}.x.0/24 subnet");
}

/// Creates an edge publishing 443 on localhost, loads `files`, joins the
/// mesh at `mesh_ip` and starts it; returns the published port.
fn start_edge(
    name: &str,
    layout: &Layout,
    network: &str,
    mesh: (&str, &str),
    files: &[(&str, String)],
) -> u16 {
    let mut args: Vec<String> = [
        "create",
        "--name",
        name,
        "--network",
        network,
        "-p",
        "127.0.0.1::443",
        kubeify_server::config::DEFAULT_EDGE_IMAGE,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    args.extend(traefik_args(layout));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    must(&refs);
    must(&["network", "connect", "--ip", mesh.1, mesh.0, name]);
    let tmp = tempfile::tempdir().unwrap();
    let dynamic = tmp.path().join("dynamic");
    std::fs::create_dir_all(&dynamic).unwrap();
    for (f, body) in files {
        std::fs::write(dynamic.join(f), body).unwrap();
    }
    must(&[
        "cp",
        &format!("{}/.", tmp.path().display()),
        &format!("{name}:/etc/kubeify-edge/"),
    ]);
    must(&["start", name]);
    let out = must(&["port", name, "443/tcp"]);
    out.lines()
        .find_map(|l| l.strip_prefix("127.0.0.1:"))
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("published port: {out}"))
}

fn route(id: &str, host: &str) -> HttpRoute {
    HttpRoute {
        id: id.into(),
        key: "app".into(),
        network: String::new(),
        hostname: host.into(),
        path_prefix: "/".into(),
        strip_prefix: false,
        target_port: 80,
        https_redirect: false,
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

/// A CA and a client certificate it signed (PEM: CA, client chain + key).
fn ca_and_client(name: &str) -> (String, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name.push(DnType::CommonName, name);
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, &ca_key);
    let key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.distinguished_name
        .push(DnType::CommonName, format!("{name} client"));
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    (
        ca_cert.pem(),
        format!("{}{}", cert.pem(), key.serialize_pem()),
    )
}

/// `GET https://<host>/` at the edge's published port, with `identity`
/// (PEM certificate and key) as the client certificate: the status, or the
/// error.
async fn get(host: &str, port: u16, identity: Option<&str>) -> Result<u16, String> {
    get_as(host, None, port, identity).await.map(|(s, _)| s)
}

/// Like [`get`], with SNI `sni` and the `Host` header `host` (a custom
/// origin request of Cloudflare for SaaS): the status and the body.
async fn get_as(
    sni: &str,
    host: Option<&str>,
    port: u16,
    identity: Option<&str>,
) -> Result<(u16, String), String> {
    let mut b = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .timeout(Duration::from_secs(10))
        .resolve(sni, SocketAddr::from(([127, 0, 0, 1], port)));
    if let Some(id) = identity {
        b = b.identity(reqwest::Identity::from_pem(id.as_bytes()).unwrap());
    }
    let mut req = b.build().unwrap().get(format!("https://{sni}:{port}/"));
    if let Some(h) = host {
        req = req.header(reqwest::header::HOST, h);
    }
    let r = req.send().await.map_err(|e| format!("{e:?}"))?;
    let status = r.status().as_u16();
    Ok((status, r.text().await.unwrap_or_default()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxied_names_require_cloudflares_client_certificate() {
    if Command::new("docker").arg("version").output().is_err() {
        eprintln!("docker CLI unavailable; skipping");
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tag = &uuid::Uuid::now_v7().simple().to_string()[20..];
    let (net, mesh, edge, edge_b, app) = (
        format!("kaop-{tag}"),
        format!("kaop-mesh-{tag}"),
        format!("kaop-edge-{tag}"),
        format!("kaop-edge-b-{tag}"),
        format!("kaop-whoami-{tag}"),
    );
    let mut cleanup = Cleanup {
        containers: vec![edge.clone(), edge_b.clone(), app.clone()],
        networks: Vec::new(),
    };
    must(&["network", "create", &net]);
    cleanup.networks.push(net.clone());
    let mesh_base = network(&mesh, 252);
    cleanup.networks.push(mesh.clone());
    let a_mesh: std::net::IpAddr = format!("{mesh_base}.10").parse().unwrap();
    let b_mesh: std::net::IpAddr = format!("{mesh_base}.11").parse().unwrap();
    let trusted = vec![format!("{a_mesh}/32"), format!("{b_mesh}/32")];
    must(&[
        "run",
        "-d",
        "--name",
        &app,
        "--network",
        &net,
        "mirror.gcr.io/traefik/whoami:v1.11.0",
    ]);

    let (ca, client) = ca_and_client("Test origin pull CA");
    let (_, stranger) = ca_and_client("Someone else");
    // Kubeify's own per-zone client certificate (Opus M5).
    let own = kubeify_server::cloudflare::aop::generate("abcde12345", "example.com").unwrap();
    let own_client = format!("{}{}", own.leaf_pem, own.key_pem.as_str());
    // Sol H4: what the control plane requires for a name with someone
    // else's per-hostname association (Cloudflare presents *that*
    // certificate for it) next to one with Kubeify's own, from the managed
    // state (`Proxied::client_auth_cas`, what `client_auth_names` builds
    // the document from): nothing for the foreign one.
    let proxied = foreign_and_own(&own.ca_pem);
    assert!(
        proxied
            .client_auth_cas("foreign.example.com", false)
            .is_empty()
    );
    assert!(
        proxied
            .client_auth_cas("foreign.example.com", true)
            .is_empty()
    );
    assert!(proxied.trust_conflict("foreign.example.com"));
    assert_eq!(
        proxied.client_auth_cas("own.example.com", false),
        [kubeify_server::cloudflare::proxied::AopCa::Own(
            own.ca_pem.clone()
        )]
    );
    let cloudflare = CloudflareOrigin {
        ranges: vec!["198.41.128.0/17".into()],
        firewall_only: false,
        // The control plane lists a customer domain with its origin
        // (`routing::origin::client_auth_names`).
        client_auth: vec!["proxied.example.com".into(), "store.alice.test".into()],
        origin_pull_ca: Some(ca.clone()),
        client_auth_groups: vec![
            kubeify_core::routing::origin::ClientAuthGroup {
                ca: own.ca_pem.clone(),
                hosts: vec!["own.example.com".into()],
            },
            // An origin of customer domains with Kubeify's own CA: both
            // CAs for it and its customer names.
            kubeify_core::routing::origin::ClientAuthGroup {
                ca: format!("{}{ca}", own.ca_pem),
                hosts: vec!["ownsaas.example.com".into(), "shop.bob.test".into()],
            },
        ],
    };
    cloudflare.validate().unwrap();
    let spec = ServerRouting {
        routes: vec![
            HttpRoute {
                customer_hosts: vec!["store.alice.test".into()],
                ..route("dproxied", "proxied.example.com")
            },
            route("dgrey", "grey.example.com"),
            route("down", "own.example.com"),
            route("dforeign", "foreign.example.com"),
            HttpRoute {
                customer_hosts: vec!["shop.bob.test".into()],
                ..route("downsaas", "ownsaas.example.com")
            },
        ],
        mesh: Some(MeshIngress {
            address: a_mesh,
            trusted: trusted.clone(),
        }),
        cloudflare: Some(cloudflare.clone()),
        ..ServerRouting::default()
    };
    // Edge B owns nothing: it passes A's names through (n60). The
    // client-certificate requirement is not its to apply (it does not
    // terminate TLS for them).
    let owned: Vec<OwnedRoute> = ["proxied.example.com", "grey.example.com"]
        .iter()
        .map(|h| OwnedRoute {
            owner: "srv-a".into(),
            hostname: (*h).to_owned(),
            path_prefix: "/".into(),
            https_redirect: false,
            www_redirect: WwwRedirect::None,
            restricted: false,
            customer_hosts: if *h == "proxied.example.com" {
                vec!["store.alice.test".into()]
            } else {
                Vec::new()
            },
        })
        .collect();
    let plan = forward::plan(
        "srv-b",
        &owned,
        &std::collections::BTreeSet::from(["srv-a".to_owned(), "srv-b".to_owned()]),
    );
    let spec_b = ServerRouting {
        mesh: Some(MeshIngress {
            address: b_mesh,
            trusted: trusted.clone(),
        }),
        forwarding: Forwarding {
            peers: vec![Peer {
                key: "srv-a".into(),
                address: a_mesh,
            }],
            tls: plan.tls,
            http: plan.http,
            relay: plan.relay,
            panel: None,
        },
        cloudflare: Some(CloudflareOrigin {
            client_auth: Vec::new(),
            origin_pull_ca: None,
            client_auth_groups: Vec::new(),
            ..cloudflare.clone()
        }),
        ..ServerRouting::default()
    };
    let services = serde_json::json!({"http": {"services": render::http_services(
        "app", &[(80, Upstream::default())], std::slice::from_ref(&app))}});
    let layout = |ip: std::net::IpAddr| Layout {
        http: true,
        web: 80,
        websecure: Some(443),
        mesh: Some(MeshLayout {
            address: ip,
            trusted: trusted.clone(),
        }),
        cloudflare: cloudflare.ranges.clone(),
        ..Layout::default()
    };
    let port = start_edge(
        &edge,
        &layout(a_mesh),
        &net,
        (&mesh, &a_mesh.to_string()),
        &[
            (
                "kubeify-routing.yml",
                render::to_file(&render::edge_routing(&spec, None)),
            ),
            ("app.yml", render::to_file(&services)),
        ],
    );
    let port_b = start_edge(
        &edge_b,
        &layout(b_mesh),
        &net,
        (&mesh, &b_mesh.to_string()),
        &[(
            "kubeify-routing.yml",
            render::to_file(&render::edge_routing(&spec_b, None)),
        )],
    );

    // The grey name answers everyone (retried while Traefik loads).
    let mut grey = Err(String::new());
    for _ in 0..50 {
        grey = get("grey.example.com", port, None).await;
        if grey == Ok(200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(grey, Ok(200), "grey name without a client certificate");
    // The TLS options are loaded (no error on the routers).
    let routers = must(&[
        "exec",
        &edge,
        "wget",
        "-q",
        "-O",
        "-",
        "http://127.0.0.1:9180/api/http/routers/d-dproxied-tls@file",
    ]);
    assert!(
        routers.contains(render::CLOUDFLARE_CLIENT_AUTH) && !routers.contains("\"error\""),
        "{routers}"
    );

    // The proxied name: only with the origin-pull CA's client certificate.
    let mut with = Err(String::new());
    for _ in 0..20 {
        with = get("proxied.example.com", port, Some(&client)).await;
        if with == Ok(200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(with, Ok(200), "proxied name with Cloudflare's certificate");
    let without = get("proxied.example.com", port, None).await;
    assert!(
        without.is_err(),
        "proxied name without a certificate: {without:?}"
    );
    let wrong = get("proxied.example.com", port, Some(&stranger)).await;
    assert!(
        wrong.is_err(),
        "proxied name with another CA's certificate: {wrong:?}"
    );
    // A customer domain through the custom origin (SNI = the origin's
    // name, Host = the customer's): the app sees the customer's name, only
    // with Cloudflare's certificate.
    let customer = get_as(
        "proxied.example.com",
        Some("store.alice.test"),
        port,
        Some(&client),
    )
    .await;
    assert!(
        matches!(&customer, Ok((200, body)) if body.contains("Host: store.alice.test")),
        "customer domain with Cloudflare's certificate: {customer:?}"
    );
    let customer_without =
        get_as("proxied.example.com", Some("store.alice.test"), port, None).await;
    assert!(
        customer_without.is_err(),
        "customer domain without a certificate: {customer_without:?}"
    );
    // Its own name as SNI (no custom origin) asks for the certificate too.
    let direct = get("store.alice.test", port, None).await;
    assert!(direct.is_err(), "customer name as SNI: {direct:?}");
    assert_eq!(get("store.alice.test", port, Some(&client)).await, Ok(200));
    // Kubeify's own CA: only its own client certificate passes.
    assert_eq!(
        get("own.example.com", port, Some(&own_client)).await,
        Ok(200),
        "own name with Kubeify's certificate"
    );
    let shared_on_own = get("own.example.com", port, Some(&client)).await;
    assert!(
        shared_on_own.is_err(),
        "own name with the shared certificate: {shared_on_own:?}"
    );
    assert!(get("own.example.com", port, None).await.is_err());
    // And it does not open the shared-CA name.
    let own_on_shared = get("proxied.example.com", port, Some(&own_client)).await;
    assert!(own_on_shared.is_err(), "{own_on_shared:?}");
    // A customer domain on an origin with Kubeify's own CA (custom origin:
    // SNI the origin's name, Host the customer's): Kubeify's certificate
    // and Cloudflare's shared one pass, another CA's or none does not.
    for (who, id) in [("own", &own_client), ("shared", &client)] {
        let r = get_as("ownsaas.example.com", Some("shop.bob.test"), port, Some(id)).await;
        assert!(
            matches!(&r, Ok((200, body)) if body.contains("Host: shop.bob.test")),
            "customer domain on an own-CA origin with the {who} certificate: {r:?}"
        );
    }
    let r = get_as(
        "ownsaas.example.com",
        Some("shop.bob.test"),
        port,
        Some(&stranger),
    )
    .await;
    assert!(
        r.is_err(),
        "customer domain with another CA's certificate: {r:?}"
    );
    let r = get_as("ownsaas.example.com", Some("shop.bob.test"), port, None).await;
    assert!(r.is_err(), "customer domain without a certificate: {r:?}");
    assert!(get("shop.bob.test", port, None).await.is_err());
    assert_eq!(get("shop.bob.test", port, Some(&own_client)).await, Ok(200));
    // Sol H4: the name with someone else's association is not in the
    // document's lists, so the edge requires no client certificate for it:
    // the certificate Cloudflare presents there (another CA's, here
    // `stranger`) passes, as does none.
    assert!(
        !cloudflare
            .client_auth
            .contains(&"foreign.example.com".to_owned())
            && !cloudflare
                .client_auth_groups
                .iter()
                .any(|g| g.hosts.contains(&"foreign.example.com".to_owned()))
    );
    assert_eq!(
        get("foreign.example.com", port, Some(&stranger)).await,
        Ok(200),
        "foreign association: the other certificate passes"
    );
    assert_eq!(get("foreign.example.com", port, None).await, Ok(200));
    // Still served for grey names and unknown ones (the catch-all's
    // default options) without a certificate.
    assert_eq!(get("grey.example.com", port, None).await, Ok(200));
    let unknown = get("unknown.example.com", port, None).await;
    assert!(matches!(unknown, Ok(404)), "{unknown:?}");

    // Through edge B (TLS passed through to A's meshsecure): A checks the
    // certificate end to end.
    let mut via_b = Err(String::new());
    for _ in 0..30 {
        via_b = get("proxied.example.com", port_b, Some(&client)).await;
        if via_b == Ok(200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(
        via_b,
        Ok(200),
        "passed through with Cloudflare's certificate"
    );
    let without_b = get("proxied.example.com", port_b, None).await;
    assert!(
        without_b.is_err(),
        "passed through without a certificate: {without_b:?}"
    );
    let wrong_b = get("proxied.example.com", port_b, Some(&stranger)).await;
    assert!(wrong_b.is_err(), "{wrong_b:?}");
    let customer_b = get_as(
        "proxied.example.com",
        Some("store.alice.test"),
        port_b,
        Some(&client),
    )
    .await;
    assert!(
        matches!(&customer_b, Ok((200, body)) if body.contains("Host: store.alice.test")),
        "customer domain passed through: {customer_b:?}"
    );
    let customer_b_without = get_as(
        "proxied.example.com",
        Some("store.alice.test"),
        port_b,
        None,
    )
    .await;
    assert!(customer_b_without.is_err(), "{customer_b_without:?}");
    assert_eq!(get("grey.example.com", port_b, None).await, Ok(200));
}

/// A managed proxied name with someone else's per-hostname association
/// (`foreign.example.com`) and one with Kubeify's own, active
/// (`own.example.com`), in a zone with global AOP on and read as active.
fn foreign_and_own(own_ca: &str) -> kubeify_server::cloudflare::proxied::Proxied {
    use kubeify_db::cloudflare_dns::{DnsName, ZoneState};
    use serde_json::json;
    use time::OffsetDateTime;
    let row = |host: &str| DnsName {
        hostname: host.into(),
        kind: "domain".into(),
        org_id: None,
        domain_id: None,
        connection_id: uuid::Uuid::nil(),
        zone_id: "z".into(),
        zone_name: "example.com".into(),
        proxied: true,
        desired: json!([]),
        state: "ok".into(),
        detail: None,
        records: json!([{"id": "1", "type": "A", "content": "203.0.113.7", "proxied": true}]),
        proxied_live: true,
        conflicts: json!([]),
        take_over_ids: json!([]),
        keep_proxied: false,
        cert_mode: "origin_ca".into(),
        synced_at: None,
        created_at: OffsetDateTime::UNIX_EPOCH,
        updated_at: OffsetDateTime::UNIX_EPOCH,
        authority: true,
        adopted_grey: false,
        proxied_off_at: None,
        wildcard_overlap: json!([]),
        wildcard_approved: json!([]),
        aop_take_over: None,
    };
    let zone = ZoneState {
        zone_id: "z".into(),
        connection_id: uuid::Uuid::nil(),
        zone_name: "example.com".into(),
        aop: "on".into(),
        aop_detail: None,
        ssl_mode: Some("strict".into()),
        ruleset_id: None,
        rules: json!([]),
        rules_state: "ok".into(),
        rules_detail: None,
        updated_at: OffsetDateTime::now_utc(),
        refreshed_at: Some(OffsetDateTime::now_utc()),
        aop_mode: "own".into(),
        aop_ca: Some(own_ca.to_owned()),
        aop_certs: json!([]),
        aop_hosts: json!({
            "foreign.example.com": {"cert": "", "status": "foreign", "foreign": "ext-aopc1"},
            "own.example.com": {"cert": "aopc1", "status": "active"},
        }),
        rules_verified_at: None,
        ssl_overrides: "none".into(),
        zone_status: Some("active".into()),
        zone_status_at: Some(OffsetDateTime::now_utc()),
        strict_blocked: false,
        inactive_blocked: false,
        overrides_checked_at: None,
    };
    kubeify_server::cloudflare::proxied::Proxied::from_rows(&[
        row("foreign.example.com"),
        row("own.example.com"),
    ])
    .with_zones(&[zone])
}
