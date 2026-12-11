//! Route from any server (decision n60): which of the other servers'
//! domains an edge forwards, and to whom. Pure; the control plane calls
//! [`plan`] for every server it builds a routing document for.
//!
//! ```text
//!  client ─▶ edge X :443 ─ TCP router HostSNI(name) ─(TLS passthrough, PROXY v2)─▶ owner :8451 meshsecure
//!                                                                                    └─ local HTTPS routers
//!  client ─▶ edge X :80  ─ HTTP router Host(name)+path ─(HTTP, X-Forwarded-For)───▶ owner :8450 meshweb
//!                          (or the HTTPS redirect, answered by X itself)              └─ local routers, no redirect
//! ```
//!
//! **One TLS terminator per name.** A host name whose routes live on more
//! than one server (different path prefixes) is terminated by its
//! *primary*: the owner of its shortest path prefix (ties: the smallest
//! server ID). Every other edge passes the name through to the primary,
//! which serves its own paths and relays the others' paths as HTTP to their
//! owner's `meshweb` ([`Forwarding::relay`]). A www alias is a TLS name of
//! its own (its routes are the alias redirects).
//!
//! **No loops.** Forwarding routers exist only on the public entrypoints
//! (`web`, `websecure`); the mesh entrypoints (`meshweb`, `meshsecure`)
//! carry this server's own routers only, and a relay goes from the primary
//! to an owner's `meshweb`, which never forwards. So a request crosses the
//! mesh at most twice and can never come back.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{HttpForward, TlsForward, WwwRedirect, www_alias};

/// A routed domain and the server that owns (serves) it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRoute {
    /// Owning server (peer key).
    pub owner: String,
    /// Host name (`*.base` for a wildcard).
    pub hostname: String,
    /// Path prefix.
    pub path_prefix: String,
    /// Plain HTTP redirects to HTTPS.
    pub https_redirect: bool,
    /// www ↔ apex alias.
    pub www_redirect: WwwRedirect,
    /// It has an IP allowlist (own or a named middleware).
    pub restricted: bool,
    /// Customer domains (decision n79): they reach the edge with the
    /// route's own name as TLS name, so they are forwarded with its HTTP
    /// routes (port 80, relays) and never as TLS names of their own.
    pub customer_hosts: Vec<String>,
}

/// What one server forwards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// TLS names passed through to their primary.
    pub tls: Vec<TlsForward>,
    /// Port 80 routes of other servers.
    pub http: Vec<HttpForward>,
    /// HTTPS routes of other servers under names this server terminates.
    pub relay: Vec<HttpForward>,
}

impl Plan {
    /// The peers the plan refers to.
    #[must_use]
    pub fn peers(&self) -> BTreeSet<&str> {
        self.tls
            .iter()
            .map(|t| t.peer.as_str())
            .chain(self.http.iter().chain(&self.relay).map(|h| h.peer.as_str()))
            .collect()
    }
}

/// One HTTP entry: a route's own name, or its www alias (whose routes only
/// redirect, so they are always forwarded on port 80).
struct Entry<'a> {
    route: &'a OwnedRoute,
    hostname: String,
    https_redirect: bool,
    /// The route's own name (not its www alias).
    main: bool,
}

/// The forwarding plan of server `this`. `reachable`: the servers whose
/// edges have mesh entrypoints (`this` may be among them); routes of other
/// servers are left out (nothing can reach them over the mesh), and a
/// name's primary is chosen among reachable owners only.
#[must_use]
pub fn plan(this: &str, routes: &[OwnedRoute], reachable: &BTreeSet<String>) -> Plan {
    let mut entries: Vec<Entry<'_>> = Vec::new();
    for r in routes {
        if r.owner != this && !reachable.contains(&r.owner) {
            continue;
        }
        entries.push(Entry {
            route: r,
            hostname: r.hostname.clone(),
            https_redirect: r.https_redirect,
            main: true,
        });
        if let Some(alias) = www_alias(&r.hostname, r.www_redirect) {
            entries.push(Entry {
                route: r,
                hostname: alias,
                https_redirect: false,
                main: false,
            });
        }
    }
    // TLS name → entries.
    let mut by_name: BTreeMap<&str, Vec<&Entry<'_>>> = BTreeMap::new();
    for e in &entries {
        by_name.entry(e.hostname.as_str()).or_default().push(e);
    }
    let mut out = Plan::default();
    for (name, list) in &by_name {
        let Some(primary) = list
            .iter()
            .min_by(|a, b| {
                (a.route.path_prefix.len(), &a.route.owner)
                    .cmp(&(b.route.path_prefix.len(), &b.route.owner))
            })
            .map(|e| e.route.owner.as_str())
        else {
            continue;
        };
        let restricted = list.iter().any(|e| e.route.restricted);
        if primary != this {
            out.tls.push(TlsForward {
                hostname: (*name).to_owned(),
                peer: primary.to_owned(),
                restricted,
            });
        }
        for e in list {
            if e.route.owner == this {
                continue;
            }
            let fwd = HttpForward {
                hostname: e.hostname.clone(),
                path_prefix: e.route.path_prefix.clone(),
                https_redirect: e.https_redirect,
                peer: e.route.owner.clone(),
                restricted: e.route.restricted,
                customer_hosts: if e.main {
                    e.route.customer_hosts.clone()
                } else {
                    Vec::new()
                },
            };
            if primary == this {
                out.relay.push(HttpForward {
                    https_redirect: false,
                    ..fwd.clone()
                });
            }
            out.http.push(fwd);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(owner: &str, host: &str, path: &str) -> OwnedRoute {
        OwnedRoute {
            owner: owner.into(),
            hostname: host.into(),
            path_prefix: path.into(),
            https_redirect: true,
            www_redirect: WwwRedirect::None,
            restricted: false,
            customer_hosts: Vec::new(),
        }
    }

    fn reach(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| (*k).to_owned()).collect()
    }

    #[test]
    fn other_servers_names_are_forwarded_to_their_owner() {
        let routes = vec![
            r("a", "app.example.com", "/"),
            r("b", "api.example.com", "/"),
            r("a", "*.apps.example.com", "/"),
        ];
        let p = plan("b", &routes, &reach(&["a", "b"]));
        let tls: Vec<(&str, &str)> = p
            .tls
            .iter()
            .map(|t| (t.hostname.as_str(), t.peer.as_str()))
            .collect();
        assert_eq!(tls, [("*.apps.example.com", "a"), ("app.example.com", "a")]);
        assert_eq!(p.http.len(), 2);
        assert!(p.http.iter().all(|h| h.peer == "a" && h.https_redirect));
        assert!(p.relay.is_empty());
        // The owner forwards nothing of its own.
        let pa = plan("a", &routes, &reach(&["a", "b"]));
        assert_eq!(pa.tls.len(), 1);
        assert_eq!(pa.tls[0].hostname, "api.example.com");
        // A server that is not reachable over the mesh is left out.
        let none = plan("b", &routes, &reach(&["b"]));
        assert_eq!(none, Plan::default());
        // A third server forwards everything; peers are both owners.
        let pc = plan("c", &routes, &reach(&["a", "b", "c"]));
        assert_eq!(pc.tls.len(), 3);
        assert_eq!(pc.peers(), BTreeSet::from(["a", "b"]));
    }

    #[test]
    fn a_host_split_by_path_has_one_tls_terminator() {
        let routes = vec![
            r("a", "shop.example.com", "/"),
            r("b", "shop.example.com", "/api"),
            r("c", "shop.example.com", "/admin"),
        ];
        let all = reach(&["a", "b", "c", "d"]);
        // The primary (shortest prefix) relays the others' paths.
        let pa = plan("a", &routes, &all);
        assert!(pa.tls.is_empty());
        let relays: Vec<(&str, &str)> = pa
            .relay
            .iter()
            .map(|h| (h.path_prefix.as_str(), h.peer.as_str()))
            .collect();
        assert_eq!(relays, [("/api", "b"), ("/admin", "c")]);
        assert!(pa.relay.iter().all(|h| !h.https_redirect));
        // A secondary passes TLS to the primary, and port 80 per path.
        let pb = plan("b", &routes, &all);
        assert_eq!(pb.tls[0].peer, "a");
        assert!(pb.relay.is_empty());
        let http: Vec<(&str, &str)> = pb
            .http
            .iter()
            .map(|h| (h.path_prefix.as_str(), h.peer.as_str()))
            .collect();
        assert_eq!(http, [("/", "a"), ("/admin", "c")]);
        // Ties on the prefix length: the smallest server ID.
        let tie = vec![r("z", "t.example.com", "/a"), r("y", "t.example.com", "/b")];
        assert_eq!(plan("x", &tie, &reach(&["y", "z"])).tls[0].peer, "y");
    }

    #[test]
    fn www_aliases_and_restricted_routes() {
        let mut apex = r("a", "example.com", "/");
        apex.www_redirect = WwwRedirect::WwwToApex;
        apex.restricted = true;
        let p = plan("b", &[apex], &reach(&["a"]));
        let names: Vec<&str> = p.tls.iter().map(|t| t.hostname.as_str()).collect();
        assert_eq!(names, ["example.com", "www.example.com"]);
        assert!(p.tls.iter().all(|t| t.restricted));
        // The alias is always forwarded on port 80 (its owner redirects).
        let www = p
            .http
            .iter()
            .find(|h| h.hostname == "www.example.com")
            .unwrap();
        assert!(!www.https_redirect);
        let main = p.http.iter().find(|h| h.hostname == "example.com").unwrap();
        assert!(main.https_redirect && main.restricted);
    }

    #[test]
    fn customer_domains_travel_with_their_route_on_http_only() {
        let mut shop = r("a", "shop.example.com", "/");
        shop.customer_hosts = vec!["store.alice.test".into()];
        shop.www_redirect = WwwRedirect::WwwToApex;
        let p = plan("b", &[shop], &reach(&["a", "b"]));
        // TLS: only the route's own names (Cloudflare sends its SNI).
        let tls: Vec<&str> = p.tls.iter().map(|t| t.hostname.as_str()).collect();
        assert_eq!(tls, ["shop.example.com", "www.shop.example.com"]);
        let main = p
            .http
            .iter()
            .find(|h| h.hostname == "shop.example.com")
            .unwrap();
        assert_eq!(main.customer_hosts, ["store.alice.test"]);
        let www = p
            .http
            .iter()
            .find(|h| h.hostname == "www.shop.example.com")
            .unwrap();
        assert!(www.customer_hosts.is_empty());
    }
}
