//! Managed DNS records, the pure part (decision n78): which zone and
//! connection hold a name, whether it is proxied, which records it gets,
//! what to change at Cloudflare, and Kubeify's SSL rules. Unit-tested; the
//! calls are in [`super::dns`].

use std::collections::BTreeSet;
use std::net::IpAddr;

use kubeify_core::OrgId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::check::{Capability, Grant, ZoneEntry};
use super::client::{DnsRecord, NewDnsRecord, Rule, managed_comment};

/// What a managed name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameKind {
    /// An app or compose domain.
    Domain,
    /// A domain's `www.` alias.
    Alias,
    /// A public database's domain (always DNS only).
    Database,
    /// The wildcard of the instance's generated names (`*.base`).
    Base,
    /// The ingress host name (n60).
    Ingress,
    /// The panel domain.
    Panel,
    /// The panel domain being switched to.
    PanelPending,
    /// A zone's fallback origin for custom hostnames (Cloudflare for SaaS,
    /// n79).
    Fallback,
}

impl NameKind {
    /// Stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Alias => "alias",
            Self::Database => "database",
            Self::Base => "base",
            Self::Ingress => "ingress",
            Self::Panel => "panel",
            Self::PanelPending => "panel_pending",
            Self::Fallback => "fallback",
        }
    }

    /// Parses the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Domain,
            Self::Alias,
            Self::Database,
            Self::Base,
            Self::Ingress,
            Self::Panel,
            Self::PanelPending,
            Self::Fallback,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }

    /// The record comment's detail.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Domain => "app domain",
            Self::Alias => "www alias",
            Self::Database => "database domain",
            Self::Base => "generated names",
            Self::Ingress => "ingress host name",
            Self::Panel | Self::PanelPending => "panel domain",
            Self::Fallback => "custom hostnames fallback origin",
        }
    }

    /// Owned by the instance (instance connections manage it).
    #[must_use]
    pub const fn instance(self) -> bool {
        matches!(
            self,
            Self::Base | Self::Ingress | Self::Panel | Self::PanelPending
        )
    }
}

/// Where a name points.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    /// A CNAME target (the ingress host name), used for proxied names in
    /// its zone.
    pub cname: Option<String>,
    /// The servers' public addresses (A/AAAA).
    pub addresses: Vec<IpAddr>,
}

/// A name Kubeify wants a record for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    /// Host name (`*.base` for a wildcard).
    pub hostname: String,
    /// Kind.
    pub kind: NameKind,
    /// Owning org (None: instance).
    pub org_id: Option<OrgId>,
    /// Domain row.
    pub domain_id: Option<Uuid>,
    /// Proxy preference (None: automatic).
    pub pref: Option<bool>,
    /// May also use the instance's connections (generated names under the
    /// instance's wildcard base; every org name while the instance has a
    /// single org).
    pub instance_ok: bool,
    /// The connection that must hold it (a fallback origin: the connection
    /// customer domains use, whether or not it manages DNS otherwise).
    pub connection: Option<Uuid>,
    /// Where it points.
    pub target: Target,
}

/// A zone a connection holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneView {
    /// Connection.
    pub connection_id: Uuid,
    /// Its owner (None: instance).
    pub org_id: Option<OrgId>,
    /// The zone with the token's capabilities.
    pub zone: ZoneEntry,
    /// The connection manages DNS records (`manage_dns`); zones of other
    /// connections only serve wants that name their connection.
    pub manage_dns: bool,
}

/// The zone holding `host` among the zones `want`'s owner may use:
/// the org's connections first (instance names: the instance's), the
/// instance's when `want.instance_ok` (names under the instance's wildcard
/// base, or a single-org instance). Only connections that manage DNS,
/// unless `want` names its connection. The longest zone wins; among equal
/// ones the first connection.
#[must_use]
pub fn pick_zone<'a>(want: &Want, zones: &'a [ZoneView]) -> Option<&'a ZoneView> {
    let host = want.hostname.trim_start_matches("*.");
    let holds = |z: &ZoneView| {
        !z.zone.id.is_empty()
            && (host == z.zone.name || host.ends_with(&format!(".{}", z.zone.name)))
    };
    if let Some(c) = want.connection {
        return zones
            .iter()
            .filter(|z| z.connection_id == c && holds(z))
            .max_by_key(|z| z.zone.name.len());
    }
    let best = |owner: Option<OrgId>| {
        zones
            .iter()
            .filter(|z| z.manage_dns && z.org_id == owner && holds(z))
            .max_by_key(|z| z.zone.name.len())
    };
    if want.kind.instance() || want.org_id.is_none() {
        return best(None);
    }
    best(want.org_id).or_else(|| if want.instance_ok { best(None) } else { None })
}

/// Whether Cloudflare's Universal SSL certificate covers `host` in `zone`:
/// the apex and one label under it (`*.zone` itself too). Deeper names
/// need Advanced Certificate Manager; proxied without it, visitors get a
/// certificate error.
#[must_use]
pub fn universal_ssl_covers(host: &str, zone: &str) -> bool {
    if host == zone {
        return true;
    }
    host.strip_suffix(&format!(".{zone}"))
        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

/// Whether `want` is proxied, and why not when it is not.
#[must_use]
pub fn proxied(want: &Want, zone: &str) -> (bool, Option<String>) {
    match want.kind {
        NameKind::Database => {
            return (
                false,
                Some("database connections do not go through Cloudflare's proxy".into()),
            );
        }
        NameKind::Fallback => return (true, None),
        _ => {}
    }
    if let Some(p) = want.pref {
        return (
            p,
            (!p).then(|| "the proxy is turned off for this name".to_owned()),
        );
    }
    if want.kind == NameKind::Ingress {
        return (
            false,
            Some("the ingress host name stays DNS only by default: names outside Cloudflare point at it".into()),
        );
    }
    if universal_ssl_covers(&want.hostname, zone) {
        (true, None)
    } else {
        (
            false,
            Some(format!(
                "Cloudflare's free certificate covers {zone} and one level below it only; proxying {} needs Advanced Certificate Manager (turn the proxy on to use it anyway)",
                want.hostname
            )),
        )
    }
}

/// A record Kubeify wants.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Desired {
    /// `A`, `AAAA` or `CNAME`.
    #[serde(rename = "type")]
    pub record_type: String,
    /// Content.
    pub content: String,
}

/// The records of a name. A proxied name in the ingress host name's zone
/// is a CNAME to it (Cloudflare follows it inside the zone, so the
/// ingress name's own proxy setting does not matter); everything else
/// gets the servers' addresses. `cname_blocked`: other record types exist
/// at the name (a CNAME cannot sit next to them).
#[must_use]
pub fn records(want: &Want, proxied: bool, cname_blocked: bool) -> Vec<Desired> {
    if proxied
        && !cname_blocked
        && let Some(c) = &want.target.cname
        && c != &want.hostname
    {
        return vec![Desired {
            record_type: "CNAME".into(),
            content: c.clone(),
        }];
    }
    let mut out: Vec<Desired> = want
        .target
        .addresses
        .iter()
        .map(|ip| Desired {
            record_type: if ip.is_ipv4() { "A" } else { "AAAA" }.into(),
            content: ip.to_string(),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The record types Kubeify manages.
#[must_use]
pub fn managed_type(t: &str) -> bool {
    matches!(t, "A" | "AAAA" | "CNAME")
}

/// What is at a name at Cloudflare, from Kubeify's point of view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// Kubeify's records (stored IDs, or marked by its comment, or taken
    /// over).
    pub ours: Vec<DnsRecord>,
    /// A/AAAA/CNAME records Kubeify does not own.
    pub conflicts: Vec<DnsRecord>,
    /// Other records (TXT, MX, ...) exist at the name.
    pub others: bool,
}

/// Sorts the records found at a name.
#[must_use]
pub fn classify(found: &[DnsRecord], stored_ids: &BTreeSet<String>, take_over: bool) -> Found {
    let mut out = Found::default();
    for r in found {
        if !managed_type(&r.record_type) {
            out.others = true;
        } else if stored_ids.contains(&r.id) || r.is_kubeify_managed() || take_over {
            out.ours.push(r.clone());
        } else {
            out.conflicts.push(r.clone());
        }
    }
    out
}

/// One change at Cloudflare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Replace record `id` with `record`.
    Update {
        /// Record ID.
        id: String,
        /// New content.
        record: NewDnsRecord,
    },
    /// Delete record `id`.
    Delete {
        /// Record ID.
        id: String,
    },
    /// Create `record`.
    Create {
        /// The record.
        record: NewDnsRecord,
    },
}

/// The changes that turn `ours` into `desired` (proxied as given, with
/// Kubeify's comment): records already right stay, records of the same
/// type are rewritten in place (no gap for visitors), the rest are
/// deleted before new ones are created (a CNAME cannot be created next to
/// an A record).
#[must_use]
pub fn changes(
    hostname: &str,
    desired: &[Desired],
    proxied: bool,
    comment: &str,
    ours: &[DnsRecord],
) -> Vec<Change> {
    let new = |d: &Desired| NewDnsRecord {
        record_type: d.record_type.clone(),
        name: hostname.to_owned(),
        content: d.content.clone(),
        ttl: 1,
        proxied: Some(proxied),
        comment: Some(comment.to_owned()),
        tags: Vec::new(),
    };
    let same = |r: &DnsRecord, d: &Desired| {
        r.record_type == d.record_type && r.content.eq_ignore_ascii_case(&d.content)
    };
    let mut todo: Vec<&Desired> = Vec::new();
    let mut kept: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    for d in desired {
        match ours.iter().find(|r| !kept.contains(&r.id) && same(r, d)) {
            Some(r) => {
                kept.insert(r.id.clone());
                if r.proxied != Some(proxied) || r.comment.as_deref() != Some(comment) {
                    out.push(Change::Update {
                        id: r.id.clone(),
                        record: new(d),
                    });
                }
            }
            None => todo.push(d),
        }
    }
    let mut creates = Vec::new();
    for d in todo {
        match ours
            .iter()
            .find(|r| !kept.contains(&r.id) && r.record_type == d.record_type)
        {
            Some(r) => {
                kept.insert(r.id.clone());
                out.push(Change::Update {
                    id: r.id.clone(),
                    record: new(d),
                });
            }
            None => creates.push(Change::Create { record: new(d) }),
        }
    }
    for r in ours.iter().filter(|r| !kept.contains(&r.id)) {
        out.push(Change::Delete { id: r.id.clone() });
    }
    out.extend(creates);
    out
}

/// The record comment of a kind.
#[must_use]
pub fn comment(kind: NameKind) -> String {
    managed_comment(kind.label())
}

/// The stored form of records (`[{"id", "type", "content", "proxied"}]`).
#[must_use]
pub fn stored(records: &[DnsRecord]) -> Value {
    json!(
        records
            .iter()
            .map(
                |r| json!({"id": r.id, "type": r.record_type, "content": r.content,
                            "proxied": r.proxied.unwrap_or(false)})
            )
            .collect::<Vec<_>>()
    )
}

/// The IDs of stored records.
#[must_use]
pub fn stored_ids(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the zone's token may do `cap` (granted, as last checked).
#[must_use]
pub fn may(zone: &ZoneEntry, cap: Capability) -> bool {
    zone.grant(cap) == Grant::Granted
}

/// What a missing capability blocks, for a name's state.
#[must_use]
pub fn missing(zone: &ZoneEntry, cap: Capability) -> String {
    format!(
        "the Cloudflare token cannot change {} on {} (it needs {})",
        cap.label().to_lowercase(),
        zone.name,
        cap.permission()
    )
}

// ------------------------------------------------------------- SSL rules

/// `ref` prefix of Kubeify's SSL rules.
pub const SSL_RULE_REF: &str = "kubeify_ssl_strict_";
/// Longest expression Kubeify writes (Cloudflare allows 4096 characters).
pub const MAX_EXPRESSION: usize = 3800;
/// Description of Kubeify's SSL rules.
pub const SSL_RULE_DESCRIPTION: &str =
    "Kubeify: SSL Full (strict) for the names it proxies (managed by Kubeify, do not edit)";

/// The expression matching `hosts` (exact names with `in`, wildcards with
/// the `wildcard` operator).
#[must_use]
pub fn expression(hosts: &[String]) -> String {
    let exact: Vec<String> = hosts
        .iter()
        .filter(|h| !h.starts_with("*."))
        .map(|h| format!("\"{h}\""))
        .collect();
    let mut parts = Vec::new();
    if !exact.is_empty() {
        parts.push(format!("(http.host in {{{}}})", exact.join(" ")));
    }
    for w in hosts.iter().filter(|h| h.starts_with("*.")) {
        parts.push(format!("(http.host wildcard \"{w}\")"));
    }
    parts.join(" or ")
}

/// Kubeify's SSL rules for the proxied names of a zone: as few rules as
/// fit, each at most [`MAX_EXPRESSION`] long (Cloudflare's Free plan
/// allows 10 configuration rules per zone, so one rule per name would run
/// out). `(ref, expression, hosts)`.
#[must_use]
pub fn ssl_rules(hosts: &[String]) -> Vec<Rule> {
    let mut sorted: Vec<String> = hosts.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut chunks: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for h in sorted {
        let mut next = cur.clone();
        next.push(h.clone());
        if !cur.is_empty() && expression(&next).len() > MAX_EXPRESSION {
            chunks.push(std::mem::take(&mut cur));
            cur.push(h);
        } else {
            cur = next;
        }
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
        .iter()
        .enumerate()
        .map(|(i, hs)| Rule {
            id: None,
            reference: Some(format!("{SSL_RULE_REF}{i}")),
            expression: expression(hs),
            description: Some(SSL_RULE_DESCRIPTION.into()),
            action: "set_config".into(),
            action_parameters: json!({"ssl": "strict"}),
            enabled: Some(true),
        })
        .collect()
}

/// Whether a rule is one of Kubeify's SSL rules.
#[must_use]
pub fn is_ssl_rule(r: &Rule) -> bool {
    r.reference
        .as_deref()
        .is_some_and(|x| x.starts_with(SSL_RULE_REF))
}

/// Whether two rules say the same (ignoring IDs and versions).
#[must_use]
pub fn same_rule(a: &Rule, b: &Rule) -> bool {
    a.reference == b.reference
        && a.expression == b.expression
        && a.action == b.action
        && a.action_parameters == b.action_parameters
        && a.enabled.unwrap_or(true) == b.enabled.unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn zone(name: &str, grants: &[(Capability, Grant)]) -> ZoneEntry {
        ZoneEntry {
            id: format!("id-{name}"),
            name: name.into(),
            status: "active".into(),
            account_id: "a".into(),
            account_name: "A".into(),
            plan: "Free Website".into(),
            capabilities: grants
                .iter()
                .map(|(c, g)| {
                    (
                        c.as_str().to_owned(),
                        super::super::check::CapabilityResult {
                            grant: *g,
                            detail: None,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
        }
    }

    fn want(host: &str, kind: NameKind, org: Option<OrgId>) -> Want {
        Want {
            hostname: host.into(),
            kind,
            org_id: org,
            domain_id: None,
            pref: None,
            instance_ok: false,
            connection: None,
            target: Target {
                cname: Some("ingress.example.com".into()),
                addresses: vec![
                    "203.0.113.7".parse().unwrap(),
                    "2001:db8::7".parse().unwrap(),
                ],
            },
        }
    }

    #[test]
    fn zones_follow_ownership() {
        let org = OrgId::from_uuid(Uuid::now_v7());
        let other = OrgId::from_uuid(Uuid::now_v7());
        let zv = |c: u128, o: Option<OrgId>, n: &str| ZoneView {
            connection_id: Uuid::from_u128(c),
            org_id: o,
            zone: zone(n, &[]),
            manage_dns: c != 5,
        };
        let zones = vec![
            zv(1, None, "example.com"),
            zv(2, Some(org), "example.com"),
            zv(3, Some(org), "shop.example.com"),
            zv(4, Some(other), "example.org"),
            zv(5, Some(other), "example.net"),
        ];
        let pick = |w: &Want| pick_zone(w, &zones).map(|z| z.connection_id.as_u128());
        // The org's own connection, longest zone first.
        assert_eq!(
            pick(&want("a.shop.example.com", NameKind::Domain, Some(org))),
            Some(3)
        );
        assert_eq!(
            pick(&want("example.com", NameKind::Domain, Some(org))),
            Some(2)
        );
        // Another org's zone is never used; the instance's only under its base.
        assert_eq!(
            pick(&want("x.example.org", NameKind::Domain, Some(org))),
            None
        );
        let mut w = want("a.example.net", NameKind::Domain, Some(other));
        assert_eq!(pick(&w), None);
        w.hostname = "gen.example.com".into();
        assert_eq!(pick(&w), None);
        w.instance_ok = true;
        assert_eq!(pick(&w), Some(1));
        // Instance names: instance connections only.
        assert_eq!(
            pick(&want("panel.example.com", NameKind::Panel, None)),
            Some(1)
        );
        assert_eq!(pick(&want("*.example.com", NameKind::Base, None)), Some(1));
        // `notexample.com` is not under `example.com`.
        assert_eq!(pick(&want("notexample.com", NameKind::Panel, None)), None);
        // A connection that does not manage DNS holds only names that
        // name it (a fallback origin, n79).
        let mut w = want(
            "kubeify-saas-fallback.example.net",
            NameKind::Fallback,
            Some(other),
        );
        assert_eq!(pick(&w), None);
        w.connection = Some(Uuid::from_u128(5));
        assert_eq!(pick(&w), Some(5));
        w.connection = Some(Uuid::from_u128(4));
        assert_eq!(pick(&w), None, "the named connection must hold the zone");
    }

    #[test]
    fn the_proxy_is_on_where_universal_ssl_covers_the_name() {
        assert!(universal_ssl_covers("example.com", "example.com"));
        assert!(universal_ssl_covers("app.example.com", "example.com"));
        assert!(universal_ssl_covers("*.example.com", "example.com"));
        assert!(!universal_ssl_covers("a.b.example.com", "example.com"));
        assert!(!universal_ssl_covers("*.apps.example.com", "example.com"));
        let mut w = want("app.example.com", NameKind::Domain, None);
        assert!(proxied(&w, "example.com").0);
        w.hostname = "a.b.example.com".into();
        let (p, why) = proxied(&w, "example.com");
        assert!(!p && why.unwrap().contains("Advanced Certificate Manager"));
        w.pref = Some(true);
        assert!(proxied(&w, "example.com").0, "explicit choice wins");
        w.pref = Some(false);
        w.hostname = "app.example.com".into();
        assert!(!proxied(&w, "example.com").0);
        // Databases never; the ingress name only when asked.
        let mut db = want("db.example.com", NameKind::Database, None);
        db.pref = Some(true);
        assert!(!proxied(&db, "example.com").0);
        assert!(
            !proxied(
                &want("in.example.com", NameKind::Ingress, None),
                "example.com"
            )
            .0
        );
    }

    #[test]
    fn proxied_names_cname_to_the_ingress_name() {
        let w = want("app.example.com", NameKind::Domain, None);
        assert_eq!(
            records(&w, true, false),
            vec![Desired {
                record_type: "CNAME".into(),
                content: "ingress.example.com".into()
            }]
        );
        // DNS only, or something else at the name: addresses.
        let addrs = records(&w, false, false);
        assert_eq!(
            addrs
                .iter()
                .map(|d| d.record_type.as_str())
                .collect::<Vec<_>>(),
            ["A", "AAAA"]
        );
        assert_eq!(records(&w, true, true), addrs);
        // The ingress name itself never points at itself.
        let i = want("ingress.example.com", NameKind::Ingress, None);
        assert_eq!(records(&i, true, false).len(), 2);
    }

    fn rec(id: &str, t: &str, content: &str, proxied: bool, ours: bool) -> DnsRecord {
        DnsRecord {
            id: id.into(),
            name: "app.example.com".into(),
            record_type: t.into(),
            content: content.into(),
            proxied: Some(proxied),
            ttl: Some(1),
            comment: ours.then(|| comment(NameKind::Domain)),
            tags: vec![],
        }
    }

    #[test]
    fn records_kubeify_does_not_own_are_conflicts() {
        let found = vec![
            rec("1", "A", "192.0.2.1", false, false),
            rec("2", "A", "203.0.113.7", true, true),
            rec("3", "AAAA", "2001:db8::1", false, false),
            rec("4", "TXT", "v=spf1", false, false),
        ];
        let stored: BTreeSet<String> = ["3".to_owned()].into();
        let f = classify(&found, &stored, false);
        assert_eq!(
            f.ours.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["2", "3"]
        );
        assert_eq!(f.conflicts.len(), 1);
        assert!(f.others);
        let t = classify(&found, &BTreeSet::new(), true);
        assert!(t.conflicts.is_empty() && t.ours.len() == 3);
    }

    #[test]
    fn changes_rewrite_in_place_and_delete_before_creating() {
        let c = comment(NameKind::Domain);
        let a = Desired {
            record_type: "A".into(),
            content: "203.0.113.7".into(),
        };
        // Right already: nothing.
        let ours = vec![rec("1", "A", "203.0.113.7", true, true)];
        assert!(changes("app.example.com", std::slice::from_ref(&a), true, &c, &ours).is_empty());
        // Proxy flipped: updated in place.
        let ch = changes(
            "app.example.com",
            std::slice::from_ref(&a),
            false,
            &c,
            &ours,
        );
        assert!(
            matches!(&ch[..], [Change::Update { id, record }] if id == "1" && record.proxied == Some(false))
        );
        // New address: same record rewritten.
        let b = Desired {
            record_type: "A".into(),
            content: "198.51.100.9".into(),
        };
        let ch = changes("app.example.com", &[b], true, &c, &ours);
        assert!(
            matches!(&ch[..], [Change::Update { id, record }] if id == "1" && record.content == "198.51.100.9")
        );
        // A → CNAME: delete first, then create.
        let cn = Desired {
            record_type: "CNAME".into(),
            content: "ingress.example.com".into(),
        };
        let ch = changes("app.example.com", &[cn], true, &c, &ours);
        assert!(
            matches!(&ch[..], [Change::Delete { id }, Change::Create { record }] if id == "1" && record.record_type == "CNAME")
        );
        // Taken-over records get Kubeify's comment.
        let foreign = vec![rec("9", "A", "203.0.113.7", true, false)];
        let ch = changes("app.example.com", &[a], true, &c, &foreign);
        assert!(
            matches!(&ch[..], [Change::Update { record, .. }] if record.comment.as_deref() == Some(c.as_str()))
        );
    }

    #[test]
    fn ssl_rules_cover_the_names_in_few_rules() {
        let hosts: Vec<String> = (0..300).map(|i| format!("app{i}.example.com")).collect();
        let mut with_wild = hosts.clone();
        with_wild.push("*.example.com".into());
        let rules = ssl_rules(&with_wild);
        assert!(rules.len() > 1 && rules.len() < 10, "{}", rules.len());
        for (i, r) in rules.iter().enumerate() {
            assert!(r.expression.len() <= MAX_EXPRESSION);
            assert_eq!(
                r.reference.as_deref(),
                Some(format!("{SSL_RULE_REF}{i}").as_str())
            );
            assert_eq!(r.action_parameters, json!({"ssl": "strict"}));
            assert!(is_ssl_rule(r) && r.is_kubeify());
        }
        let all: String = rules.iter().map(|r| r.expression.clone()).collect();
        assert!(
            all.contains("\"app299.example.com\"") && all.contains("wildcard \"*.example.com\"")
        );
        assert_eq!(
            expression(&["a.example.com".into(), "b.example.com".into()]),
            "(http.host in {\"a.example.com\" \"b.example.com\"})"
        );
        assert!(ssl_rules(&[]).is_empty());
        assert!(same_rule(&rules[0], &rules[0].clone()));
    }
}
