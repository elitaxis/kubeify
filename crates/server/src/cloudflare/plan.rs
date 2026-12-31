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
use super::client::{DnsRecord, MarkOwner, NewDnsRecord, Rule, owned_comment};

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
    /// A CNAME target for proxied names: the ingress host name only while
    /// Cloudflare proxies it (a proxied name never CNAMEs to a DNS-only
    /// name, whose records would list the servers' addresses), or another
    /// proxied name Kubeify owns (a fallback origin's origin domain).
    pub cname: Option<String>,
    /// The servers' public addresses (A/AAAA).
    pub addresses: Vec<IpAddr>,
    /// The ingress host name (proxied or not): a record someone made that
    /// CNAMEs to it already points where Kubeify would (adoption).
    pub ingress: Option<String>,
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
    /// Kubeify adopted or took over a proxied record here: `auto` keeps
    /// the name proxied (never orange to grey by adopting it).
    pub keep_proxied: bool,
    /// Kubeify adopted DNS-only records here: `auto` keeps the name DNS
    /// only until the owner switches it (adopting never changes how a
    /// name behaves; Opus L-a).
    pub adopted_grey: bool,
    /// For a wildcard (`*.base`): the routed names it serves (one label
    /// under the base), whose certificates must be in place before its
    /// proxy changes.
    pub covers: Vec<String>,
    /// Kubeify may create its record when there is none (Sol r4 H6: a
    /// fallback origin record whose connection is no longer eligible is
    /// kept while it exists, never created again).
    pub may_create: bool,
    /// Only the server's tailnet reaches it (decision n94): the target is
    /// the tailnet addresses, always DNS only.
    pub tailscale: bool,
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
    if want.tailscale {
        return (
            false,
            Some(
                "Only your tailnet reaches this domain, so Cloudflare’s network can’t serve it."
                    .into(),
            ),
        );
    }
    match want.kind {
        NameKind::Database if want.keep_proxied && want.pref != Some(false) => {
            return (
                true,
                Some("kept proxied as it was when Kubeify took its record over; database connections do not go through Cloudflare's proxy (set the proxy to Off)".into()),
            );
        }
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
    // A record that was proxied when Kubeify adopted or took it over stays
    // proxied (only an explicit Off turns it grey).
    if want.keep_proxied {
        return (true, None);
    }
    if want.adopted_grey {
        return (
            false,
            Some("DNS only, as it was when Kubeify adopted its record (switch the proxy on to proxy it)".into()),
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

/// Whether Cloudflare proxies a name with these A/AAAA/CNAME records
/// (Cloudflare's documented semantics for a mixed set: one proxied record
/// proxies the whole name, Sol R2-1). Other record types do not count.
#[must_use]
pub fn effectively_proxied<'a>(records: impl IntoIterator<Item = &'a DnsRecord>) -> bool {
    records
        .into_iter()
        .any(|r| managed_type(&r.record_type) && r.proxied == Some(true))
}

/// Whether a proxied record among `records` already points where Kubeify
/// would point the name (`desired`): Kubeify's servers are behind it.
#[must_use]
pub fn serves(records: &[DnsRecord], desired: &[Desired]) -> bool {
    records.iter().any(|r| {
        r.proxied == Some(true)
            && desired.iter().any(|d| {
                r.record_type == d.record_type
                    && r.content
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(d.content.trim_end_matches('.'))
            })
    })
}

/// What is at a name at Cloudflare, from Kubeify's point of view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// Kubeify's records (stored IDs, this installation's marker, approved
    /// take-over IDs, or adopted).
    pub ours: Vec<DnsRecord>,
    /// A/AAAA/CNAME records Kubeify does not own.
    pub conflicts: Vec<DnsRecord>,
    /// Other records (TXT, MX, ...) exist at the name.
    pub others: bool,
    /// Records taken over (approved IDs) or adopted this time: their
    /// proxy state is kept (a proxied one stays proxied).
    pub acquired: Vec<DnsRecord>,
    /// The records were adopted (they already pointed where Kubeify would
    /// point them).
    pub adopted: bool,
}

/// What [`classify`] needs to know.
#[derive(Debug, Clone, Copy)]
pub struct Ownership<'a> {
    /// IDs of records Kubeify created or took over (stored).
    pub stored: &'a BTreeSet<String>,
    /// IDs an admin approved taking over (one-shot).
    pub take_over: &'a BTreeSet<String>,
    /// This installation's marker.
    pub marker: &'a str,
    /// Records Kubeify would write at the name (type and content), any
    /// proxy state: records nobody marked that equal them are adopted.
    pub adoptable: &'a [Desired],
}

/// Sorts the records found at a name. Records of another Kubeify
/// installation are never Kubeify's (conflicts); records nobody marked
/// (or marked before installation markers existed) are adopted when every
/// one of them already points where Kubeify would point the name (same
/// type and content), otherwise they are conflicts until an admin takes
/// exactly those over.
#[must_use]
pub fn classify(found: &[DnsRecord], own: &Ownership<'_>) -> Found {
    let mut out = Found::default();
    for r in found {
        if !managed_type(&r.record_type) {
            out.others = true;
        } else if own.stored.contains(&r.id) || r.owner(own.marker) == MarkOwner::Ours {
            out.ours.push(r.clone());
        } else if own.take_over.contains(&r.id) {
            out.acquired.push(r.clone());
            out.ours.push(r.clone());
        } else {
            out.conflicts.push(r.clone());
        }
    }
    let same = |r: &DnsRecord, d: &Desired| {
        r.record_type == d.record_type
            && r.content
                .trim_end_matches('.')
                .eq_ignore_ascii_case(d.content.trim_end_matches('.'))
    };
    if !out.conflicts.is_empty()
        && out.conflicts.iter().all(|r| {
            matches!(r.owner(own.marker), MarkOwner::None | MarkOwner::Legacy)
                && own.adoptable.iter().any(|d| same(r, d))
        })
    {
        let adopted = std::mem::take(&mut out.conflicts);
        out.acquired.extend(adopted.iter().cloned());
        out.ours.extend(adopted);
        out.adopted = true;
    }
    out
}

/// The records a name may already have to be adopted: what Kubeify writes
/// for it proxied or not, and a CNAME to the ingress host name.
#[must_use]
pub fn adoptable(want: &Want, others: bool) -> Vec<Desired> {
    let mut out = records(want, true, others);
    out.extend(records(want, false, others));
    if let Some(i) = &want.target.ingress
        && i != &want.hostname
    {
        out.push(Desired {
            record_type: "CNAME".into(),
            content: i.clone(),
        });
    }
    out.sort();
    out.dedup();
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
/// Kubeify's comment), so the name always keeps a record (Opus L-g):
/// records already right stay; records of the same type are rewritten in
/// place; records left over are deleted; then a record of another type is
/// rewritten in place to a wanted one (CNAME ↔ A/AAAA: `PUT` may change
/// the type; a CNAME cannot sit next to other records, so the deletes
/// come first and the last one standing turns into it); the rest are
/// created.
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
    let mut rest: Vec<&Desired> = Vec::new();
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
            None => rest.push(d),
        }
    }
    // Records of another type turn into the first wanted ones (in place),
    // the others go first. Proxied ones are the survivors (Sol H1): one
    // proxied record proxies the whole name, so deleting the grey ones
    // first and rewriting an orange one last never leaves the name with
    // only DNS-only records, between two calls or after a failed one.
    let mut left: Vec<&DnsRecord> = ours.iter().filter(|r| !kept.contains(&r.id)).collect();
    left.sort_by_key(|r| r.proxied == Some(true));
    let reuse = left.len().min(rest.len());
    let (gone, turned) = left.split_at(left.len() - reuse);
    for r in gone {
        out.push(Change::Delete { id: r.id.clone() });
    }
    let mut rest = rest.into_iter();
    for r in turned {
        if let Some(d) = rest.next() {
            out.push(Change::Update {
                id: r.id.clone(),
                record: new(d),
            });
        }
    }
    out.extend(rest.map(|d| Change::Create { record: new(d) }));
    out
}

/// This installation's record comment for a kind.
#[must_use]
pub fn comment(marker: &str, kind: NameKind) -> String {
    owned_comment(marker, kind.label())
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

/// `ref` prefix of Kubeify's SSL rules (followed by the installation's
/// marker, the connection and the rule's number).
pub const SSL_RULE_REF: &str = "kubeify_ssl_";

/// The `ref` prefix of the SSL rules this installation writes through
/// `connection`: `kubeify_ssl_<marker>_<connection's last 8 hex>_`. Rules
/// of other installations or connections never match it. The *last*
/// digits: a UUIDv7 starts with its creation time, so two connections made
/// within a minute share their first digits (and would take each other's
/// rules for their own); the last ones are random.
#[must_use]
pub fn ssl_rule_prefix(marker: &str, connection: Uuid) -> String {
    format!("{SSL_RULE_REF}{marker}_{}_", connection_tag(connection))
}

/// A connection in the `ref`s of Kubeify's rules (its SSL Full (strict)
/// rules and the customer domains' `ssl: full` rules alike): the last 8
/// hex digits of its ID, the random part of a UUIDv7 (the first ones are
/// its creation time, shared by connections made within a minute).
#[must_use]
pub fn connection_tag(connection: Uuid) -> String {
    let c = connection.simple().to_string();
    c[c.len() - 8..].to_owned()
}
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

/// Kubeify's SSL rules for the proxied names of a zone (`prefix`: from
/// [`ssl_rule_prefix`]): as few rules as fit, each at most
/// [`MAX_EXPRESSION`] long (Cloudflare's Free plan allows 10
/// configuration rules per zone, so one rule per name would run out).
#[must_use]
pub fn ssl_rules(prefix: &str, hosts: &[String]) -> Vec<Rule> {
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
            reference: Some(format!("{prefix}{i}")),
            expression: expression(hs),
            description: Some(SSL_RULE_DESCRIPTION.into()),
            action: "set_config".into(),
            action_parameters: json!({"ssl": "strict"}),
            enabled: Some(true),
        })
        .collect()
}

/// Whether a rule is one of the SSL rules with `prefix` (this
/// installation's, through one connection).
#[must_use]
pub fn is_ssl_rule(r: &Rule, prefix: &str) -> bool {
    r.reference
        .as_deref()
        .is_some_and(|x| x.starts_with(prefix))
}

/// Whether an enabled rule sets the SSL mode (any value): one after
/// Kubeify's would decide the mode for the names it matches.
#[must_use]
pub fn sets_ssl(r: &Rule) -> bool {
    r.enabled.unwrap_or(true)
        && r.action == "set_config"
        && r.action_parameters.get("ssl").is_some()
}

/// Whether a rule is one of this installation's SSL Full (strict) rules,
/// through any connection (`kubeify_ssl_<marker>_…`).
#[must_use]
pub fn is_installation_ssl_rule(r: &Rule, marker: &str) -> bool {
    is_ssl_rule(r, &format!("{SSL_RULE_REF}{marker}_"))
}

/// Whether a rule is one of this installation's `ssl: full` rules for
/// customer domains (n79, `kubeify_saas_full_<marker>_…`).
#[must_use]
pub fn is_full_rule(r: &Rule, marker: &str) -> bool {
    is_ssl_rule(r, &super::saas::full_rule_ref(marker))
}

/// `ref` prefix of the customer domains' `ssl: full` rules (n79), of any
/// installation (followed by the marker).
pub const FULL_RULE_REF: &str = super::saas::FULL_RULE_REF;

/// Whether a rule is one any Kubeify installation wrote (an SSL Full
/// (strict) rule or a customer domains' `ssl: full` rule, whatever the
/// marker).
#[must_use]
pub fn is_any_kubeify_rule(r: &Rule) -> bool {
    r.reference
        .as_deref()
        .is_some_and(|x| x.starts_with(SSL_RULE_REF) || x.starts_with(FULL_RULE_REF))
}

/// The IDs of the rules `ours` matches that sit before the last enabled
/// rule setting the SSL mode that neither `ours` nor `ignore` matches, nor
/// any Kubeify installation wrote (Configuration Rules: a later rule's
/// setting wins). Moved to the end in this order, they decide the mode for
/// their names again; only their position changes.
///
/// Kubeify's rules never cover the same names (one owner per name: one
/// connection, one installation, whose records it holds; customer names
/// are never in strict rules), so rules of every Kubeify installation are
/// ignored: two installations sharing a zone never move their rules
/// behind each other's back and forth (Opus L-d).
#[must_use]
pub fn to_move_last(
    all: &[Rule],
    ours: impl Fn(&Rule) -> bool,
    ignore: impl Fn(&Rule) -> bool,
) -> Vec<String> {
    let Some(last) = all
        .iter()
        .rposition(|r| !ours(r) && !ignore(r) && !is_any_kubeify_rule(r) && sets_ssl(r))
    else {
        return Vec::new();
    };
    all.iter()
        .take(last)
        .filter(|r| ours(r))
        .filter_map(|r| r.id.clone())
        .collect()
}

/// Whether a zone's rules hold another rule that sets the SSL mode
/// (someone else's: no Kubeify installation's): it may override the
/// zone's own mode for some names (`ssl_overrides`).
#[must_use]
pub fn others_set_ssl(all: &[Rule]) -> bool {
    all.iter().any(|r| !is_any_kubeify_rule(r) && sets_ssl(r))
}

/// The host names a name's SSL rule names. The generated names' wildcard
/// (`*.base`) stands for the routed names it covers, listed exactly
/// (Cloudflare's `wildcard` operator also matches deeper names, which
/// Kubeify does not serve: Sol R2-7). An explicit wildcard route
/// (`*.x.example.com`) is the wildcard itself (the names are not known);
/// the pass applies it only when nothing else lives under its base, or an
/// admin accepted what does ([`wildcard_overlap`]).
#[must_use]
pub fn rule_names(want: &Want) -> Vec<String> {
    if want.kind == NameKind::Base {
        want.covers.clone()
    } else {
        vec![want.hostname.clone()]
    }
}

/// Whether `want` is an explicit wildcard route (a domain `*.x`, not the
/// generated names' base).
#[must_use]
pub fn explicit_wildcard(want: &Want) -> bool {
    want.hostname.starts_with("*.") && want.kind != NameKind::Base
}

/// The names Cloudflare's `wildcard` operator would also match for an
/// explicit wildcard route `wildcard` (`*.base`): every name under the
/// base, at any depth, with an A/AAAA/CNAME record Kubeify does not own
/// now (Sol H7: by the records Cloudflare has, never by Kubeify's local
/// rows — a name whose row is a `conflict` has someone else's records).
/// Ownership is per connection (Sol r4 H7): a record counts as the
/// wildcard's own only when its ID is among `owned` (the IDs Kubeify stored
/// for this zone and connection), or it carries this installation's
/// `marker` and is not among `held` (the IDs stored for this zone through
/// another connection: another owner's name, which needs approval like any
/// other). The wildcard's own records are not counted. Sorted, unique.
#[must_use]
pub fn wildcard_overlap(
    wildcard: &str,
    found: &[DnsRecord],
    marker: &str,
    owned: &BTreeSet<String>,
    held: &BTreeSet<String>,
) -> Vec<String> {
    let base = wildcard.trim_start_matches("*.");
    let suffix = format!(".{base}");
    let mut out: Vec<String> = found
        .iter()
        .filter(|r| managed_type(&r.record_type))
        .filter(|r| {
            !owned.contains(&r.id) && (r.owner(marker) != MarkOwner::Ours || held.contains(&r.id))
        })
        .map(|r| r.name.trim_end_matches('.').to_ascii_lowercase())
        .filter(|n| n != wildcard && n.ends_with(&suffix))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// What decides whether a name gets Kubeify's SSL rule and origin-pull
/// association.
#[derive(Debug, Clone, Copy)]
pub struct PolicyInput {
    /// Kubeify's last look found nothing at the name it does not own.
    pub authority: bool,
    /// The name is in conflict.
    pub conflict: bool,
    /// A fallback origin (carries no requests of its own).
    pub fallback: bool,
    /// Kubeify means it to be proxied.
    pub proxied: bool,
    /// Cloudflare proxies it now.
    pub proxied_live: bool,
    /// When Cloudflare stopped proxying it.
    pub proxied_off_at: Option<time::OffsetDateTime>,
    /// Now.
    pub now: time::OffsetDateTime,
}

/// How long the SSL rule and origin-pull association outlive the proxy
/// (resolvers still hold Cloudflare's addresses for the records' TTL).
pub const POLICY_AFTER_PROXY: time::Duration = time::Duration::minutes(10);

/// Whether a name may *gain* Kubeify's SSL rule and origin-pull
/// association: only with authority over its records (Sol R2-3, H3: a
/// live site someone else runs there never inherits them; the pass also
/// confirms it with a listing right before the write), while meant to be
/// proxied, while Cloudflare still proxies it, and for
/// [`POLICY_AFTER_PROXY`] after that (Sol R2-6).
#[must_use]
pub fn has_policy(p: &PolicyInput) -> bool {
    p.authority && !p.conflict && keeps_policy(p)
}

/// Whether a name *keeps* the SSL rule and origin-pull association it
/// already has: while Kubeify means it to be proxied (with authority),
/// while Cloudflare proxies it, and for [`POLICY_AFTER_PROXY`] after
/// Cloudflare stopped — whatever appeared at the name since (Opus N-1: a
/// conflict on a live name is shown and notified; dropping Full (strict)
/// from it could break the site). Fallback origins carry none.
#[must_use]
pub fn keeps_policy(p: &PolicyInput) -> bool {
    !p.fallback
        && ((p.proxied && p.authority && !p.conflict)
            || p.proxied_live
            || p.proxied_off_at
                .is_some_and(|t| t > p.now - POLICY_AFTER_PROXY))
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
            paused: Some(false),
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
                ingress: Some("ingress.example.com".into()),
            },
            keep_proxied: false,
            adopted_grey: false,
            covers: Vec::new(),
            may_create: true,
            tailscale: false,
        }
    }

    /// Decision n94: a Tailscale-only name gets its server's tailnet
    /// addresses, DNS only, whatever was chosen or adopted before.
    #[test]
    fn tailscale_only_names_are_dns_only() {
        let mut w = want("wiki.example.com", NameKind::Domain, None);
        w.tailscale = true;
        w.pref = Some(true);
        w.keep_proxied = true;
        w.target = Target {
            cname: None,
            addresses: vec![
                "100.64.0.7".parse().unwrap(),
                "fd7a:115c:a1e0::7".parse().unwrap(),
            ],
            ingress: None,
        };
        let (on, why) = proxied(&w, "example.com");
        assert!(!on && why.is_some());
        let got: Vec<(String, String)> = records(&w, on, false)
            .into_iter()
            .map(|d| (d.record_type, d.content))
            .collect();
        assert_eq!(
            got,
            [
                ("A".to_owned(), "100.64.0.7".to_owned()),
                ("AAAA".to_owned(), "fd7a:115c:a1e0::7".to_owned()),
            ]
        );
    }

    const MARK: &str = "abcde12345";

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
        // A proxied record Kubeify adopted stays proxied under auto, also
        // for deeper names, the ingress name and database domains; only
        // an explicit Off turns it grey.
        for (host, kind) in [
            ("a.b.example.com", NameKind::Domain),
            ("in.example.com", NameKind::Ingress),
            ("db.example.com", NameKind::Database),
        ] {
            let mut k = want(host, kind, None);
            k.keep_proxied = true;
            assert!(proxied(&k, "example.com").0, "{host}");
            k.pref = Some(false);
            assert!(!proxied(&k, "example.com").0, "{host}");
        }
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
            comment: ours.then(|| comment(MARK, NameKind::Domain)),
            tags: vec![],
        }
    }

    fn own<'a>(
        stored: &'a BTreeSet<String>,
        take_over: &'a BTreeSet<String>,
        adoptable: &'a [Desired],
    ) -> Ownership<'a> {
        Ownership {
            stored,
            take_over,
            marker: MARK,
            adoptable,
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
        let none = BTreeSet::new();
        let f = classify(&found, &own(&stored, &none, &[]));
        assert_eq!(
            f.ours.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["2", "3"]
        );
        assert_eq!(f.conflicts.len(), 1);
        assert!(f.others && !f.adopted);
        // Take-over is exactly the approved IDs (one-shot, Sol #2): a
        // record that appears later stays a conflict.
        let approved: BTreeSet<String> = ["1".to_owned()].into();
        let mut later = found.clone();
        later.push(rec("5", "A", "198.51.100.1", false, false));
        let t = classify(&later, &own(&none, &approved, &[]));
        assert_eq!(
            t.conflicts
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            ["3", "5"]
        );
        assert_eq!(t.acquired.len(), 1);
    }

    /// Opus H1: another Kubeify installation's records are never this
    /// one's, not even when they point where it would point the name.
    #[test]
    fn other_installations_records_are_conflicts() {
        let mut theirs = rec("1", "A", "203.0.113.7", true, false);
        theirs.comment = Some(super::super::client::owned_comment(
            "zzzzz99999",
            "app domain",
        ));
        let want = want("app.example.com", NameKind::Domain, None);
        let adopt = adoptable(&want, false);
        let none = BTreeSet::new();
        let f = classify(std::slice::from_ref(&theirs), &own(&none, &none, &adopt));
        assert!(f.ours.is_empty() && f.conflicts.len() == 1 && !f.adopted);
        // Legacy marks (no installation marker) are only adopted like
        // records nobody marked.
        let mut legacy = theirs.clone();
        legacy.comment = Some("Managed by Kubeify (app domain)".into());
        let f = classify(std::slice::from_ref(&legacy), &own(&none, &none, &adopt));
        assert!(f.adopted && f.ours.len() == 1);
        legacy.content = "192.0.2.99".into();
        let f = classify(&[legacy], &own(&none, &none, &adopt));
        assert!(!f.adopted && f.conflicts.len() == 1);
    }

    /// Opus M3: records someone made that already point where Kubeify
    /// would are adopted (all or nothing), keeping their proxy state.
    #[test]
    fn matching_records_are_adopted() {
        let want = want("app.example.com", NameKind::Domain, None);
        let adopt = adoptable(&want, false);
        let none = BTreeSet::new();
        // A proxied CNAME to the ingress name, or the servers' addresses.
        for found in [
            vec![rec("1", "CNAME", "ingress.example.com.", true, false)],
            vec![
                rec("1", "A", "203.0.113.7", true, false),
                rec("2", "AAAA", "2001:DB8::7", true, false),
            ],
        ] {
            let f = classify(&found, &own(&none, &none, &adopt));
            assert!(f.adopted && f.conflicts.is_empty(), "{found:?}");
            assert_eq!(f.acquired.len(), found.len());
        }
        // One record elsewhere: nothing is adopted.
        let found = vec![
            rec("1", "A", "203.0.113.7", true, false),
            rec("2", "A", "192.0.2.50", true, false),
        ];
        let f = classify(&found, &own(&none, &none, &adopt));
        assert!(!f.adopted && f.conflicts.len() == 2 && f.ours.is_empty());
    }

    #[test]
    fn changes_rewrite_in_place_and_delete_before_creating() {
        let c = comment(MARK, NameKind::Domain);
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
        // A → CNAME: the record turns into the CNAME in place (no gap
        // without a record, Opus L-g); others of the name go first.
        let cn = Desired {
            record_type: "CNAME".into(),
            content: "ingress.example.com".into(),
        };
        let ch = changes(
            "app.example.com",
            std::slice::from_ref(&cn),
            true,
            &c,
            &ours,
        );
        assert!(
            matches!(&ch[..], [Change::Update { id, record }] if id == "1" && record.record_type == "CNAME")
        );
        let two = vec![
            rec("1", "A", "203.0.113.7", true, true),
            rec("2", "AAAA", "2001:db8::7", true, true),
        ];
        let ch = changes("app.example.com", std::slice::from_ref(&cn), true, &c, &two);
        assert!(
            matches!(&ch[..], [Change::Delete { id: d }, Change::Update { id: u, record }]
                if d == "1" && u == "2" && record.record_type == "CNAME"),
            "{ch:?}"
        );
        // CNAME → A + AAAA: the CNAME turns into the A record, then the
        // AAAA record is created.
        let cname = vec![rec("9", "CNAME", "ingress.example.com", true, true)];
        let aaaa = Desired {
            record_type: "AAAA".into(),
            content: "2001:db8::7".into(),
        };
        let ch = changes("app.example.com", &[a.clone(), aaaa], true, &c, &cname);
        assert!(
            matches!(&ch[..], [Change::Update { id, record: r1 }, Change::Create { record: r2 }]
                if id == "9" && r1.record_type == "A" && r2.record_type == "AAAA"),
            "{ch:?}"
        );
        // Taken-over records get this installation's comment.
        let foreign = vec![rec("9", "A", "203.0.113.7", true, false)];
        let ch = changes("app.example.com", &[a], true, &c, &foreign);
        assert!(
            matches!(&ch[..], [Change::Update { record, .. }] if record.comment.as_deref() == Some(c.as_str()))
        );
    }

    /// Applies `ch` to `ours` one change at a time, as the reconciler does,
    /// stopping before change `fail_at` (a refused call). Returns the
    /// records after each applied change.
    fn apply(ours: &[DnsRecord], ch: &[Change], fail_at: Option<usize>) -> Vec<Vec<DnsRecord>> {
        let mut cur = ours.to_vec();
        let mut states = Vec::new();
        for (i, c) in ch.iter().enumerate() {
            if fail_at == Some(i) {
                break;
            }
            match c {
                Change::Delete { id } => cur.retain(|r| &r.id != id),
                Change::Update { id, record } => {
                    let r = cur.iter_mut().find(|r| &r.id == id).unwrap();
                    r.record_type.clone_from(&record.record_type);
                    r.content.clone_from(&record.content);
                    r.proxied = record.proxied;
                }
                Change::Create { record } => cur.push(DnsRecord {
                    id: format!("new{i}"),
                    name: record.name.clone(),
                    record_type: record.record_type.clone(),
                    content: record.content.clone(),
                    proxied: record.proxied,
                    ttl: Some(1),
                    comment: record.comment.clone(),
                    tags: vec![],
                }),
            }
            states.push(cur.clone());
        }
        states
    }

    /// Sol H1: converting a mixed set (one orange A before a grey AAAA) to
    /// a proxied CNAME keeps the orange record as the survivor: the grey
    /// one goes first, the orange one is rewritten last. The name stays
    /// proxied after every call, and after a failed overwrite.
    #[test]
    fn mixed_sets_keep_an_orange_survivor() {
        let c = comment(MARK, NameKind::Domain);
        let cn = Desired {
            record_type: "CNAME".into(),
            content: "ingress.example.com".into(),
        };
        for ours in [
            vec![
                rec("1", "A", "203.0.113.7", true, true),
                rec("2", "AAAA", "2001:db8::7", false, true),
            ],
            vec![
                rec("2", "AAAA", "2001:db8::7", false, true),
                rec("1", "A", "203.0.113.7", true, true),
            ],
            vec![
                rec("1", "A", "203.0.113.7", true, true),
                rec("2", "AAAA", "2001:db8::7", false, true),
                rec("3", "A", "203.0.113.8", false, true),
            ],
        ] {
            assert!(effectively_proxied(&ours));
            let ch = changes(
                "app.example.com",
                std::slice::from_ref(&cn),
                true,
                &c,
                &ours,
            );
            assert!(
                matches!(ch.last(), Some(Change::Update { id, record }) if id == "1" && record.record_type == "CNAME"),
                "the orange A is the survivor: {ch:?}"
            );
            for (i, st) in apply(&ours, &ch, None).iter().enumerate() {
                assert!(
                    effectively_proxied(st),
                    "after change {i} of {ch:?}: {st:?}"
                );
            }
            // The overwrite fails: the deletes happened, the orange A is
            // still there.
            let failed = apply(&ours, &ch, Some(ch.len() - 1));
            let last = failed.last().cloned().unwrap_or_else(|| ours.clone());
            assert!(effectively_proxied(&last), "{last:?}");
            assert_eq!(last.len(), 1);
            // The finished state: one orange CNAME.
            let done = apply(&ours, &ch, None).pop().unwrap();
            assert!(
                matches!(&done[..], [r] if r.record_type == "CNAME" && r.proxied == Some(true))
            );
        }
    }

    #[test]
    fn ssl_rules_cover_the_names_in_few_rules() {
        let hosts: Vec<String> = (0..300).map(|i| format!("app{i}.example.com")).collect();
        let mut with_wild = hosts.clone();
        with_wild.push("*.example.com".into());
        let conn = Uuid::from_u128(0xfeed_0000_0000_0000_0000_0000_beef_0001);
        let prefix = ssl_rule_prefix(MARK, conn);
        assert_eq!(prefix, "kubeify_ssl_abcde12345_beef0001_");
        // Two connections made in the same millisecond (UUIDv7: the time
        // comes first) never share a prefix.
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        assert_ne!(ssl_rule_prefix(MARK, a), ssl_rule_prefix(MARK, b));
        let rules = ssl_rules(&prefix, &with_wild);
        assert!(rules.len() > 1 && rules.len() < 10, "{}", rules.len());
        for (i, r) in rules.iter().enumerate() {
            assert!(r.expression.len() <= MAX_EXPRESSION);
            assert_eq!(
                r.reference.as_deref(),
                Some(format!("{prefix}{i}").as_str())
            );
            assert_eq!(r.action_parameters, json!({"ssl": "strict"}));
            assert!(is_ssl_rule(r, &prefix));
            // Opus H1: another installation's (or connection's) rules are
            // never this one's.
            assert!(!is_ssl_rule(r, &ssl_rule_prefix("zzzzz99999", conn)));
            assert!(!is_ssl_rule(r, &ssl_rule_prefix(MARK, Uuid::from_u128(7))));
        }
        let all: String = rules.iter().map(|r| r.expression.clone()).collect();
        assert!(
            all.contains("\"app299.example.com\"") && all.contains("wildcard \"*.example.com\"")
        );
        assert_eq!(
            expression(&["a.example.com".into(), "b.example.com".into()]),
            "(http.host in {\"a.example.com\" \"b.example.com\"})"
        );
        assert!(ssl_rules(&prefix, &[]).is_empty());
        // Sol R2-7: the generated names' wildcard stands for the routed
        // names it covers, listed exactly, wherever its base is; an
        // explicit wildcard route is the wildcard itself.
        let covers = vec!["a.apps.example.com".to_owned()];
        let mut base = want("*.apps.example.com", NameKind::Base, None);
        base.covers = covers.clone();
        assert_eq!(rule_names(&base), covers);
        assert!(!explicit_wildcard(&base));
        let explicit = want("*.apps.example.com", NameKind::Domain, None);
        assert_eq!(rule_names(&explicit), ["*.apps.example.com"]);
        assert!(explicit_wildcard(&explicit));
        assert!(sets_ssl(&rules[0]));
        assert!(same_rule(&rules[0], &rules[0].clone()));
    }

    /// Sol #11 with n79 (merge): strict rules move behind anyone else's SSL
    /// rule but not behind this installation's own (another connection's,
    /// the customer domains' `ssl: full`); the `ssl: full` rules move
    /// behind every other SSL rule. The settled order needs no move.
    #[test]
    fn rule_order_settles() {
        let rule = |r: &str, ssl: &str, id: &str| Rule {
            id: Some(id.into()),
            reference: Some(r.into()),
            expression: "(http.host in {\"x\"})".into(),
            description: None,
            action: "set_config".into(),
            action_parameters: json!({"ssl": ssl}),
            enabled: Some(true),
        };
        let a = ssl_rule_prefix(MARK, Uuid::from_u128(0x1111_1111));
        let b = ssl_rule_prefix(MARK, Uuid::from_u128(0x2222_2222));
        let full = super::super::saas::full_rule_ref(MARK);
        let strict_moves = |all: &[Rule], prefix: &str| {
            to_move_last(
                all,
                |r| is_ssl_rule(r, prefix),
                |r| is_installation_ssl_rule(r, MARK) || is_full_rule(r, MARK),
            )
        };
        let full_moves = |all: &[Rule]| to_move_last(all, |r| is_full_rule(r, MARK), |_| false);
        // Two connections' strict rules and the `ssl: full` rule in any
        // order among themselves: nothing moves (they name other hosts).
        let own = vec![
            rule(&format!("{a}0"), "strict", "a0"),
            rule(&format!("{full}0"), "full", "f0"),
            rule(&format!("{b}0"), "strict", "b0"),
        ];
        assert!(strict_moves(&own, &a).is_empty());
        assert!(strict_moves(&own, &b).is_empty());
        assert!(full_moves(&own).is_empty());
        // Opus L-d: another installation's rules (strict or `ssl: full`)
        // after ours are not someone else's override: no move, so two
        // installations on one zone never move rules back and forth.
        let shared = vec![
            rule(&format!("{a}0"), "strict", "a0"),
            rule(&format!("{full}0"), "full", "f0"),
            rule("kubeify_ssl_zzzzz99999_00000000_0", "strict", "x1"),
            rule("kubeify_saas_full_zzzzz99999_0", "full", "x2"),
        ];
        assert!(strict_moves(&shared, &a).is_empty());
        assert!(full_moves(&shared).is_empty());
        let theirs = |r: &Rule| {
            r.reference
                .as_deref()
                .is_some_and(|x| x.starts_with("kubeify_ssl_zzzzz99999_"))
        };
        assert!(to_move_last(&shared, theirs, |_| false).is_empty());
        assert!(!others_set_ssl(&shared));
        // Someone else's SSL rule (another installation's too) after them:
        // each kind moves behind it; a rule without `ssl` does not count.
        let mut all = own;
        all.push(rule("owner_late", "flexible", "o1"));
        all.push(rule("kubeify_ssl_zzzzz99999_00000000_0", "strict", "x1"));
        let mut other = rule("owner_cache", "strict", "o2");
        other.action_parameters = json!({"cache": true});
        all.push(other);
        assert_eq!(strict_moves(&all, &a), ["a0"]);
        assert_eq!(strict_moves(&all, &b), ["b0"]);
        assert_eq!(full_moves(&all), ["f0"]);
        assert!(others_set_ssl(&all));
        // Settled: others', strict, `ssl: full`.
        let settled = vec![
            rule("owner_late", "flexible", "o1"),
            rule(&format!("{a}0"), "strict", "a0"),
            rule(&format!("{b}0"), "strict", "b0"),
            rule(&format!("{full}0"), "full", "f0"),
        ];
        assert!(strict_moves(&settled, &a).is_empty());
        assert!(strict_moves(&settled, &b).is_empty());
        assert!(full_moves(&settled).is_empty());
        // A disabled rule decides nothing.
        let mut off = rule("owner_off", "strict", "o3");
        off.enabled = Some(false);
        let mut with_off = settled;
        with_off.push(off);
        assert!(full_moves(&with_off).is_empty());
    }

    /// Sol R2-1: one proxied record proxies the whole name (Cloudflare's
    /// mixed-set semantics); TXT and the like do not count.
    #[test]
    fn one_orange_record_proxies_the_name() {
        let orange = rec("1", "A", "203.0.113.7", true, false);
        let grey = rec("2", "AAAA", "2001:db8::7", false, false);
        let mut txt = rec("3", "TXT", "x", true, false);
        txt.proxied = Some(true);
        assert!(effectively_proxied([&orange, &grey]));
        assert!(!effectively_proxied([&grey]));
        assert!(!effectively_proxied([&txt]));
        assert!(!effectively_proxied(std::iter::empty()));
    }

    /// Opus L-a: adopted DNS-only records stay DNS only under `auto`; an
    /// explicit choice still wins.
    #[test]
    fn adopted_grey_names_stay_dns_only_under_auto() {
        let mut w = want("app.example.com", NameKind::Domain, None);
        w.adopted_grey = true;
        let (p, why) = proxied(&w, "example.com");
        assert!(!p && why.unwrap().contains("adopted"));
        w.pref = Some(true);
        assert!(proxied(&w, "example.com").0);
    }

    /// Sol R2-7, H7: names under an explicit wildcard's base with a record
    /// Kubeify does not own now, at any depth, are what its rule would also
    /// cover. Ownership is the record's (marker or stored ID), never a
    /// local row: a name Kubeify tracks as a `conflict` still counts.
    #[test]
    fn wildcard_overlap_lists_unmanaged_names_under_the_base() {
        let r = |id: &str, name: &str, t: &str, ours: bool| {
            let mut x = rec(id, t, "192.0.2.1", false, ours);
            x.name = name.into();
            x
        };
        let found = vec![
            r("w", "*.apps.example.com", "CNAME", false),
            r("1", "a.apps.example.com", "A", false),
            r("2", "api.team.apps.example.com", "A", false),
            r("3", "_acme-challenge.apps.example.com", "TXT", false),
            r("4", "Kube.apps.example.com.", "A", false),
            r("5", "apps.example.com", "A", false),
            r("6", "other.example.com", "A", false),
            r("7", "marked.apps.example.com", "A", true),
            // Kubeify manages `grafana` (a row), but the record there is
            // someone else's: overlap all the same.
            r("8", "grafana.apps.example.com", "A", false),
        ];
        let owned: BTreeSet<String> = ["1".to_owned()].into();
        assert_eq!(
            wildcard_overlap("*.apps.example.com", &found, MARK, &owned, &BTreeSet::new()),
            [
                "api.team.apps.example.com",
                "grafana.apps.example.com",
                "kube.apps.example.com"
            ]
        );
        // Sol r4 H7: a marked record another connection holds (another
        // owner's name of this installation) is overlap too.
        let held: BTreeSet<String> = ["7".to_owned()].into();
        assert_eq!(
            wildcard_overlap("*.apps.example.com", &found, MARK, &owned, &held),
            [
                "api.team.apps.example.com",
                "grafana.apps.example.com",
                "kube.apps.example.com",
                "marked.apps.example.com"
            ]
        );
    }

    /// Sol R2-3, R2-6: policy only with authority, and it outlives the
    /// proxy by the propagation delay.
    #[test]
    fn policy_needs_authority_and_outlives_the_proxy() {
        let now = time::OffsetDateTime::now_utc();
        let base = PolicyInput {
            authority: true,
            conflict: false,
            fallback: false,
            proxied: true,
            proxied_live: false,
            proxied_off_at: None,
            now,
        };
        assert!(has_policy(&base));
        assert!(!has_policy(&PolicyInput {
            authority: false,
            ..base
        }));
        assert!(!has_policy(&PolicyInput {
            conflict: true,
            ..base
        }));
        assert!(!has_policy(&PolicyInput {
            fallback: true,
            ..base
        }));
        // Switched off but still proxied at Cloudflare: kept.
        let off = PolicyInput {
            proxied: false,
            proxied_live: true,
            ..base
        };
        assert!(has_policy(&off));
        // DNS only now: kept for the propagation delay, then dropped.
        let grey = PolicyInput {
            proxied: false,
            proxied_live: false,
            proxied_off_at: Some(now - time::Duration::minutes(2)),
            ..base
        };
        assert!(has_policy(&grey));
        let later = PolicyInput {
            proxied_off_at: Some(now - POLICY_AFTER_PROXY - time::Duration::minutes(1)),
            ..grey
        };
        assert!(!has_policy(&later));
        assert!(!keeps_policy(&later));
        // Opus N-1: a live name that got a conflict, or lost authority,
        // keeps what it has (never gains more); not live any more and past
        // the delay, it goes.
        let live_conflict = PolicyInput {
            proxied_live: true,
            conflict: true,
            authority: false,
            ..base
        };
        assert!(keeps_policy(&live_conflict) && !has_policy(&live_conflict));
        assert!(!keeps_policy(&PolicyInput {
            proxied_live: false,
            ..live_conflict
        }));
        assert!(keeps_policy(&PolicyInput {
            proxied_live: false,
            proxied_off_at: Some(now - time::Duration::minutes(1)),
            ..live_conflict
        }));
        assert!(!keeps_policy(&PolicyInput {
            fallback: true,
            ..live_conflict
        }));
    }
}
