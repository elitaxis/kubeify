//! ACME (RFC 8555) through `instant-acme`: the instance account, and one
//! order from creation to the issued chain.
//!
//! - HTTP goes through `reqwest` (rustls, platform roots plus
//!   `certs.acme_ca_file` for private CAs and tests).
//! - One account per directory URL, created on first use under an advisory
//!   lock (two instances never register two accounts), its key encrypted
//!   with the instance data key. External account binding (ZeroSSL and
//!   similar) comes from the ACME settings.
//! - HTTP-01 tokens go to Postgres (any instance answers them); DNS-01
//!   records go through the org's (or instance's) DNS provider and are
//!   removed afterwards whatever happened.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    ExternalAccountKey, HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, Problem,
    RetryPolicy,
};
use kubeify_core::OrgId;
use kubeify_db::certs::{self as db, Certificate, DnsProvider as DnsRow};
use kubeify_db::queue::JobContext;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::dns::{self, DnsError, DnsProvider, ProviderSpec, TxtRecord};
use super::pem::{self, KeyType, ParsedChain};
use crate::secrets::SecretContext;
use crate::state::AppState;

/// How long an HTTP-01 token is answered.
pub const TOKEN_TTL: time::Duration = time::Duration::hours(1);

/// Why an order failed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum IssueError {
    /// The CA refused or the validation failed.
    #[error("{message}")]
    Acme {
        /// What the CA said.
        message: String,
        /// `rateLimited`.
        rate_limited: bool,
    },
    /// DNS-01 provider failure.
    #[error(transparent)]
    Dns(#[from] DnsError),
    /// Configuration missing or invalid.
    #[error("{0}")]
    Config(String),
    /// Internal failure (database, encryption).
    #[error("{0}")]
    Internal(String),
    /// The job was cancelled.
    #[error("cancelled")]
    Cancelled,
}

impl From<kubeify_db::DbError> for IssueError {
    fn from(e: kubeify_db::DbError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<crate::secrets::CryptoError> for IssueError {
    fn from(e: crate::secrets::CryptoError) -> Self {
        Self::Internal(e.to_string())
    }
}

/// Text of an ACME problem (type, detail, subproblems).
#[must_use]
pub fn problem_text(p: &Problem) -> String {
    let kind = p
        .r#type
        .as_deref()
        .and_then(|t| t.rsplit(':').next())
        .unwrap_or("error");
    let mut s = format!("{kind}: {}", p.detail.as_deref().unwrap_or("no detail"));
    for sp in &p.subproblems {
        if let Some(d) = &sp.detail {
            s.push_str("; ");
            s.push_str(d);
        }
    }
    s
}

/// An error with its sources ("error sending request: connection refused").
fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut source = e.source();
    while let Some(x) = source {
        let t = x.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        source = x.source();
    }
    s
}

fn acme_err(e: instant_acme::Error) -> IssueError {
    match e {
        instant_acme::Error::Api(p) => IssueError::Acme {
            rate_limited: p
                .r#type
                .as_deref()
                .is_some_and(|t| t.ends_with(":rateLimited")),
            message: problem_text(&p),
        },
        instant_acme::Error::Timeout(_) => IssueError::Acme {
            message: "The certificate provider didn’t finish in time.".into(),
            rate_limited: false,
        },
        other => IssueError::Acme {
            message: chain(&other),
            rate_limited: false,
        },
    }
}

// ------------------------------------------------------------------- HTTP

/// `instant-acme` over `reqwest`.
struct ReqwestHttp(reqwest::Client);

impl HttpClient for ReqwestHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            use http_body_util::BodyExt as _;
            let (parts, body) = req.into_parts();
            let bytes = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(never) => match never {},
            };
            let req = reqwest::Request::try_from(http::Request::from_parts(parts, bytes))
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let resp = client
                .execute(req)
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e.without_url())))?;
            Ok(BytesResponse::from(http::Response::<reqwest::Body>::from(
                resp,
            )))
        })
    }
}

fn http_client(state: &AppState) -> Result<Box<dyn HttpClient>, IssueError> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(3))
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("Kubeify/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = &state.config.certs.acme_ca_file {
        let pem = std::fs::read(path).map_err(|e| {
            IssueError::Config(format!(
                "Kubeify couldn’t read the certificate provider’s file {} (certs.acme_ca_file). Details: {e}",
                path.display()
            ))
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| {
            IssueError::Config(
                "Use a PEM file for the certificate provider (certs.acme_ca_file).".into(),
            )
        })?;
        b = b.tls_certs_merge(certs);
    }
    let c = b
        .build()
        .map_err(|e| IssueError::Internal(format!("HTTP client: {e}")))?;
    Ok(Box::new(ReqwestHttp(c)))
}

// --------------------------------------------------------------- settings

/// The ACME settings in force (stored, else configuration defaults).
#[derive(Debug, Clone)]
pub struct Effective {
    /// Directory.
    pub directory_url: String,
    /// Contact.
    pub contact_email: Option<String>,
    /// EAB key ID.
    pub eab_kid: Option<String>,
    /// EAB HMAC key (decoded).
    pub eab_hmac: Option<Zeroizing<Vec<u8>>>,
    /// Key type of new certificates.
    pub key_type: KeyType,
    /// Renew this many days before expiry.
    pub renew_before_days: i64,
    /// Issue for routed names automatically.
    pub auto_issue: bool,
}

/// Encryption context of the EAB HMAC key.
#[must_use]
pub fn eab_context() -> SecretContext {
    SecretContext::instance("acme.eab_hmac_key")
}

/// Encryption context of an ACME account's credentials.
#[must_use]
pub fn account_context(id: Uuid) -> SecretContext {
    SecretContext::instance("acme.account").for_object(id)
}

/// Encryption context of a certificate's private key.
#[must_use]
pub fn key_context(org: Option<OrgId>, id: Uuid) -> SecretContext {
    match org {
        Some(o) => SecretContext::org(o, "certificate.key"),
        None => SecretContext::instance("certificate.key"),
    }
    .for_object(id)
}

/// Encryption context of a DNS provider's credentials.
#[must_use]
pub fn provider_context(org: Option<OrgId>, id: Uuid) -> SecretContext {
    match org {
        Some(o) => SecretContext::org(o, "dns_provider.credentials"),
        None => SecretContext::instance("dns_provider.credentials"),
    }
    .for_object(id)
}

/// The settings in force.
pub async fn effective(state: &AppState) -> Result<Effective, IssueError> {
    let stored = db::get_acme_settings(&state.pool).await?;
    let Some(s) = stored else {
        return Ok(Effective {
            directory_url: state.config.certs.acme_directory_url.clone(),
            contact_email: None,
            eab_kid: None,
            eab_hmac: None,
            key_type: KeyType::EcdsaP256,
            renew_before_days: 30,
            auto_issue: true,
        });
    };
    let eab_hmac = match &s.eab_hmac_key {
        Some(ct) => Some(Zeroizing::new(
            state
                .keyring
                .decrypt(&eab_context(), ct)
                .await?
                .expose()
                .to_vec(),
        )),
        None => None,
    };
    Ok(Effective {
        directory_url: s.directory_url,
        contact_email: s.contact_email,
        eab_kid: s.eab_kid,
        eab_hmac,
        key_type: KeyType::parse(&s.key_type).unwrap_or(KeyType::EcdsaP256),
        renew_before_days: i64::from(s.renew_before_days),
        auto_issue: s.auto_issue,
    })
}

/// Serializes account registration within this instance, so at most one
/// issuance per instance ever holds a connection for it.
static REGISTERING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The account for the directory in force (created on first use).
///
/// Registration is serialized across instances with a transaction-scoped
/// advisory lock taken with `pg_try_advisory_xact_lock`: an instance that
/// does not get it releases its connection and looks again shortly (the
/// holder is registering), so no pooled connection ever waits on the lock.
pub async fn account(state: &AppState, eff: &Effective) -> Result<(Account, Uuid), IssueError> {
    if let Some(a) = db::get_acme_account(&state.pool, &eff.directory_url).await? {
        return restore(state, &a).await;
    }
    let _registering = REGISTERING.lock().await;
    let mut tx = None;
    for _ in 0..120 {
        if let Some(a) = db::get_acme_account(&state.pool, &eff.directory_url).await? {
            return restore(state, &a).await;
        }
        let mut t = state
            .pool
            .begin()
            .await
            .map_err(|e| IssueError::Internal(e.to_string()))?;
        let got: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtext('kubeify.acme_account'))",
        )
        .fetch_one(&mut *t)
        .await
        .map_err(|e| IssueError::Internal(e.to_string()))?;
        if got {
            tx = Some(t);
            break;
        }
        drop(t);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let Some(mut tx) = tx else {
        return Err(IssueError::Internal(
            "Another main Kubeify server is still setting up the certificate provider account."
                .into(),
        ));
    };
    if let Some(a) = db::get_acme_account(&mut *tx, &eff.directory_url).await? {
        tx.commit()
            .await
            .map_err(|e| IssueError::Internal(e.to_string()))?;
        return restore(state, &a).await;
    }
    let contact = eff.contact_email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let eab = match (&eff.eab_kid, &eff.eab_hmac) {
        (Some(kid), Some(key)) => Some(ExternalAccountKey::new(kid.clone(), key)),
        _ => None,
    };
    let (acct, creds) = Account::builder_with_http(http_client(state)?)
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            eff.directory_url.clone(),
            eab.as_ref(),
        )
        .await
        .map_err(acme_err)?;
    let id = Uuid::now_v7();
    let json = Zeroizing::new(
        serde_json::to_vec(&creds).map_err(|e| IssueError::Internal(e.to_string()))?,
    );
    let ct = state.keyring.encrypt(&account_context(id), &json).await?;
    let stored = db::insert_acme_account(
        &mut tx,
        id,
        &eff.directory_url,
        eff.contact_email.as_deref(),
        acct.id(),
        &ct,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| IssueError::Internal(e.to_string()))?;
    tracing::info!(directory = %eff.directory_url, "registered an ACME account");
    Ok((acct, stored.id))
}

async fn restore(state: &AppState, a: &db::AcmeAccount) -> Result<(Account, Uuid), IssueError> {
    let plain = state
        .keyring
        .decrypt(&account_context(a.id), &a.credentials)
        .await?;
    let creds: AccountCredentials = serde_json::from_slice(plain.expose()).map_err(|_| {
        IssueError::Internal("Kubeify can’t read the saved certificate provider account.".into())
    })?;
    let acct = Account::builder_with_http(http_client(state)?)
        .from_credentials(creds)
        .await
        .map_err(acme_err)?;
    Ok((acct, a.id))
}

// ------------------------------------------------------------ DNS-01 setup

/// What answers DNS-01 for a name: a DNS provider (Route 53, RFC 2136) or
/// a Cloudflare connection (n76). Both share one ID space (migrated
/// connections kept their provider's ID), so a certificate's
/// `dns_provider_id` and a DNS-01 record's `provider_id` name either.
#[derive(Debug, Clone)]
pub enum Dns01Source {
    /// A DNS provider.
    Provider(DnsRow),
    /// A Cloudflare connection.
    Connection(kubeify_db::cloudflare::Connection),
}

impl Dns01Source {
    /// Its ID.
    #[must_use]
    pub const fn id(&self) -> Uuid {
        match self {
            Self::Provider(p) => p.id,
            Self::Connection(c) => c.id,
        }
    }

    /// Owning org (None: instance).
    #[must_use]
    pub const fn org_id(&self) -> Option<OrgId> {
        match self {
            Self::Provider(p) => p.org_id,
            Self::Connection(c) => c.org_id,
        }
    }

    /// The zones it answers for (empty: ask the provider).
    #[must_use]
    pub fn zones(&self) -> Vec<String> {
        match self {
            Self::Provider(p) => p.zones.clone(),
            Self::Connection(c) => crate::cloudflare::connections::zone_names(c),
        }
    }

    /// Name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Provider(p) => &p.name,
            Self::Connection(c) => &c.name,
        }
    }
}

/// The DNS-01 sources of an org (`Some`) or the instance (`None`):
/// DNS providers, then Cloudflare connections.
pub async fn sources(
    state: &AppState,
    org: Option<OrgId>,
) -> Result<Vec<Dns01Source>, kubeify_db::DbError> {
    let mut out: Vec<Dns01Source> = db::list_dns_providers(&state.pool, org)
        .await?
        .into_iter()
        .map(Dns01Source::Provider)
        .collect();
    out.extend(
        kubeify_db::cloudflare::list_connections(&state.pool, org)
            .await?
            .into_iter()
            .map(Dns01Source::Connection),
    );
    Ok(out)
}

/// A DNS provider or Cloudflare connection by ID.
pub async fn source_by_id(
    state: &AppState,
    id: Uuid,
) -> Result<Option<Dns01Source>, kubeify_db::DbError> {
    if let Some(p) = db::get_dns_provider(&state.pool, id).await? {
        return Ok(Some(Dns01Source::Provider(p)));
    }
    Ok(kubeify_db::cloudflare::get_connection(&state.pool, id)
        .await?
        .map(Dns01Source::Connection))
}

/// The DNS provider for a DNS-01 identifier.
pub async fn provider_for(
    state: &AppState,
    cert: &Certificate,
    identifier: &str,
) -> Result<Arc<dyn DnsProvider>, IssueError> {
    let row = provider_row_for(state, cert, identifier).await?;
    build_provider(state, &row).await
}

/// The stored DNS provider or Cloudflare connection that answers for a
/// DNS-01 identifier.
pub async fn provider_row_for(
    state: &AppState,
    cert: &Certificate,
    identifier: &str,
) -> Result<Dns01Source, IssueError> {
    let fqdn = dns::challenge_name(identifier);
    // Instance providers answer for instance certificates, and for org
    // certificates only under the instance's wildcard base (generated and
    // preview names); every other org name uses the org's own providers
    // (or HTTP-01), so one org cannot make the instance's DNS credentials
    // validate names it picks.
    let instance_ok = cert.org_id.is_none()
        || kubeify_db::routing::settings(&state.pool)
            .await?
            .preview_base_domain
            .is_some_and(|b| under_base(identifier, &b));
    // While the instance has a single org, the instance's Cloudflare
    // connections also answer for that org's names (n78, like n63); its own
    // sources come first. A second org ends that: its names then need the
    // org's own token.
    let single_org = cert.org_id.is_some()
        && !instance_ok
        && crate::cloudflare::dns::single_org(&state.pool).await?;
    let instance_connection =
        |s: &Dns01Source| s.org_id().is_none() && matches!(s, Dns01Source::Connection(_));
    let allowed = |s: &Dns01Source| {
        (s.org_id().is_none() && (instance_ok || (single_org && instance_connection(s))))
            || (s.org_id().is_some() && s.org_id() == cert.org_id)
    };
    // The certificate's chosen provider, while it exists and may answer;
    // otherwise the choice by zone (a deleted provider's ID may linger:
    // the reference has no foreign key since n76; an instance connection
    // chosen while the instance had a single org is chosen again by zone).
    if let Some(id) = cert.dns_provider_id
        && let Some(s) = source_by_id(state, id).await?
    {
        if allowed(&s) {
            return Ok(s);
        }
        if !(cert.org_id.is_some() && instance_connection(&s)) {
            return Err(IssueError::Config(
                "This DNS provider can’t verify this domain. Choose one that manages its DNS records.".into(),
            ));
        }
    }
    let mut all = sources(state, cert.org_id).await?;
    if cert.org_id.is_some() && instance_ok {
        all.extend(sources(state, None).await?);
    }
    let picked = match pick_provider(&fqdn, &all) {
        Some(p) => Some(p.clone()),
        None if single_org => {
            // Only a connection whose checked zones hold the name (never
            // the "only source without a zone list" fallback).
            let instance: Vec<Dns01Source> = sources(state, None)
                .await?
                .into_iter()
                .filter(|s| instance_connection(s) && !s.zones().is_empty())
                .collect();
            pick_provider(&fqdn, &instance).cloned()
        }
        None => None,
    };
    picked.ok_or_else(|| {
        IssueError::Config(format!(
            "Kubeify has no DNS provider for {identifier}. Connect Cloudflare in Settings → Cloudflare or add the provider that manages this domain in Settings → Domains and certificates."
        ))
    })
}

/// Whether `identifier` (`name` or `*.name`) is the wildcard base `base`
/// or under it.
#[must_use]
pub fn under_base(identifier: &str, base: &str) -> bool {
    let id = identifier.strip_prefix("*.").unwrap_or(identifier);
    id == base || id.ends_with(&format!(".{base}"))
}

/// The source whose zones hold `fqdn` (longest match), else the only one
/// without zones.
#[must_use]
pub fn pick_provider<'a>(fqdn: &str, all: &'a [Dns01Source]) -> Option<&'a Dns01Source> {
    let matched = all
        .iter()
        .filter_map(|p| dns::configured_zone(fqdn, &p.zones()).map(|z| (z.len(), p)))
        .max_by_key(|(len, _)| *len)
        .map(|(_, p)| p);
    matched.or_else(|| {
        let open: Vec<&Dns01Source> = all.iter().filter(|p| p.zones().is_empty()).collect();
        (open.len() == 1).then(|| open[0])
    })
}

/// Decrypts a provider's credentials (or a connection's token) and builds
/// it.
pub async fn build_provider(
    state: &AppState,
    source: &Dns01Source,
) -> Result<Arc<dyn DnsProvider>, IssueError> {
    let row = match source {
        Dns01Source::Provider(p) => p,
        Dns01Source::Connection(c) => {
            let client = crate::cloudflare::connections::client_for(state, c)
                .await
                .map_err(|e| IssueError::Internal(e.to_string()))?;
            let zones = crate::cloudflare::check::parse_zones(&c.zones)
                .into_iter()
                .map(|z| (z.name, z.id))
                .collect();
            let marker = kubeify_db::cloudflare_dns::instance_marker(&state.pool).await?;
            return Ok(Arc::new(crate::cloudflare::dns01::CloudflareDns::new(
                state, c, client, zones, marker,
            )));
        }
    };
    let plain = state
        .keyring
        .decrypt(&provider_context(row.org_id, row.id), &row.credentials)
        .await?;
    let credentials: serde_json::Value = serde_json::from_slice(plain.expose()).map_err(|_| {
        IssueError::Internal("Kubeify can’t read the saved DNS provider credentials.".into())
    })?;
    let kind = dns::Kind::parse(&row.kind).ok_or_else(|| {
        IssueError::Config(format!(
            "Kubeify doesn’t recognize the DNS provider type {}.",
            row.kind
        ))
    })?;
    let spec = ProviderSpec {
        kind,
        config: row.config.clone(),
        credentials,
    };
    dns::build(&spec, &row.zones, &state.config.certs).map_err(IssueError::Dns)
}

fn resolvers(state: &AppState) -> Vec<std::net::SocketAddr> {
    if state.config.certs.dns_resolvers.is_empty() {
        dns::propagation::system_resolvers()
    } else {
        state.config.certs.dns_resolvers.clone()
    }
}

// ------------------------------------------------------------------ order

/// An issued certificate.
#[derive(Debug)]
pub struct Issued {
    /// Chain and facts.
    pub chain: ParsedChain,
    /// Private key (PKCS#8 PEM).
    pub key_pem: Zeroizing<String>,
    /// Account used.
    pub account_id: Uuid,
    /// Order URL.
    pub order_url: String,
}

async fn progress(ctx: Option<&JobContext>, pct: u8, msg: &str) {
    if let Some(c) = ctx {
        let _ = c.progress(Some(pct), msg.to_owned()).await;
    }
}

fn cancelled(ctx: Option<&JobContext>) -> bool {
    ctx.is_some_and(JobContext::is_cancelled)
}

/// Cleans up what an order put in place (always called). Each DNS-01
/// record is also remembered in the database while it exists, so a record
/// left behind by a process that died mid-order is removed later
/// ([`sweep_dns_records`]).
struct Cleanup<'a> {
    state: &'a AppState,
    cert_id: Uuid,
    records: Vec<(Uuid, Arc<dyn DnsProvider>, TxtRecord)>,
}

impl Cleanup<'_> {
    async fn run(self) {
        if let Err(e) = db::delete_http_challenges(&self.state.pool, self.cert_id).await {
            tracing::warn!(error = %e, "cannot remove HTTP-01 tokens");
        }
        for (id, p, r) in self.records {
            match p.cleanup(&r).await {
                Ok(()) => {
                    if let Err(e) = db::delete_dns_record(&self.state.pool, id).await {
                        tracing::warn!(error = %e, "cannot forget a removed DNS-01 record");
                    }
                }
                // Kept in the table: the sweep retries it.
                Err(e) => {
                    tracing::warn!(error = %e, fqdn = %r.fqdn, "cannot remove a DNS-01 record");
                }
            }
        }
    }
}

/// DNS-01 records older than this with no order running are leftovers.
pub const DNS_RECORD_STALE: time::Duration = time::Duration::minutes(30);
/// Leftover records are given up after this long (the provider keeps
/// refusing; they are logged).
pub const DNS_RECORD_GIVE_UP: time::Duration = time::Duration::days(7);

/// How long one sweep of leftover DNS-01 records may take (it runs in the
/// certificate reconcile pass, DS 5 #3).
pub const DNS_SWEEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// Removes DNS-01 records left behind by orders that never cleaned up (the
/// process died between creating a record and the order's end). Returns
/// how many were removed. Bounded by [`DNS_SWEEP_BUDGET`].
pub async fn sweep_dns_records(state: &AppState) -> Result<usize, kubeify_db::DbError> {
    sweep_dns_records_within(state, DNS_SWEEP_BUDGET).await
}

/// [`sweep_dns_records`] within `budget`: each removal gets what is left of
/// it, and a provider that fails once is not asked again in this sweep.
/// Records not tried stay claimed, so the next try is ten minutes later.
pub async fn sweep_dns_records_within(
    state: &AppState,
    budget: std::time::Duration,
) -> Result<usize, kubeify_db::DbError> {
    let now = OffsetDateTime::now_utc();
    let started = std::time::Instant::now();
    let mut failing = std::collections::HashSet::new();
    let mut removed = 0;
    for row in db::claim_stale_dns_records(&state.pool, now - DNS_RECORD_STALE).await? {
        let left = budget.saturating_sub(started.elapsed());
        if left.is_zero() {
            break;
        }
        if failing.contains(&row.provider_id) {
            continue;
        }
        let Ok(rec) = serde_json::from_value::<TxtRecord>(row.record.clone()) else {
            db::delete_dns_record(&state.pool, row.id).await?;
            continue;
        };
        let provider = match source_by_id(state, row.provider_id).await? {
            Some(p) => build_provider(state, &p).await,
            None => {
                db::delete_dns_record(&state.pool, row.id).await?;
                continue;
            }
        };
        let result = match provider {
            Ok(p) => match tokio::time::timeout(left, p.cleanup(&rec)).await {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_) => Err("The DNS provider didn’t answer in time.".to_owned()),
            },
            Err(e) => Err(e.to_string()),
        };
        if result.is_err() {
            failing.insert(row.provider_id);
        }
        match result {
            Ok(()) => {
                db::delete_dns_record(&state.pool, row.id).await?;
                removed += 1;
                tracing::info!(fqdn = %rec.fqdn, "removed a leftover DNS-01 record");
            }
            Err(e) if row.created_at < now - DNS_RECORD_GIVE_UP => {
                db::delete_dns_record(&state.pool, row.id).await?;
                tracing::warn!(fqdn = %rec.fqdn, error = %e, "giving up on a leftover DNS-01 record; remove it by hand");
            }
            Err(e) => {
                tracing::warn!(fqdn = %rec.fqdn, error = %e, "cannot remove a leftover DNS-01 record yet");
            }
        }
    }
    Ok(removed)
}

/// Runs one order for `cert` and returns the issued material.
pub async fn order(
    state: &AppState,
    cert: &Certificate,
    ctx: Option<&JobContext>,
) -> Result<Issued, IssueError> {
    let eff = effective(state).await?;
    let mut cleanup = Cleanup {
        state,
        cert_id: cert.id,
        records: Vec::new(),
    };
    let result = run_order(state, cert, &eff, ctx, &mut cleanup).await;
    cleanup.run().await;
    result
}

async fn run_order(
    state: &AppState,
    cert: &Certificate,
    eff: &Effective,
    ctx: Option<&JobContext>,
    cleanup: &mut Cleanup<'_>,
) -> Result<Issued, IssueError> {
    if cert.domains.is_empty() {
        return Err(IssueError::Config(
            "Add at least one domain to the certificate.".into(),
        ));
    }
    // An org's own certificate: its names are checked again at every order
    // (another org may route one by now; DS 5 #1). Automatic certificates
    // follow the org's own domains.
    if let Some(org) = cert.org_id
        && !cert.auto
    {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(kubeify_db::DbError::from)?;
        let public_host = crate::routing::public_base_host(state);
        match crate::routing::domains::check_certificate_names(
            &mut tx,
            org,
            &cert.domains,
            public_host.as_deref(),
        )
        .await
        {
            Ok(()) => {}
            Err(kubeify_core::Error::Conflict(m)) => return Err(IssueError::Config(m)),
            Err(e) => return Err(IssueError::Internal(e.to_string())),
        }
        tx.commit().await.map_err(kubeify_db::DbError::from)?;
    }
    progress(ctx, 5, "Contacting the certificate provider").await;
    let (acct, account_id) = account(state, eff).await?;
    let ids: Vec<Identifier> = cert
        .domains
        .iter()
        .map(|d| Identifier::Dns(d.clone()))
        .collect();
    let mut order = acct
        .new_order(&NewOrder::new(&ids))
        .await
        .map_err(acme_err)?;
    let order_url = order.url().to_owned();
    let prefer_dns = cert.challenge.as_deref() == Some("dns-01");
    progress(ctx, 15, "Preparing to verify the domains").await;
    let mut dns_waits: Vec<(String, String)> = Vec::new();
    {
        let mut authz = order.authorizations();
        while let Some(a) = authz.next().await {
            let mut a = a.map_err(acme_err)?;
            match a.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                other => {
                    return Err(IssueError::Acme {
                        message: format!(
                            "The certificate provider couldn’t verify the domain. Details: {other:?}"
                        ),
                        rate_limited: false,
                    });
                }
            }
            let ident = a.identifier();
            let wildcard = ident.wildcard;
            let name = match ident.identifier {
                Identifier::Dns(d) => d.clone(),
                _ => {
                    return Err(IssueError::Config(
                        "Use a domain name for the certificate.".into(),
                    ));
                }
            };
            let display = if wildcard {
                format!("*.{name}")
            } else {
                name.clone()
            };
            let kind = if wildcard || prefer_dns {
                ChallengeType::Dns01
            } else {
                ChallengeType::Http01
            };
            let Some(mut ch) = a.challenge(kind.clone()) else {
                return Err(IssueError::Acme {
                    message: format!(
                        "The certificate provider doesn’t offer this verification method for {display}. Method: {kind:?}"
                    ),
                    rate_limited: false,
                });
            };
            let key_auth = ch.key_authorization();
            if kind == ChallengeType::Http01 {
                db::put_http_challenge(
                    &state.pool,
                    &ch.token,
                    key_auth.as_str(),
                    cert.id,
                    &name,
                    OffsetDateTime::now_utc() + TOKEN_TTL,
                )
                .await?;
            } else {
                let row = provider_row_for(state, cert, &display).await?;
                let provider = build_provider(state, &row).await?;
                let fqdn = dns::challenge_name(&display);
                let value = key_auth.dns_value();
                let rec = provider.present(&fqdn, &value).await?;
                let id = Uuid::now_v7();
                // Remembered before anything else can fail (sweep).
                let stored = serde_json::to_value(&rec).unwrap_or_default();
                if let Err(e) =
                    db::insert_dns_record(&state.pool, id, cert.id, row.id(), &stored).await
                {
                    tracing::warn!(error = %e, fqdn = %rec.fqdn, "cannot remember a DNS-01 record");
                }
                cleanup.records.push((id, provider, rec));
                dns_waits.push((fqdn, value));
            }
            // HTTP-01 is ready now; DNS-01 only after propagation (below).
            if kind == ChallengeType::Http01 {
                ch.set_ready().await.map_err(acme_err)?;
            }
        }
    }
    if !dns_waits.is_empty() {
        progress(ctx, 30, "Waiting for the DNS record to appear").await;
        let resolvers = resolvers(state);
        for (fqdn, value) in &dns_waits {
            if cancelled(ctx) {
                return Err(IssueError::Cancelled);
            }
            dns::propagation::wait_for_txt(
                fqdn,
                value,
                &resolvers,
                state.config.certs.propagation_timeout,
            )
            .await?;
        }
        // Now tell the CA the DNS-01 challenges are ready.
        let mut authz = order.authorizations();
        while let Some(a) = authz.next().await {
            let mut a = a.map_err(acme_err)?;
            if a.status != AuthorizationStatus::Pending {
                continue;
            }
            if let Some(mut ch) = a.challenge(ChallengeType::Dns01)
                && ch.status == instant_acme::ChallengeStatus::Pending
            {
                ch.set_ready().await.map_err(acme_err)?;
            }
        }
    }
    if cancelled(ctx) {
        return Err(IssueError::Cancelled);
    }
    progress(
        ctx,
        50,
        "Waiting for the certificate provider to verify the domains",
    )
    .await;
    let status = order
        .poll_ready(
            &RetryPolicy::new()
                .initial_delay(Duration::from_secs(1))
                .backoff(1.5)
                .timeout(Duration::from_secs(180)),
        )
        .await
        .map_err(acme_err)?;
    if status != OrderStatus::Ready {
        return Err(IssueError::Acme {
            message: invalid_reason(&mut order).await,
            rate_limited: false,
        });
    }
    progress(ctx, 70, "finalizing").await;
    let kt = KeyType::parse(&cert.key_type).unwrap_or(eff.key_type);
    let key = pem::generate_key(kt).map_err(|e| IssueError::Internal(e.to_string()))?;
    let csr =
        pem::csr(&key.key_pair, &cert.domains).map_err(|e| IssueError::Internal(e.to_string()))?;
    order.finalize_csr(&csr).await.map_err(acme_err)?;
    let chain_pem = order
        .poll_certificate(
            &RetryPolicy::new()
                .initial_delay(Duration::from_secs(1))
                .backoff(1.5)
                .timeout(Duration::from_secs(120)),
        )
        .await
        .map_err(acme_err)?;
    let chain = pem::parse_chain(&chain_pem).map_err(|e| IssueError::Acme {
        message: format!(
            "The certificate provider returned certificates Kubeify can’t use. Details: {e}"
        ),
        rate_limited: false,
    })?;
    if !pem::key_matches(&chain, &key) {
        return Err(IssueError::Acme {
            message: "The certificate provider returned a certificate for a different key.".into(),
            rate_limited: false,
        });
    }
    progress(ctx, 90, "Saving the certificate").await;
    Ok(Issued {
        chain,
        key_pem: key.pkcs8_pem,
        account_id,
        order_url,
    })
}

/// The first validation error of an invalid order.
async fn invalid_reason(order: &mut instant_acme::Order) -> String {
    if let Some(p) = &order.state().error {
        return problem_text(p);
    }
    let mut authz = order.authorizations();
    while let Some(a) = authz.next().await {
        let Ok(a) = a else { continue };
        for c in &a.challenges {
            if let Some(p) = &c.error {
                return format!("{}: {}", a.identifier(), problem_text(p));
            }
        }
    }
    "The certificate provider rejected the request.".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems_read_well() {
        let p: Problem = serde_json::from_value(serde_json::json!({
            "type": "urn:ietf:params:acme:error:rateLimited",
            "detail": "too many certificates",
            "status": 429,
            "subproblems": []
        }))
        .unwrap_or_else(|_| Problem {
            r#type: None,
            detail: None,
            status: None,
            subproblems: vec![],
        });
        assert_eq!(problem_text(&p), "rateLimited: too many certificates");
        match acme_err(instant_acme::Error::Api(p)) {
            IssueError::Acme { rate_limited, .. } => assert!(rate_limited),
            other => panic!("unexpected {other:?}"),
        }
    }
}
