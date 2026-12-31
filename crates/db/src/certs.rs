//! Public TLS certificates (Phase 5, D12): ACME settings and accounts, DNS
//! providers (Route 53, RFC 2136; Cloudflare rows left by a previous
//! release are ignored, they are [`crate::cloudflare`] connections now), certificates (private keys arrive here already encrypted),
//! HTTP-01 challenge tokens, the names each Traefik routes over TLS, the
//! distribution state per Traefik, and raised expiry alerts.

use kubeify_core::{OrgId, ServerId, UserId};
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::DbError;

/// `NOTIFY` channel: routing or certificates changed; the `certs` leader
/// reconciles now instead of at its next tick.
pub const CHANNEL_CERTS: &str = "kubeify_certs";

/// Wakes the certificate reconciler (in the caller's transaction).
pub async fn notify_changed(conn: &mut PgConnection) -> Result<(), DbError> {
    sqlx::query!("SELECT pg_notify($1, 'changed')", CHANNEL_CERTS)
        .execute(conn)
        .await?;
    Ok(())
}

// ------------------------------------------------------------- settings

/// Instance ACME settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeSettings {
    /// ACME directory URL.
    pub directory_url: String,
    /// Account contact.
    pub contact_email: Option<String>,
    /// External account binding key ID.
    pub eab_kid: Option<String>,
    /// Encrypted EAB HMAC key.
    pub eab_hmac_key: Option<Vec<u8>>,
    /// Key type of new certificates.
    pub key_type: String,
    /// Renew this many days before expiry.
    pub renew_before_days: i32,
    /// Issue certificates for routed names automatically.
    pub auto_issue: bool,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// The stored ACME settings, if any were saved.
pub async fn get_acme_settings<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Option<AcmeSettings>, DbError> {
    Ok(sqlx::query_as!(
        AcmeSettings,
        r#"SELECT directory_url, contact_email, eab_kid, eab_hmac_key, key_type,
                  renew_before_days, auto_issue, updated_at
           FROM acme_settings WHERE id"#
    )
    .fetch_optional(exec)
    .await?)
}

/// Saves the ACME settings. `eab_hmac_key`: `None` keeps the stored key,
/// `Some(None)` clears it.
#[expect(clippy::too_many_arguments, reason = "one row, every column")]
pub async fn put_acme_settings(
    conn: &mut PgConnection,
    directory_url: &str,
    contact_email: Option<&str>,
    eab_kid: Option<&str>,
    eab_hmac_key: Option<Option<&[u8]>>,
    key_type: &str,
    renew_before_days: i32,
    auto_issue: bool,
    updated_by: Option<UserId>,
) -> Result<AcmeSettings, DbError> {
    let keep = eab_hmac_key.is_none();
    let key = eab_hmac_key.flatten();
    Ok(sqlx::query_as!(
        AcmeSettings,
        r#"INSERT INTO acme_settings (id, directory_url, contact_email, eab_kid, eab_hmac_key,
                                      key_type, renew_before_days, auto_issue, updated_by)
           VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (id) DO UPDATE SET
               directory_url = EXCLUDED.directory_url,
               contact_email = EXCLUDED.contact_email,
               eab_kid = EXCLUDED.eab_kid,
               eab_hmac_key = CASE WHEN $9 THEN acme_settings.eab_hmac_key
                                   ELSE EXCLUDED.eab_hmac_key END,
               key_type = EXCLUDED.key_type,
               renew_before_days = EXCLUDED.renew_before_days,
               auto_issue = EXCLUDED.auto_issue,
               updated_by = EXCLUDED.updated_by,
               updated_at = now()
           RETURNING directory_url, contact_email, eab_kid, eab_hmac_key, key_type,
                     renew_before_days, auto_issue, updated_at"#,
        directory_url,
        contact_email,
        eab_kid,
        key,
        key_type,
        renew_before_days,
        auto_issue,
        updated_by as Option<UserId>,
        keep,
    )
    .fetch_one(conn)
    .await?)
}

/// An ACME account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeAccount {
    /// ID.
    pub id: Uuid,
    /// Directory URL.
    pub directory_url: String,
    /// Contact.
    pub contact_email: Option<String>,
    /// Account URL at the CA.
    pub account_url: String,
    /// Encrypted credentials.
    pub credentials: Vec<u8>,
    /// Created.
    pub created_at: OffsetDateTime,
}

/// The account for a directory.
pub async fn get_acme_account<'e>(
    exec: impl PgExecutor<'e>,
    directory_url: &str,
) -> Result<Option<AcmeAccount>, DbError> {
    Ok(sqlx::query_as!(
        AcmeAccount,
        r#"SELECT id, directory_url, contact_email, account_url, credentials, created_at
           FROM acme_accounts WHERE directory_url = $1"#,
        directory_url
    )
    .fetch_optional(exec)
    .await?)
}

/// Stores a new account; returns the stored row (an existing one wins a
/// race).
pub async fn insert_acme_account(
    conn: &mut PgConnection,
    id: Uuid,
    directory_url: &str,
    contact_email: Option<&str>,
    account_url: &str,
    credentials: &[u8],
) -> Result<AcmeAccount, DbError> {
    sqlx::query!(
        r#"INSERT INTO acme_accounts (id, directory_url, contact_email, account_url, credentials)
           VALUES ($1, $2, $3, $4, $5) ON CONFLICT (directory_url) DO NOTHING"#,
        id,
        directory_url,
        contact_email,
        account_url,
        credentials
    )
    .execute(&mut *conn)
    .await?;
    get_acme_account(conn, directory_url)
        .await?
        .ok_or(DbError::Sqlx(sqlx::Error::RowNotFound))
}

/// Forgets the account of a directory (contact changed, account
/// deactivated).
pub async fn delete_acme_account<'e>(
    exec: impl PgExecutor<'e>,
    directory_url: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM acme_accounts WHERE directory_url = $1",
        directory_url
    )
    .execute(exec)
    .await?;
    Ok(())
}

// ---------------------------------------------------------- DNS providers

/// A DNS provider.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsProvider {
    /// ID.
    pub id: Uuid,
    /// Owning org (None: instance-owned).
    pub org_id: Option<OrgId>,
    /// Name.
    pub name: String,
    /// `cloudflare`, `route53`, `rfc2136`.
    pub kind: String,
    /// Zones it serves.
    pub zones: Vec<String>,
    /// Non-secret settings.
    pub config: Value,
    /// Encrypted credentials.
    pub credentials: Vec<u8>,
    /// Last connection test.
    pub last_test_at: Option<OffsetDateTime>,
    /// Its result.
    pub last_test_ok: Option<bool>,
    /// Its error.
    pub last_test_error: Option<String>,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// A new DNS provider.
#[derive(Debug, Clone)]
pub struct NewDnsProvider<'a> {
    /// ID.
    pub id: Uuid,
    /// Org (None: instance).
    pub org_id: Option<OrgId>,
    /// Name.
    pub name: &'a str,
    /// Kind.
    pub kind: &'a str,
    /// Zones.
    pub zones: &'a [String],
    /// Settings.
    pub config: &'a Value,
    /// Encrypted credentials.
    pub credentials: &'a [u8],
    /// Creator.
    pub created_by: Option<UserId>,
}

/// Inserts a provider.
pub async fn insert_dns_provider(
    conn: &mut PgConnection,
    p: &NewDnsProvider<'_>,
) -> Result<DnsProvider, DbError> {
    Ok(sqlx::query_as!(
        DnsProvider,
        r#"INSERT INTO dns_providers (id, org_id, name, kind, zones, config, credentials, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING id, org_id AS "org_id: OrgId", name, kind, zones, config, credentials,
                     last_test_at, last_test_ok, last_test_error,
                     created_by AS "created_by: UserId", created_at, updated_at"#,
        p.id,
        p.org_id as Option<OrgId>,
        p.name,
        p.kind,
        p.zones,
        p.config,
        p.credentials,
        p.created_by as Option<UserId>,
    )
    .fetch_one(conn)
    .await?)
}

/// A provider by ID.
pub async fn get_dns_provider<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<DnsProvider>, DbError> {
    Ok(sqlx::query_as!(
        DnsProvider,
        r#"SELECT id, org_id AS "org_id: OrgId", name, kind, zones, config, credentials,
                  last_test_at, last_test_ok, last_test_error,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM dns_providers WHERE id = $1 AND kind <> 'cloudflare'"#,
        id
    )
    .fetch_optional(exec)
    .await?)
}

/// Providers of an org (`Some`) or the instance (`None`).
pub async fn list_dns_providers<'e>(
    exec: impl PgExecutor<'e>,
    org_id: Option<OrgId>,
) -> Result<Vec<DnsProvider>, DbError> {
    Ok(sqlx::query_as!(
        DnsProvider,
        r#"SELECT id, org_id AS "org_id: OrgId", name, kind, zones, config, credentials,
                  last_test_at, last_test_ok, last_test_error,
                  created_by AS "created_by: UserId", created_at, updated_at
           FROM dns_providers WHERE org_id IS NOT DISTINCT FROM $1 AND kind <> 'cloudflare'
           ORDER BY lower(name), id"#,
        org_id as Option<OrgId>
    )
    .fetch_all(exec)
    .await?)
}

/// Updates a provider. `credentials`: `None` keeps the stored ones.
pub async fn update_dns_provider(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    zones: &[String],
    config: &Value,
    credentials: Option<&[u8]>,
) -> Result<Option<DnsProvider>, DbError> {
    Ok(sqlx::query_as!(
        DnsProvider,
        r#"UPDATE dns_providers
           SET name = $2, zones = $3, config = $4,
               credentials = COALESCE($5, credentials),
               last_test_at = NULL, last_test_ok = NULL, last_test_error = NULL,
               updated_at = now()
           WHERE id = $1
           RETURNING id, org_id AS "org_id: OrgId", name, kind, zones, config, credentials,
                     last_test_at, last_test_ok, last_test_error,
                     created_by AS "created_by: UserId", created_at, updated_at"#,
        id,
        name,
        zones,
        config,
        credentials,
    )
    .fetch_optional(conn)
    .await?)
}

/// Records a connection test.
pub async fn set_dns_provider_test<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    ok: bool,
    error: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE dns_providers SET last_test_at = now(), last_test_ok = $2, last_test_error = $3
           WHERE id = $1"#,
        id,
        ok,
        error
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Deletes a provider and clears certificates that named it.
pub async fn delete_dns_provider(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    sqlx::query!(
        "UPDATE certificates SET dns_provider_id = NULL WHERE dns_provider_id = $1",
        id
    )
    .execute(&mut *conn)
    .await?;
    Ok(sqlx::query!("DELETE FROM dns_providers WHERE id = $1", id)
        .execute(conn)
        .await?
        .rows_affected()
        > 0)
}

// ----------------------------------------------------------- certificates

/// A certificate (current material and issuance state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// ID.
    pub id: Uuid,
    /// Org (None: instance-owned).
    pub org_id: Option<OrgId>,
    /// `acme`, `custom` or `origin_ca` (Cloudflare Origin CA, n78).
    pub source: String,
    /// Display name.
    pub name: String,
    /// Names it is for.
    pub domains: Vec<String>,
    /// Created by the reconciler.
    pub auto: bool,
    /// `http-01` / `dns-01` (ACME).
    pub challenge: Option<String>,
    /// DNS provider (DNS-01).
    pub dns_provider_id: Option<Uuid>,
    /// Key type.
    pub key_type: String,
    /// Chain (leaf first).
    pub chain_pem: Option<String>,
    /// Encrypted private key (PKCS#8 PEM).
    pub key_ciphertext: Option<Vec<u8>>,
    /// Subject alternative names of the current certificate.
    pub sans: Vec<String>,
    /// Issuer (common name or DN).
    pub issuer: Option<String>,
    /// Serial (hex).
    pub serial: Option<String>,
    /// SHA-256 of the leaf (hex).
    pub fingerprint_sha256: Option<String>,
    /// Validity start.
    pub not_before: Option<OffsetDateTime>,
    /// Validity end.
    pub not_after: Option<OffsetDateTime>,
    /// `idle`, `issuing`, `failed`.
    pub issue_state: String,
    /// When the current order started.
    pub issue_started_at: Option<OffsetDateTime>,
    /// Last failure.
    pub last_error: Option<String>,
    /// When.
    pub last_error_at: Option<OffsetDateTime>,
    /// Consecutive failures.
    pub failures: i32,
    /// Earliest next attempt (backoff, rate limits).
    pub next_attempt_at: Option<OffsetDateTime>,
    /// Renew after.
    pub renew_after: Option<OffsetDateTime>,
    /// ACME account used.
    pub acme_account_id: Option<Uuid>,
    /// Last order URL.
    pub acme_order_url: Option<String>,
    /// Cloudflare's ID of an Origin CA certificate (`origin_ca`).
    pub cloudflare_cert_id: Option<String>,
    /// Creator.
    pub created_by: Option<UserId>,
    /// Created.
    pub created_at: OffsetDateTime,
    /// Updated.
    pub updated_at: OffsetDateTime,
}

/// A new certificate.
#[derive(Debug, Clone)]
pub struct NewCertificate<'a> {
    /// ID.
    pub id: Uuid,
    /// Org.
    pub org_id: Option<OrgId>,
    /// `acme`, `custom` or `origin_ca`.
    pub source: &'a str,
    /// Name.
    pub name: &'a str,
    /// Names.
    pub domains: &'a [String],
    /// Auto-created.
    pub auto: bool,
    /// Challenge (ACME).
    pub challenge: Option<&'a str>,
    /// DNS provider.
    pub dns_provider_id: Option<Uuid>,
    /// Key type.
    pub key_type: &'a str,
    /// Creator.
    pub created_by: Option<UserId>,
}

/// Inserts a certificate (no material yet).
pub async fn insert_certificate(
    conn: &mut PgConnection,
    c: &NewCertificate<'_>,
) -> Result<Certificate, DbError> {
    sqlx::query!(
        r#"INSERT INTO certificates (id, org_id, source, name, domains, auto, challenge,
                                     dns_provider_id, key_type, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"#,
        c.id,
        c.org_id as Option<OrgId>,
        c.source,
        c.name,
        c.domains,
        c.auto,
        c.challenge,
        c.dns_provider_id,
        c.key_type,
        c.created_by as Option<UserId>,
    )
    .execute(&mut *conn)
    .await?;
    get_certificate(conn, c.id)
        .await?
        .ok_or(DbError::Sqlx(sqlx::Error::RowNotFound))
}

/// A certificate by ID.
pub async fn get_certificate<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<Option<Certificate>, DbError> {
    Ok(sqlx::query_as!(
        Certificate,
        r#"SELECT id, org_id AS "org_id: OrgId", source, name, domains, auto, challenge,
                  dns_provider_id, key_type, chain_pem, key_ciphertext, sans, issuer, serial,
                  fingerprint_sha256, not_before, not_after, issue_state, issue_started_at,
                  last_error, last_error_at, failures, next_attempt_at, renew_after,
                  acme_account_id, acme_order_url, cloudflare_cert_id, created_by AS "created_by: UserId",
                  created_at, updated_at
           FROM certificates WHERE id = $1"#,
        id
    )
    .fetch_optional(exec)
    .await?)
}

/// Certificates of an org (`Some`) or the instance (`None`), without those
/// of unlinked names ([`list_unlinked_certificates`]).
pub async fn list_certificates<'e>(
    exec: impl PgExecutor<'e>,
    org_id: Option<OrgId>,
) -> Result<Vec<Certificate>, DbError> {
    Ok(sqlx::query_as!(
        Certificate,
        r#"SELECT id, org_id AS "org_id: OrgId", source, name, domains, auto, challenge,
                  dns_provider_id, key_type, chain_pem, key_ciphertext, sans, issuer, serial,
                  fingerprint_sha256, not_before, not_after, issue_state, issue_started_at,
                  last_error, last_error_at, failures, next_attempt_at, renew_after,
                  acme_account_id, acme_order_url, cloudflare_cert_id, created_by AS "created_by: UserId",
                  created_at, updated_at
           FROM certificates WHERE org_id IS NOT DISTINCT FROM $1 AND NOT unlinked
           ORDER BY lower(name), id"#,
        org_id as Option<OrgId>
    )
    .fetch_all(exec)
    .await?)
}

/// Every certificate (the reconciler), without those of unlinked names
/// ([`list_unlinked_certificates`]).
pub async fn list_all_certificates<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<Certificate>, DbError> {
    Ok(sqlx::query_as!(
        Certificate,
        r#"SELECT id, org_id AS "org_id: OrgId", source, name, domains, auto, challenge,
                  dns_provider_id, key_type, chain_pem, key_ciphertext, sans, issuer, serial,
                  fingerprint_sha256, not_before, not_after, issue_state, issue_started_at,
                  last_error, last_error_at, failures, next_attempt_at, renew_after,
                  acme_account_id, acme_order_url, cloudflare_cert_id, created_by AS "created_by: UserId",
                  created_at, updated_at
           FROM certificates WHERE NOT unlinked ORDER BY created_at, id"#
    )
    .fetch_all(exec)
    .await?)
}

/// Certificates of an org plus the instance's (candidates for an org's
/// names).
pub async fn certificates_for_org<'e>(
    exec: impl PgExecutor<'e>,
    org_id: Option<OrgId>,
) -> Result<Vec<Certificate>, DbError> {
    Ok(sqlx::query_as!(
        Certificate,
        r#"SELECT id, org_id AS "org_id: OrgId", source, name, domains, auto, challenge,
                  dns_provider_id, key_type, chain_pem, key_ciphertext, sans, issuer, serial,
                  fingerprint_sha256, not_before, not_after, issue_state, issue_started_at,
                  last_error, last_error_at, failures, next_attempt_at, renew_after,
                  acme_account_id, acme_order_url, cloudflare_cert_id, created_by AS "created_by: UserId",
                  created_at, updated_at
           FROM certificates
           WHERE (org_id IS NULL OR org_id IS NOT DISTINCT FROM $1) AND NOT unlinked
           ORDER BY created_at, id"#,
        org_id as Option<OrgId>
    )
    .fetch_all(exec)
    .await?)
}

/// Claims a certificate for issuance: `idle`/`failed` (due), or an order
/// stuck in `issuing` for longer than `stale_after_secs`, becomes
/// `issuing`. Returns whether this caller holds it.
pub async fn claim_issuance<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    stale_after_secs: i64,
    force: bool,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE certificates
           SET issue_state = 'issuing', issue_started_at = now(), updated_at = now()
           WHERE id = $1 AND source IN ('acme', 'origin_ca')
             AND (issue_state <> 'issuing'
                  OR issue_started_at < now() - make_interval(secs => $2::bigint::double precision))
             AND ($3 OR next_attempt_at IS NULL OR next_attempt_at <= now())"#,
        id,
        stale_after_secs,
        force
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// New certificate material.
#[derive(Debug, Clone)]
pub struct Material<'a> {
    /// Chain PEM (leaf first).
    pub chain_pem: &'a str,
    /// Encrypted key.
    pub key_ciphertext: &'a [u8],
    /// SANs.
    pub sans: &'a [String],
    /// Issuer.
    pub issuer: &'a str,
    /// Serial.
    pub serial: &'a str,
    /// Leaf fingerprint.
    pub fingerprint_sha256: &'a str,
    /// Validity.
    pub not_before: OffsetDateTime,
    /// Validity.
    pub not_after: OffsetDateTime,
    /// Renewal due (None for custom certificates).
    pub renew_after: Option<OffsetDateTime>,
}

/// Stores issued (or uploaded) material and clears the issuance state.
pub async fn store_material(
    conn: &mut PgConnection,
    id: Uuid,
    m: &Material<'_>,
    acme_account_id: Option<Uuid>,
    acme_order_url: Option<&str>,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE certificates
           SET chain_pem = $2, key_ciphertext = $3, sans = $4, issuer = $5, serial = $6,
               fingerprint_sha256 = $7, not_before = $8, not_after = $9, renew_after = $10,
               acme_account_id = COALESCE($11, acme_account_id),
               acme_order_url = COALESCE($12, acme_order_url),
               issue_state = 'idle', issue_started_at = NULL, last_error = NULL,
               last_error_at = NULL, failures = 0, next_attempt_at = NULL, updated_at = now()
           WHERE id = $1"#,
        id,
        m.chain_pem,
        m.key_ciphertext,
        m.sans,
        m.issuer,
        m.serial,
        m.fingerprint_sha256,
        m.not_before,
        m.not_after,
        m.renew_after,
        acme_account_id,
        acme_order_url,
    )
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// An automatic first order made before its managed DNS record was
/// known can no longer use HTTP-01 while publication waits for TLS.
/// Leave manual orders and any order in flight alone.
pub async fn use_dns_challenge<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE certificates SET challenge = 'dns-01', next_attempt_at = NULL,
                  last_error = NULL, last_error_at = NULL, updated_at = now()
           WHERE id = $1 AND auto AND source = 'acme' AND challenge = 'http-01'
             AND chain_pem IS NULL AND issue_state <> 'issuing'"#,
        id
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Moves automatic ACME certificates of names only a tailnet reaches now
/// from HTTP-01 to DNS-01 (decision n94), issued or not, and remembers that
/// this is why ([`back_from_dns`]).
pub async fn move_to_dns<'e>(exec: impl PgExecutor<'e>, names: &[String]) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE certificates SET challenge = 'dns-01', dns_for_tailscale = TRUE,
                  next_attempt_at = NULL, last_error = NULL, last_error_at = NULL,
                  updated_at = now()
           WHERE auto AND source = 'acme' AND challenge = 'http-01'
             AND issue_state <> 'issuing' AND domains && $1"#,
        names
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Remembers that a new certificate uses DNS-01 only because its name is
/// Tailscale only.
pub async fn dns_for_tailscale<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE certificates SET dns_for_tailscale = TRUE WHERE id = $1",
        id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// The automatic certificates on DNS-01 only because their names were
/// Tailscale only (`(ID, names)`).
pub async fn moved_to_dns<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<(Uuid, Vec<String>)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT id, domains FROM certificates
           WHERE dns_for_tailscale AND auto AND source = 'acme' AND challenge = 'dns-01'
             AND issue_state <> 'issuing'"#
    )
    .fetch_all(exec)
    .await?
    .into_iter()
    .map(|r| (r.id, r.domains))
    .collect())
}

/// Moves a certificate of [`moved_to_dns`] back to HTTP-01, issued or not:
/// its names are public again. An attempt that failed for want of a DNS
/// provider is retried at once.
pub async fn back_from_dns<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE certificates SET challenge = 'http-01', dns_for_tailscale = FALSE,
                  next_attempt_at = NULL, last_error = NULL, last_error_at = NULL,
                  updated_at = now()
           WHERE id = $1 AND dns_for_tailscale AND auto AND source = 'acme'
             AND challenge = 'dns-01' AND issue_state <> 'issuing'
             AND NOT EXISTS (SELECT 1 FROM unnest(domains) d WHERE d LIKE '*.%')"#,
        id
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Switches an automatic ACME order without material from DNS-01 back to
/// HTTP-01 (its names are published DNS only again), retried at once with
/// the old challenge's error cleared. False when the row no longer
/// qualifies.
pub async fn use_http_challenge<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE certificates SET challenge = 'http-01', next_attempt_at = NULL,
                  last_error = NULL, last_error_at = NULL, updated_at = now()
           WHERE id = $1 AND auto AND source = 'acme' AND challenge = 'dns-01'
             AND chain_pem IS NULL AND issue_state <> 'issuing'
             AND NOT EXISTS (SELECT 1 FROM unnest(domains) d WHERE d LIKE '*.%')"#,
        id
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Remember the current serial before replacing or deleting the row.
/// Run in the same transaction with the certificate row locked.
pub async fn queue_origin_revocation(
    conn: &mut PgConnection,
    id: Uuid,
    replacement: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO cloudflare_origin_revocations (cloudflare_id, connection_id, org_id, name)
           SELECT cloudflare_cert_id, dns_provider_id, org_id, name FROM certificates
           WHERE id = $1 AND source = 'origin_ca' AND dns_provider_id IS NOT NULL
             AND cloudflare_cert_id IS NOT NULL AND cloudflare_cert_id IS DISTINCT FROM $2
           ON CONFLICT DO NOTHING"#,
        id,
        replacement
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Serial numbers still in a desired set or a previous set that the
/// corresponding agent has yet to confirm it replaced. Intermediate
/// revisions can be skipped, so keep every such serial until then.
pub async fn serving_origin_ids<'e>(exec: impl PgExecutor<'e>) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"WITH pruned AS (
               DELETE FROM cloudflare_origin_deliveries o USING cert_distributions d, servers s
               WHERE (o.server_id, o.target) = (d.server_id, d.target) AND s.id = o.server_id
                 AND (d.applied_revision > o.last_revision OR s.removed_at IS NOT NULL)
           )
           SELECT DISTINCT o.cloudflare_id FROM cloudflare_origin_deliveries o
           JOIN cert_distributions d USING (server_id, target)
           JOIN servers s ON s.id = o.server_id
           WHERE d.applied_revision <= o.last_revision AND s.removed_at IS NULL"#
    )
    .fetch_all(exec)
    .await?)
}

/// Origin CA serials pending revocation and their issuing connections.
pub async fn origin_revocations<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<(String, Uuid)>, DbError> {
    Ok(
        sqlx::query!("SELECT cloudflare_id, connection_id FROM cloudflare_origin_revocations")
            .fetch_all(exec)
            .await?
            .into_iter()
            .map(|r| (r.cloudflare_id, r.connection_id))
            .collect(),
    )
}

/// Cloudflare confirmed this serial was revoked.
pub async fn finish_origin_revocation<'e>(
    exec: impl PgExecutor<'e>,
    id: &str,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM cloudflare_origin_revocations WHERE cloudflare_id = $1",
        id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Notes Cloudflare's ID of an Origin CA certificate (decision n78).
pub async fn set_cloudflare_cert_id<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    cloudflare_id: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE certificates SET cloudflare_cert_id = $2 WHERE id = $1",
        id,
        cloudflare_id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Records a failed issuance attempt (`failed`, with the next attempt).
pub async fn record_issue_failure<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    error: &str,
    next_attempt_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE certificates
           SET issue_state = 'failed', issue_started_at = NULL, last_error = $2,
               last_error_at = now(), failures = failures + 1, next_attempt_at = $3,
               updated_at = now()
           WHERE id = $1"#,
        id,
        error,
        next_attempt_at
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Puts an in-flight issuance back to `idle` without counting a failure
/// (cancelled, shutting down).
pub async fn release_issuance<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE certificates SET issue_state = CASE WHEN failures > 0 THEN 'failed' ELSE 'idle' END,
               issue_started_at = NULL, updated_at = now()
           WHERE id = $1 AND issue_state = 'issuing'"#,
        id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Makes a certificate due now (renew now, retry now).
pub async fn make_due<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE certificates SET next_attempt_at = NULL, renew_after = LEAST(renew_after, now()),
               updated_at = now()
           WHERE id = $1"#,
        id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Renames a certificate / reassigns its names (custom certificates).
pub async fn update_certificate_meta(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    domains: &[String],
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        "UPDATE certificates SET name = $2, domains = $3, updated_at = now() WHERE id = $1",
        id,
        name,
        domains
    )
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Deletes a certificate.
pub async fn delete_certificate<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(sqlx::query!("DELETE FROM certificates WHERE id = $1", id)
        .execute(exec)
        .await?
        .rows_affected()
        > 0)
}

// ------------------------------------------------------------- challenges

/// Stores an HTTP-01 key authorization.
pub async fn put_http_challenge<'e>(
    exec: impl PgExecutor<'e>,
    token: &str,
    key_authorization: &str,
    certificate_id: Uuid,
    hostname: &str,
    expires_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO acme_http_challenges (token, key_authorization, certificate_id, hostname,
                                             expires_at)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (token) DO UPDATE SET key_authorization = EXCLUDED.key_authorization,
               expires_at = EXCLUDED.expires_at"#,
        token,
        key_authorization,
        certificate_id,
        hostname,
        expires_at
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// The key authorization of a live token.
pub async fn http_challenge<'e>(
    exec: impl PgExecutor<'e>,
    token: &str,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar!(
        "SELECT key_authorization FROM acme_http_challenges WHERE token = $1 AND expires_at > now()",
        token
    )
    .fetch_optional(exec)
    .await?)
}

/// Removes a certificate's tokens.
pub async fn delete_http_challenges<'e>(
    exec: impl PgExecutor<'e>,
    certificate_id: Uuid,
) -> Result<(), DbError> {
    sqlx::query!(
        "DELETE FROM acme_http_challenges WHERE certificate_id = $1",
        certificate_id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Removes expired tokens.
pub async fn purge_http_challenges<'e>(exec: impl PgExecutor<'e>) -> Result<u64, DbError> {
    Ok(
        sqlx::query!("DELETE FROM acme_http_challenges WHERE expires_at <= now()")
            .execute(exec)
            .await?
            .rows_affected(),
    )
}

// ---------------------------------------------------------- routed hosts

/// A name a Traefik routes over TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedHostRow {
    /// Server.
    pub server_id: ServerId,
    /// `edge` / `control_plane`.
    pub target: String,
    /// Host name.
    pub hostname: String,
    /// Org (None: instance).
    pub org_id: Option<OrgId>,
    /// Routing's domain row.
    pub domain_id: Option<Uuid>,
}

/// Replaces the names `target` on `server_id` routes over TLS. Returns
/// whether anything changed. Names it stops routing are remembered as
/// unlinked ([`UnlinkedHost`]), so the page visitors get there keeps their
/// certificate.
pub async fn replace_routed_hosts(
    conn: &mut PgConnection,
    server_id: ServerId,
    target: &str,
    hosts: &[(String, Option<OrgId>, Option<Uuid>)],
) -> Result<bool, DbError> {
    let names: Vec<String> = hosts.iter().map(|h| h.0.clone()).collect();
    let removed = sqlx::query_scalar!(
        r#"WITH gone AS (
               DELETE FROM tls_routed_hosts
               WHERE server_id = $1 AND target = $2 AND NOT (hostname = ANY($3))
               RETURNING server_id, target, hostname, org_id
           ), kept AS (
               -- On a control-plane host the name may now arrive at the
               -- other Traefik.
               INSERT INTO tls_unlinked_hosts (server_id, target, hostname, org_id, unrouted_at)
               SELECT g.server_id, t.target, g.hostname, g.org_id, now()
               FROM gone g JOIN servers s ON s.id = g.server_id
               CROSS JOIN unnest(CASE WHEN s.is_control_plane THEN ARRAY['edge', 'control_plane']
                                      ELSE ARRAY[g.target] END) AS t (target)
               WHERE g.hostname NOT LIKE '*.%'
               ON CONFLICT (server_id, target, hostname) DO UPDATE
                   SET org_id = EXCLUDED.org_id, unrouted_at = now(), last_seen_at = now()
           )
           SELECT count(*) AS "n!" FROM gone"#,
        server_id as ServerId,
        target,
        &names
    )
    .fetch_one(&mut *conn)
    .await?;
    let mut changed = removed > 0;
    for (hostname, org, domain) in hosts {
        let r = sqlx::query!(
            r#"INSERT INTO tls_routed_hosts (server_id, target, hostname, org_id, domain_id)
               VALUES ($1, $2, $3, $4, $5)
               ON CONFLICT (server_id, target, hostname) DO UPDATE
                   SET org_id = EXCLUDED.org_id, domain_id = EXCLUDED.domain_id, updated_at = now()
                   WHERE tls_routed_hosts.org_id IS DISTINCT FROM EXCLUDED.org_id
                      OR tls_routed_hosts.domain_id IS DISTINCT FROM EXCLUDED.domain_id"#,
            server_id as ServerId,
            target,
            hostname,
            *org as Option<OrgId>,
            *domain,
        )
        .execute(&mut *conn)
        .await?;
        changed |= r.rows_affected() > 0;
    }
    Ok(changed)
}

/// Every routed name.
pub async fn list_routed_hosts<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<RoutedHostRow>, DbError> {
    Ok(sqlx::query_as!(
        RoutedHostRow,
        r#"SELECT server_id AS "server_id: ServerId", target, hostname,
                  org_id AS "org_id: OrgId", domain_id
           FROM tls_routed_hosts ORDER BY server_id, target, hostname"#
    )
    .fetch_all(exec)
    .await?)
}

/// Where these names are routed.
pub async fn routed_hosts_named<'e>(
    exec: impl PgExecutor<'e>,
    hostnames: &[String],
) -> Result<Vec<RoutedHostRow>, DbError> {
    Ok(sqlx::query_as!(
        RoutedHostRow,
        r#"SELECT server_id AS "server_id: ServerId", target, hostname,
                  org_id AS "org_id: OrgId", domain_id
           FROM tls_routed_hosts WHERE hostname = ANY($1)
           ORDER BY server_id, target, hostname"#,
        hostnames
    )
    .fetch_all(exec)
    .await?)
}

/// A routed name with the routing state of the server that routes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedHostRouting {
    /// Server.
    pub server_id: ServerId,
    /// Host name.
    pub hostname: String,
    /// When the name was (last) added to this server's routing.
    pub routed_at: OffsetDateTime,
    /// The server's current routing revision (0: never recorded).
    pub revision: i64,
    /// The revision its agent confirmed (served by the edge router).
    pub applied_revision: i64,
    /// The last failed push, if any.
    pub last_error: Option<String>,
}

/// Where these names are routed, with each server's routing revision and
/// the revision its agent confirmed.
pub async fn routed_hosts_routing<'e>(
    exec: impl PgExecutor<'e>,
    hostnames: &[String],
) -> Result<Vec<RoutedHostRouting>, DbError> {
    Ok(sqlx::query_as!(
        RoutedHostRouting,
        r#"SELECT h.server_id AS "server_id: ServerId", h.hostname,
                  h.updated_at AS routed_at,
                  COALESCE(r.revision, 0) AS "revision!",
                  COALESCE(r.applied_revision, 0) AS "applied_revision!",
                  r.last_error
           FROM tls_routed_hosts h
           LEFT JOIN server_routing r ON r.server_id = h.server_id
           WHERE h.hostname = ANY($1)
           ORDER BY h.server_id, h.target, h.hostname"#,
        hostnames
    )
    .fetch_all(exec)
    .await?)
}

/// Shows why an order waits (`last_error`) on a certificate no order is
/// running for, when that is news. Leaves `updated_at` alone (it
/// deduplicates queued orders and paces "renew now"). Returns whether
/// anything changed.
pub async fn note_waiting<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    reason: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE certificates SET last_error = $2, last_error_at = now()
           WHERE id = $1 AND issue_state <> 'issuing' AND last_error IS DISTINCT FROM $2"#,
        id,
        reason
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// A name the Kubernetes reconciler routes over TLS in a cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterRoutedHostRow {
    /// Cluster.
    pub cluster_id: Uuid,
    /// Host name.
    pub hostname: String,
    /// Org (None: instance).
    pub org_id: Option<OrgId>,
    /// Routing's domain row.
    pub domain_id: Option<Uuid>,
}

/// Replaces the names a cluster routes over TLS. Returns whether anything
/// changed.
pub async fn replace_cluster_routed_hosts(
    conn: &mut PgConnection,
    cluster_id: Uuid,
    hosts: &[(String, Option<OrgId>, Option<Uuid>)],
) -> Result<bool, DbError> {
    let names: Vec<String> = hosts.iter().map(|h| h.0.clone()).collect();
    let removed = sqlx::query!(
        r#"DELETE FROM tls_cluster_routed_hosts
           WHERE cluster_id = $1 AND NOT (hostname = ANY($2))"#,
        cluster_id,
        &names
    )
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let mut changed = removed > 0;
    for (hostname, org, domain) in hosts {
        let r = sqlx::query!(
            r#"INSERT INTO tls_cluster_routed_hosts (cluster_id, hostname, org_id, domain_id)
               VALUES ($1, $2, $3, $4)
               ON CONFLICT (cluster_id, hostname) DO UPDATE
                   SET org_id = EXCLUDED.org_id, domain_id = EXCLUDED.domain_id, updated_at = now()
                   WHERE tls_cluster_routed_hosts.org_id IS DISTINCT FROM EXCLUDED.org_id
                      OR tls_cluster_routed_hosts.domain_id IS DISTINCT FROM EXCLUDED.domain_id"#,
            cluster_id,
            hostname,
            *org as Option<OrgId>,
            *domain,
        )
        .execute(&mut *conn)
        .await?;
        changed |= r.rows_affected() > 0;
    }
    Ok(changed)
}

/// Every name routed in a cluster.
pub async fn list_cluster_routed_hosts<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<ClusterRoutedHostRow>, DbError> {
    Ok(sqlx::query_as!(
        ClusterRoutedHostRow,
        r#"SELECT cluster_id, hostname, org_id AS "org_id: OrgId", domain_id
           FROM tls_cluster_routed_hosts ORDER BY cluster_id, hostname"#
    )
    .fetch_all(exec)
    .await?)
}

// -------------------------------------------------------- unlinked hosts

/// A name nothing is linked to that still reaches a Traefik (decision n92).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlinkedHost {
    /// Server.
    pub server_id: ServerId,
    /// `edge` / `control_plane`.
    pub target: String,
    /// Host name.
    pub hostname: String,
    /// The org that had it routed there (None: the instance, or nobody).
    pub org_id: Option<OrgId>,
    /// When the server stopped routing it.
    pub unrouted_at: Option<OffsetDateTime>,
    /// When its DNS was last seen pointing at this server.
    pub verified_at: Option<OffsetDateTime>,
}

/// How many unlinked names are remembered.
#[derive(Debug, Clone, Copy)]
pub struct UnlinkedLimits {
    /// Reported names per server.
    pub per_server: i64,
    /// Reported names per server under one domain (last two labels).
    pub per_domain: i64,
    /// Reported names per server waiting for their first DNS check.
    pub unverified: i64,
}

/// Those of `hostnames` something is linked to: a domain of any org, or a
/// route on any server or cluster, wildcards included.
pub async fn linked_names<'e>(
    exec: impl PgExecutor<'e>,
    hostnames: &[String],
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT n.hostname AS "hostname!" FROM unnest($1::text[]) AS n (hostname)
           CROSS JOIN LATERAL (SELECT ARRAY[n.hostname, regexp_replace(n.hostname, '^[^.]+', '*')] AS names) k
           WHERE EXISTS (SELECT 1 FROM tls_routed_hosts r WHERE r.hostname = ANY (k.names))
              OR EXISTS (SELECT 1 FROM tls_cluster_routed_hosts c WHERE c.hostname = ANY (k.names))
              OR EXISTS (SELECT 1 FROM domains d WHERE d.hostname = ANY (k.names))"#,
        hostnames
    )
    .fetch_all(exec)
    .await?)
}

/// Records that visitors asked `server_id` for `hostnames` (which nothing
/// is linked to), within `limits`: more are dropped, a later visit reports
/// them again. Returns whether a name waits for its DNS check.
pub async fn report_unlinked_hosts(
    conn: &mut PgConnection,
    server_id: ServerId,
    targets: &[String],
    hostnames: &[String],
    limits: UnlinkedLimits,
) -> Result<bool, DbError> {
    sqlx::query!(
        r#"UPDATE tls_unlinked_hosts SET last_seen_at = now(), reported_at = now()
           WHERE server_id = $1 AND hostname = ANY($2)"#,
        server_id as ServerId,
        hostnames
    )
    .execute(&mut *conn)
    .await?;
    for hostname in hostnames {
        sqlx::query!(
            r#"WITH known AS (
                   SELECT DISTINCT hostname, verified_at IS NULL AS waiting FROM tls_unlinked_hosts
                   WHERE server_id = $1 AND reported_at IS NOT NULL
               )
               INSERT INTO tls_unlinked_hosts (server_id, target, hostname, reported_at)
               SELECT $1, t.target, $3, now() FROM unnest($2::text[]) AS t (target)
               WHERE (SELECT count(*) FROM known) < $4
                 AND (SELECT count(*) FROM known
                      WHERE substring(hostname FROM '[^.]+\.[^.]+$')
                          = substring($3 FROM '[^.]+\.[^.]+$')) < $5
                 AND (SELECT count(*) FROM known WHERE waiting) < $6
               ON CONFLICT (server_id, target, hostname) DO NOTHING"#,
            server_id as ServerId,
            targets,
            hostname,
            limits.per_server,
            limits.per_domain,
            limits.unverified,
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(!unverified_hosts(conn, 1).await?.is_empty())
}

/// Reported names whose DNS was not checked yet, or not since a day ago
/// although visitors still ask for them; first checks first.
pub async fn unverified_hosts<'e>(
    exec: impl PgExecutor<'e>,
    limit: i64,
) -> Result<Vec<(ServerId, String)>, DbError> {
    Ok(sqlx::query!(
        r#"SELECT server_id AS "server_id: ServerId", hostname FROM tls_unlinked_hosts
           WHERE reported_at IS NOT NULL
             AND (verified_at IS NULL
                  OR (verified_at < now() - interval '1 day' AND reported_at > verified_at))
           GROUP BY server_id, hostname
           ORDER BY bool_or(verified_at IS NULL) DESC, min(reported_at), hostname LIMIT $1"#,
        limit
    )
    .fetch_all(exec)
    .await?
    .into_iter()
    .map(|r| (r.server_id, r.hostname))
    .collect())
}

/// Records the DNS check of a reported name. `None`: DNS did not answer; a
/// name verified before stays so until the next check. A name that does
/// not point at the server is forgotten (until it is reported again), one
/// the server used to route stays without the report.
pub async fn record_unlinked_check(
    conn: &mut PgConnection,
    server_id: ServerId,
    hostname: &str,
    ok: Option<bool>,
) -> Result<(), DbError> {
    if ok != Some(false) {
        sqlx::query!(
            r#"UPDATE tls_unlinked_hosts SET verified_at = now()
               WHERE server_id = $1 AND hostname = $2 AND ($3 OR verified_at IS NOT NULL)"#,
            server_id as ServerId,
            hostname,
            ok.is_some()
        )
        .execute(&mut *conn)
        .await?;
    }
    if ok == Some(true) {
        return Ok(());
    }
    let answered = ok.is_some();
    sqlx::query!(
        r#"DELETE FROM tls_unlinked_hosts
           WHERE server_id = $1 AND hostname = $2 AND unrouted_at IS NULL
             AND ($3 OR verified_at IS NULL)"#,
        server_id as ServerId,
        hostname,
        answered
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        r#"UPDATE tls_unlinked_hosts SET reported_at = NULL, verified_at = NULL
           WHERE server_id = $1 AND hostname = $2 AND ($3 OR verified_at IS NULL)"#,
        server_id as ServerId,
        hostname,
        answered
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Forgets names not seen for `days` days, those routed again (on any
/// server or cluster, wildcards included) and `reserved` ones.
pub async fn purge_unlinked_hosts<'e>(
    exec: impl PgExecutor<'e>,
    days: i32,
    reserved: &[String],
) -> Result<u64, DbError> {
    Ok(sqlx::query!(
        r#"DELETE FROM tls_unlinked_hosts u
           WHERE u.last_seen_at < now() - make_interval(days => $1)
              OR u.hostname = ANY($2)
              OR EXISTS (SELECT 1 FROM tls_routed_hosts r
                         WHERE r.hostname IN (u.hostname, regexp_replace(u.hostname, '^[^.]+', '*')))
              OR EXISTS (SELECT 1 FROM tls_cluster_routed_hosts c
                         WHERE c.hostname IN (u.hostname, regexp_replace(u.hostname, '^[^.]+', '*')))"#,
        days,
        reserved
    )
    .execute(exec)
    .await?
    .rows_affected())
}

/// The unlinked names whose page may have a certificate: verified ones, and
/// those the server used to route (first), oldest first.
pub async fn list_unlinked_hosts<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<UnlinkedHost>, DbError> {
    Ok(sqlx::query_as!(
        UnlinkedHost,
        r#"SELECT server_id AS "server_id: ServerId", target, hostname,
                  org_id AS "org_id: OrgId", unrouted_at, verified_at
           FROM tls_unlinked_hosts
           WHERE verified_at IS NOT NULL OR unrouted_at IS NOT NULL
           ORDER BY unrouted_at IS NULL, first_seen_at, hostname, server_id, target"#
    )
    .fetch_all(exec)
    .await?)
}

/// Counts a first order for `hostname` (under `domain`) against the limits:
/// `per_day` for the instance, `per_domain` in 7 days. False: over a limit,
/// nothing counted.
pub async fn take_unlinked_order(
    conn: &mut PgConnection,
    hostname: &str,
    domain: &str,
    per_day: i64,
    per_domain: i64,
) -> Result<bool, DbError> {
    let mut tx = sqlx::Connection::begin(conn).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('kubeify.certs.unlinked_orders'))")
        .execute(&mut *tx)
        .await?;
    sqlx::query!("DELETE FROM tls_unlinked_orders WHERE ordered_at < now() - interval '8 days'")
        .execute(&mut *tx)
        .await?;
    let taken = sqlx::query!(
        r#"INSERT INTO tls_unlinked_orders (hostname, domain)
           SELECT $1, $2
           WHERE (SELECT count(*) FROM tls_unlinked_orders
                  WHERE ordered_at > now() - interval '1 day') < $3
             AND (SELECT count(*) FROM tls_unlinked_orders
                  WHERE domain = $2 AND ordered_at > now() - interval '7 days') < $4"#,
        hostname,
        domain,
        per_day,
        per_domain
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    tx.commit().await?;
    Ok(taken)
}

/// ACME accounts and their directory URLs.
pub async fn acme_account_directories<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<(Uuid, String)>, DbError> {
    Ok(sqlx::query!("SELECT id, directory_url FROM acme_accounts")
        .fetch_all(exec)
        .await?
        .into_iter()
        .map(|r| (r.id, r.directory_url))
        .collect())
}

/// Certificates ordered for unlinked names.
pub async fn list_unlinked_certificates<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<Certificate>, DbError> {
    Ok(sqlx::query_as!(
        Certificate,
        r#"SELECT id, org_id AS "org_id: OrgId", source, name, domains, auto, challenge,
                  dns_provider_id, key_type, chain_pem, key_ciphertext, sans, issuer, serial,
                  fingerprint_sha256, not_before, not_after, issue_state, issue_started_at,
                  last_error, last_error_at, failures, next_attempt_at, renew_after,
                  acme_account_id, acme_order_url, cloudflare_cert_id, created_by AS "created_by: UserId",
                  created_at, updated_at
           FROM certificates WHERE unlinked ORDER BY created_at, id"#
    )
    .fetch_all(exec)
    .await?)
}

/// Marks a new certificate as one for an unlinked name.
pub async fn mark_unlinked<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("UPDATE certificates SET unlinked = TRUE WHERE id = $1", id)
        .execute(exec)
        .await?;
    Ok(())
}

/// Whether a certificate is for an unlinked name.
pub async fn is_unlinked<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT unlinked FROM certificates WHERE id = $1", id)
            .fetch_optional(exec)
            .await?
            .unwrap_or(false),
    )
}

// ---------------------------------------------------------- distribution

/// Distribution state of one Traefik.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distribution {
    /// Server.
    pub server_id: ServerId,
    /// `edge` / `control_plane`.
    pub target: String,
    /// Desired revision.
    pub desired_revision: i64,
    /// Digest of the desired set.
    pub desired_set: String,
    /// Certificates in the desired set.
    pub certificate_ids: Vec<Uuid>,
    /// Confirmed revision.
    pub applied_revision: i64,
    /// When confirmed.
    pub applied_at: Option<OffsetDateTime>,
    /// Last delivery attempt.
    pub last_attempt_at: Option<OffsetDateTime>,
    /// Last delivery error.
    pub last_error: Option<String>,
}

/// Every distribution row.
pub async fn list_distributions<'e>(
    exec: impl PgExecutor<'e>,
) -> Result<Vec<Distribution>, DbError> {
    Ok(sqlx::query_as!(
        Distribution,
        r#"SELECT server_id AS "server_id: ServerId", target, desired_revision, desired_set,
                  certificate_ids, applied_revision, applied_at, last_attempt_at, last_error
           FROM cert_distributions ORDER BY server_id, target"#
    )
    .fetch_all(exec)
    .await?)
}

/// One distribution row.
pub async fn get_distribution<'e>(
    exec: impl PgExecutor<'e>,
    server_id: ServerId,
    target: &str,
) -> Result<Option<Distribution>, DbError> {
    Ok(sqlx::query_as!(
        Distribution,
        r#"SELECT server_id AS "server_id: ServerId", target, desired_revision, desired_set,
                  certificate_ids, applied_revision, applied_at, last_attempt_at, last_error
           FROM cert_distributions WHERE server_id = $1 AND target = $2"#,
        server_id as ServerId,
        target
    )
    .fetch_optional(exec)
    .await?)
}

/// Sets the desired set; bumps the revision when its digest changed.
/// Returns the row.
pub async fn set_desired(
    conn: &mut PgConnection,
    server_id: ServerId,
    target: &str,
    digest: &str,
    certificate_ids: &[Uuid],
    origin_ids: &[String],
) -> Result<Distribution, DbError> {
    sqlx::query!(
        r#"WITH changed AS (
           INSERT INTO cert_distributions (server_id, target, desired_revision, desired_set,
                                           certificate_ids)
           VALUES ($1, $2, 1, $3, $4)
           ON CONFLICT (server_id, target) DO UPDATE
               SET desired_revision = cert_distributions.desired_revision + 1,
                   desired_set = EXCLUDED.desired_set,
                   certificate_ids = EXCLUDED.certificate_ids,
                   updated_at = now()
               WHERE cert_distributions.desired_set <> EXCLUDED.desired_set
           RETURNING server_id, target, desired_revision
           )
           INSERT INTO cloudflare_origin_deliveries (server_id, target, cloudflare_id, last_revision)
           SELECT server_id, target, unnest($5::text[]), desired_revision FROM changed
           ON CONFLICT (server_id, target, cloudflare_id)
           DO UPDATE SET last_revision = EXCLUDED.last_revision"#,
        server_id as ServerId,
        target,
        digest,
        certificate_ids,
        origin_ids
    )
    .execute(&mut *conn)
    .await?;
    get_distribution(conn, server_id, target)
        .await?
        .ok_or(DbError::Sqlx(sqlx::Error::RowNotFound))
}

/// Records a delivery attempt.
pub async fn record_attempt<'e>(
    exec: impl PgExecutor<'e>,
    server_id: ServerId,
    target: &str,
    error: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE cert_distributions SET last_attempt_at = now(), last_error = $3
           WHERE server_id = $1 AND target = $2"#,
        server_id as ServerId,
        target,
        error
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Records a confirmed revision (never goes backwards).
pub async fn mark_applied<'e>(
    exec: impl PgExecutor<'e>,
    server_id: ServerId,
    target: &str,
    revision: i64,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE cert_distributions
           SET applied_revision = GREATEST(applied_revision, $3), applied_at = now(),
               last_error = NULL
           WHERE server_id = $1 AND target = $2"#,
        server_id as ServerId,
        target,
        revision
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Forces redelivery of a Traefik's set (agent reinstalled, files lost).
pub async fn reset_applied<'e>(
    exec: impl PgExecutor<'e>,
    server_id: ServerId,
) -> Result<(), DbError> {
    sqlx::query!(
        "UPDATE cert_distributions SET applied_revision = 0 WHERE server_id = $1",
        server_id as ServerId
    )
    .execute(exec)
    .await?;
    Ok(())
}

// ----------------------------------------------------------------- alerts

/// Records an expiry alert; false if it was raised already.
pub async fn record_expiry_alert<'e>(
    exec: impl PgExecutor<'e>,
    certificate_id: Uuid,
    not_after: OffsetDateTime,
    threshold_days: i32,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"INSERT INTO cert_expiry_alerts (certificate_id, not_after, threshold_days)
           VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"#,
        certificate_id,
        not_after,
        threshold_days
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

/// Marks that a first issuance keeps failing was notified; false if it
/// was already (or the certificate has material by now).
pub async fn mark_issue_failure_alerted<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query!(
        r#"UPDATE certificates SET issue_failure_alerted_at = now()
           WHERE id = $1 AND chain_pem IS NULL AND issue_failure_alerted_at IS NULL"#,
        id
    )
    .execute(exec)
    .await?
    .rows_affected()
        > 0)
}

// ------------------------------------------------------- order budgets

/// Takes one token from `bucket` (a token bucket of `burst` tokens refilled
/// at `per_hour`) under a transaction-scoped advisory lock. `None`: taken;
/// `Some(wait)`: empty, a token is back after `wait`.
pub async fn take_order_token(
    conn: &mut PgConnection,
    bucket: &str,
    per_hour: f64,
    burst: f64,
) -> Result<Option<std::time::Duration>, DbError> {
    let burst = burst.max(1.0);
    let per_hour = per_hour.max(0.001);
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtext('kubeify.acme.budget'), hashtext($1))",
        bucket
    )
    .execute(&mut *tx)
    .await?;
    let row = sqlx::query!(
        r#"SELECT tokens, EXTRACT(EPOCH FROM (now() - updated_at))::float8 AS "elapsed!"
           FROM acme_order_budget WHERE bucket = $1"#,
        bucket
    )
    .fetch_optional(&mut *tx)
    .await?;
    let tokens = row.map_or(burst, |r| {
        (r.tokens + r.elapsed.max(0.0) / 3600.0 * per_hour).min(burst)
    });
    let (left, wait) = if tokens >= 1.0 {
        (tokens - 1.0, None)
    } else {
        let secs = ((1.0 - tokens) / per_hour * 3600.0).ceil().max(1.0);
        (tokens, Some(std::time::Duration::from_secs_f64(secs)))
    };
    sqlx::query!(
        r#"INSERT INTO acme_order_budget (bucket, tokens, updated_at) VALUES ($1, $2, now())
           ON CONFLICT (bucket) DO UPDATE SET tokens = $2, updated_at = now()"#,
        bucket,
        left
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(wait)
}

/// Records a "renew now" / "retry now" request.
pub async fn record_forced_renewal<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO certificate_forced_renewals (certificate_id) VALUES ($1)",
        id
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Forced renewals of a certificate since `since`, and the latest one.
pub async fn forced_renewals_since<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    since: OffsetDateTime,
) -> Result<(i64, Option<OffsetDateTime>), DbError> {
    let r = sqlx::query!(
        r#"SELECT count(*) AS "n!", max(requested_at) AS last
           FROM certificate_forced_renewals WHERE certificate_id = $1 AND requested_at > $2"#,
        id,
        since
    )
    .fetch_one(exec)
    .await?;
    Ok((r.n, r.last))
}

/// Puts an issuance back without counting a failure: it waits (order
/// budget, no challenge path) until `next_attempt_at`, with `reason` shown.
pub async fn defer_issuance<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    reason: &str,
    next_attempt_at: OffsetDateTime,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"UPDATE certificates SET issue_state = CASE WHEN failures > 0 THEN 'failed' ELSE 'idle' END,
               issue_started_at = NULL, last_error = $2, last_error_at = now(),
               next_attempt_at = $3, updated_at = now()
           WHERE id = $1"#,
        id,
        reason,
        next_attempt_at
    )
    .execute(exec)
    .await?;
    Ok(())
}

// ------------------------------------------------------- DNS-01 records

/// A DNS-01 record an order put in place.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsRecordRow {
    /// ID.
    pub id: Uuid,
    /// Certificate (None once deleted).
    pub certificate_id: Option<Uuid>,
    /// Provider that holds it.
    pub provider_id: Uuid,
    /// The provider's record (fqdn, value, zone, provider reference).
    pub record: Value,
    /// When it was created.
    pub created_at: OffsetDateTime,
}

/// Remembers a record an order just put in place.
pub async fn insert_dns_record<'e>(
    exec: impl PgExecutor<'e>,
    id: Uuid,
    certificate_id: Uuid,
    provider_id: Uuid,
    record: &Value,
) -> Result<(), DbError> {
    sqlx::query!(
        r#"INSERT INTO acme_dns_records (id, certificate_id, provider_id, record)
           VALUES ($1, $2, $3, $4)"#,
        id,
        certificate_id,
        provider_id,
        record
    )
    .execute(exec)
    .await?;
    Ok(())
}

/// Forgets a removed record.
pub async fn delete_dns_record<'e>(exec: impl PgExecutor<'e>, id: Uuid) -> Result<(), DbError> {
    sqlx::query!("DELETE FROM acme_dns_records WHERE id = $1", id)
        .execute(exec)
        .await?;
    Ok(())
}

/// Claims records older than `before` whose certificate has no order
/// running (left behind by a process that died mid-order): at most 100,
/// each claimed by one sweep at a time (another skips it for 10 minutes).
pub async fn claim_stale_dns_records<'e>(
    exec: impl PgExecutor<'e>,
    before: OffsetDateTime,
) -> Result<Vec<DnsRecordRow>, DbError> {
    Ok(sqlx::query_as!(
        DnsRecordRow,
        r#"UPDATE acme_dns_records r SET claimed_at = now()
           WHERE r.id IN (
               SELECT s.id FROM acme_dns_records s
               LEFT JOIN certificates c ON c.id = s.certificate_id
               WHERE s.created_at < $1
                 AND (s.claimed_at IS NULL OR s.claimed_at < now() - interval '10 minutes')
                 AND (c.id IS NULL OR c.issue_state <> 'issuing'
                      OR c.issue_started_at IS NULL OR c.issue_started_at > s.created_at)
               ORDER BY s.created_at LIMIT 100
               FOR UPDATE OF s SKIP LOCKED)
           RETURNING r.id, r.certificate_id, r.provider_id, r.record, r.created_at"#,
        before
    )
    .fetch_all(exec)
    .await?)
}

/// Locks a certificate row for the transaction; false if it is gone.
pub async fn lock_certificate(conn: &mut PgConnection, id: Uuid) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar!("SELECT id FROM certificates WHERE id = $1 FOR UPDATE", id)
            .fetch_optional(conn)
            .await?
            .is_some(),
    )
}
