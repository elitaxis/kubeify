//! Cloudflare Origin CA certificates (decision n78): the private key is
//! generated here and sealed like every other certificate key; Cloudflare
//! only receives the CSR. Cloudflare trusts these certificates (SSL Full
//! (strict)), browsers do not, so they serve names Cloudflare proxies
//! only (`certs::select::Proxy`).
//!
//! A certificate row has `source = 'origin_ca'`, its connection in
//! `dns_provider_id` and Cloudflare's ID in `cloudflare_cert_id` (to
//! revoke it). Issuance and renewal run as the usual `cert.issue` job.

use base64::Engine as _;
use kubeify_db::certs::Certificate;
use serde_json::json;
use zeroize::Zeroizing;

use super::client::{CfError, NewOriginCertificate};
use super::connections::client_for;
use crate::certs::acme::IssueError;
use crate::certs::pem::{self, KeyType, ParsedChain};
use crate::state::AppState;

/// An issued Origin CA certificate.
#[derive(Debug)]
pub struct Issued {
    /// Chain and facts.
    pub chain: ParsedChain,
    /// Private key (PKCS#8 PEM).
    pub key_pem: Zeroizing<String>,
    /// Cloudflare's ID.
    pub cloudflare_id: String,
}

/// Cloudflare's request type for a key type (`origin-ecc` for ECDSA).
#[must_use]
pub const fn request_type(kind: KeyType) -> &'static str {
    match kind {
        KeyType::EcdsaP256 | KeyType::EcdsaP384 => "origin-ecc",
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => "origin-rsa",
    }
}

/// A CSR in PEM form.
#[must_use]
pub fn csr_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE REQUEST-----\n");
    out
}

fn cf_err(e: &CfError) -> IssueError {
    IssueError::Acme {
        message: format!("Cloudflare Origin CA: {e}"),
        rate_limited: matches!(e, CfError::RateLimited { .. }),
    }
}

/// Issues (or renews) an Origin CA certificate for `cert`'s names through
/// its connection.
///
/// # Errors
///
/// A missing connection, Cloudflare's refusal, an unusable answer.
pub async fn issue(state: &AppState, cert: &Certificate) -> Result<Issued, IssueError> {
    let conn_id = cert.dns_provider_id.ok_or_else(|| {
        IssueError::Config("the Origin CA certificate names no Cloudflare connection".into())
    })?;
    let conn = kubeify_db::cloudflare::get_connection(&state.pool, conn_id)
        .await?
        .ok_or_else(|| IssueError::Config("its Cloudflare connection was removed".into()))?;
    if conn.org_id != cert.org_id && !instance_may_issue(state, cert, &conn).await? {
        return Err(IssueError::Config(
            "the Cloudflare connection belongs to another owner".into(),
        ));
    }
    let client = client_for(state, &conn)
        .await
        .map_err(|e| IssueError::Internal(e.to_string()))?;
    let kind = KeyType::parse(&cert.key_type).unwrap_or(KeyType::EcdsaP256);
    let key = pem::generate_key(kind).map_err(|e| IssueError::Internal(e.to_string()))?;
    let csr =
        pem::csr(&key.key_pair, &cert.domains).map_err(|e| IssueError::Internal(e.to_string()))?;
    let issued = client
        .create_origin_certificate(&NewOriginCertificate {
            csr: csr_pem(&csr),
            hostnames: cert.domains.clone(),
            request_type: request_type(kind).into(),
            requested_validity: state.config.cloudflare.origin_ca_validity_days,
        })
        .await
        .map_err(|e| cf_err(&e))?;
    let chain = pem::parse_chain(&issued.certificate).map_err(|e| IssueError::Acme {
        message: format!("Cloudflare returned an unusable certificate: {e}"),
        rate_limited: false,
    })?;
    if !pem::key_matches(&chain, &key) {
        return Err(IssueError::Acme {
            message: "Cloudflare returned a certificate for another key".into(),
            rate_limited: false,
        });
    }
    super::audit::origin_certificate(
        state,
        conn.org_id,
        &issued.id,
        &cert.domains.join(", "),
        "cloudflare.origin_ca.issue",
        json!({"connection_id": conn.id, "cloudflare_id": issued.id,
               "certificate_id": cert.id, "hostnames": cert.domains,
               "validity_days": state.config.cloudflare.origin_ca_validity_days,
               "reason": "a name Cloudflare proxies needs an origin certificate Cloudflare trusts (issued or renewed)"}),
    )
    .await;
    if let Some(missing) = cert.domains.iter().find(|d| {
        !chain
            .sans
            .iter()
            .any(|s| crate::certs::select::covers(s, d))
    }) {
        return Err(IssueError::Acme {
            message: format!("Cloudflare's certificate does not cover {missing}"),
            rate_limited: false,
        });
    }
    Ok(Issued {
        chain,
        key_pem: key.pkcs8_pem,
        cloudflare_id: issued.id,
    })
}

/// Whether an instance connection may issue `cert` for an org's names
/// (Sol #8): the same eligibility as the DNS planner's — every name is
/// managed through this connection right now (not released), and the
/// instance still has a single org or the name is under the instance's
/// wildcard base. Never an org connection for another owner.
async fn instance_may_issue(
    state: &AppState,
    cert: &Certificate,
    conn: &kubeify_db::cloudflare::Connection,
) -> Result<bool, IssueError> {
    if conn.org_id.is_some() || cert.org_id.is_none() || cert.domains.is_empty() {
        return Ok(false);
    }
    let single = super::dns::single_org(&state.pool).await?;
    let base = kubeify_db::routing::settings(&state.pool)
        .await?
        .preview_base_domain;
    for d in &cert.domains {
        let Some(row) = kubeify_db::cloudflare_dns::get_name(&state.pool, d).await? else {
            return Ok(false);
        };
        let under_base = base
            .as_ref()
            .is_some_and(|b| crate::certs::acme::under_base(d.trim_start_matches("*."), b));
        if row.connection_id != conn.id
            || row.org_id != cert.org_id
            || row.state == "released"
            || !(single || under_base)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Revoke one Origin CA serial (irreversible; audited with `reason`). A
/// disconnected connection means its owner explicitly left the objects at
/// Cloudflare.
///
/// # Errors
///
/// Cloudflare's refusal or no answer. The caller keeps the serial to retry.
pub async fn revoke(
    state: &AppState,
    conn_id: uuid::Uuid,
    id: &str,
    reason: &str,
) -> Result<(), String> {
    let Some(conn) = kubeify_db::cloudflare::get_connection(&state.pool, conn_id)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    let client = client_for(state, &conn).await.map_err(|e| e.to_string())?;
    client
        .revoke_origin_certificate(id)
        .await
        .map_err(|e| e.to_string())?;
    super::audit::origin_certificate(
        state,
        conn.org_id,
        id,
        &format!("Origin CA certificate {id}"),
        "cloudflare.origin_ca.revoke",
        json!({"connection_id": conn.id, "cloudflare_id": id, "reason": reason}),
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrs_and_request_types() {
        let k = pem::generate_key(KeyType::EcdsaP256).unwrap();
        let der = pem::csr(&k.key_pair, &["a.example.com".into()]).unwrap();
        let p = csr_pem(&der);
        assert!(p.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
        assert!(p.ends_with("-----END CERTIFICATE REQUEST-----\n"));
        assert!(p.lines().all(|l| l.len() <= 64));
        assert_eq!(request_type(KeyType::EcdsaP384), "origin-ecc");
        assert_eq!(request_type(KeyType::Rsa2048), "origin-rsa");
    }

    /// The bundled origin-pull CA is Cloudflare's (fingerprint as read
    /// from its documentation on 2026-12-11).
    #[test]
    fn bundled_origin_pull_ca() {
        let ca = kubeify_core::routing::origin::CLOUDFLARE_ORIGIN_PULL_CA;
        assert!(kubeify_core::routing::origin::valid_ca_bundle(ca));
        let c = pem::parse_chain(ca).unwrap();
        assert_eq!(
            c.fingerprint_sha256,
            "9a1ac2b4be15f9f27eee20a734cba4e9898f61001b3bd7c84b69b56a3e25a2b9"
        );
        assert_eq!(c.subject, "origin-pull.cloudflare.net");
        assert_eq!(c.not_after.year(), 2029);
    }
}
