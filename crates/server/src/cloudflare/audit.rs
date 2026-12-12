//! Audit entries for the writes Kubeify makes at Cloudflare on its own
//! (system actor; live test 2026-12-12, second run: Origin CA revocations,
//! SSL rule changes and origin-pull certificate changes left no entry).
//! Each names the connection, the zone (or the certificate), Cloudflare's
//! object IDs and why. DNS record changes (`cloudflare.dns.*`) and zone
//! settings (`cloudflare.zone_setting.update`) are audited where they are
//! made. Not audited: the permission probes' deliberately invalid writes
//! (Cloudflare refuses them; nothing changes) and DNS-01 challenge TXT
//! records (short-lived, as with every DNS provider).

use kubeify_core::OrgId;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::audit::{AuditEntry, AuditTarget, record_system};
use crate::state::AppState;

/// The zone a write was made in, through which connection.
#[derive(Debug, Clone, Copy)]
pub struct ZoneRef<'a> {
    /// The connection's owner (None: the instance).
    pub org: Option<OrgId>,
    /// The connection.
    pub connection_id: Uuid,
    /// Cloudflare's zone ID.
    pub zone_id: &'a str,
    /// The zone's name.
    pub zone_name: &'a str,
}

/// Records `action` on the zone with `meta` (merged with the connection
/// and zone). Nothing for an empty `writes` list (`meta["writes"]`).
pub async fn zone(state: &AppState, z: ZoneRef<'_>, action: &'static str, mut meta: Value) {
    if meta["writes"].as_array().is_some_and(Vec::is_empty) {
        return;
    }
    meta["connection_id"] = json!(z.connection_id);
    meta["zone_id"] = json!(z.zone_id);
    meta["zone_name"] = json!(z.zone_name);
    let target = match z.org {
        Some(o) => AuditTarget::org(o, "cloudflare_zone", z.zone_id, z.zone_name.to_owned()),
        None => AuditTarget::instance(
            "cloudflare_zone",
            Some(z.zone_id.to_owned()),
            z.zone_name.to_owned(),
        ),
    };
    write(state, AuditEntry::new(action, target).metadata(meta)).await;
}

/// Records `action` on an Origin CA certificate (account-level: no zone).
pub async fn origin_certificate(
    state: &AppState,
    org: Option<OrgId>,
    cloudflare_id: &str,
    label: &str,
    action: &'static str,
    meta: Value,
) {
    let target = match org {
        Some(o) => AuditTarget::org(
            o,
            "cloudflare_origin_certificate",
            cloudflare_id,
            label.to_owned(),
        ),
        None => AuditTarget::instance(
            "cloudflare_origin_certificate",
            Some(cloudflare_id.to_owned()),
            label.to_owned(),
        ),
    };
    write(state, AuditEntry::new(action, target).metadata(meta)).await;
}

/// Records a system entry (a failure is logged, never returned: the write
/// at Cloudflare happened).
pub async fn write(state: &AppState, entry: AuditEntry) {
    let r: Result<(), kubeify_db::DbError> = async {
        let mut conn = state.pool.acquire().await?;
        record_system(&mut conn, entry).await
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "cannot audit a Cloudflare change");
    }
}
