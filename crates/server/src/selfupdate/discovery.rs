//! Release discovery: the channel pointers, the signed manifest of the
//! newest offered release, verification, storage, and the "update
//! available" event. Plus manual uploads for air-gapped installs.

use kubeify_core::Error;
use kubeify_db::self_update as db;
use kubeify_release::manifest::{
    self, Channel, ChannelPointer, MANIFEST_FILE, MAX_MANIFEST_BYTES, Manifest, SIGNATURE_FILE,
};
use kubeify_release::source::MAX_SMALL_FILE_BYTES;
use kubeify_release::update;
use semver::Version;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{current_version, fetch_release_file, source_url, verify};
use crate::audit::{AuditEntry, AuditTarget};
use crate::state::AppState;

/// Outcome of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    /// Newest version the channel offers (newer than what runs), if any.
    pub available: Option<Version>,
}

fn channel_of(s: &db::Settings) -> Channel {
    Channel::parse(&s.channel).unwrap_or(Channel::Stable)
}

async fn channel_head(
    state: &AppState,
    base: &str,
    channel: Channel,
) -> Result<Option<Version>, Error> {
    let path = format!("channel/{}", manifest::channel_pointer_file(channel));
    match fetch_release_file(state, base, &path, MAX_SMALL_FILE_BYTES).await? {
        None => Ok(None),
        Some(bytes) => ChannelPointer::parse(&bytes, channel)
            .map(|p| Some(p.version))
            .map_err(|e| Error::Unavailable(e.to_string())),
    }
}

/// Checks the channel now: stores and announces a newer verified release.
pub async fn check(state: &AppState) -> Result<CheckOutcome, Error> {
    let settings = db::settings(&state.pool).await?;
    let result = check_inner(state, channel_of(&settings)).await;
    let error = result.as_ref().err().map(Error::public_message);
    db::set_checked(&state.pool, OffsetDateTime::now_utc(), error.as_deref()).await?;
    result
}

async fn check_inner(state: &AppState, channel: Channel) -> Result<CheckOutcome, Error> {
    let base = source_url(state).await;
    let stable = channel_head(state, &base, Channel::Stable).await?;
    let beta = if channel == Channel::Beta {
        channel_head(state, &base, Channel::Beta).await?
    } else {
        None
    };
    let current = current_version();
    let Some(newest) = stable.into_iter().chain(beta).max() else {
        return Ok(CheckOutcome { available: None });
    };
    if !update::offered(&current, channel, &newest) {
        return Ok(CheckOutcome { available: None });
    }
    if db::release(&state.pool, &newest.to_string())
        .await?
        .is_none()
    {
        let dir = format!("v{newest}");
        let bytes = fetch_release_file(
            state,
            &base,
            &format!("{dir}/{MANIFEST_FILE}"),
            MAX_MANIFEST_BYTES,
        )
        .await?
        .ok_or_else(|| {
            Error::Unavailable(format!(
                "The update channel lists {newest}, but its version file is missing."
            ))
        })?;
        let sig = fetch_release_file(
            state,
            &base,
            &format!("{dir}/{SIGNATURE_FILE}"),
            MAX_SMALL_FILE_BYTES,
        )
        .await?
        .ok_or_else(|| {
            Error::Unavailable(format!("The signature for version {newest} is missing."))
        })?;
        let sig = String::from_utf8(sig).map_err(|_| {
            Error::Unavailable("Kubeify can’t read the signature. Use UTF-8 text.".into())
        })?;
        let m = verify(state, &bytes, &sig, Some(&base), Some(&newest))?;
        store(state, &m, &bytes, &sig, "channel", None).await?;
    }
    announce(state, &newest).await?;
    Ok(CheckOutcome {
        available: Some(newest),
    })
}

/// Stores a verified release.
pub async fn store(
    state: &AppState,
    m: &Manifest,
    bytes: &[u8],
    sig: &str,
    source: &str,
    by: Option<Uuid>,
) -> Result<bool, Error> {
    let version = m.version.to_string();
    Ok(db::upsert_release(
        &state.pool,
        &db::NewRelease {
            version: &version,
            channel: m.channel.as_str(),
            manifest: bytes,
            signature: sig,
            released_at: m.released_at,
            source,
            uploaded_by: by,
        },
    )
    .await?)
}

/// Records `self_update.available` once for `version` (Phase 9 notifies on
/// it).
pub async fn announce(state: &AppState, version: &Version) -> Result<(), Error> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(kubeify_db::DbError::from)?;
    if db::mark_announced(&mut *tx, &version.to_string()).await? {
        let notes = db::release(&mut *tx, &version.to_string())
            .await?
            .and_then(|r| Manifest::parse(&r.manifest).ok())
            .map(|m| m.notes_url());
        crate::audit::record_system(
            &mut tx,
            AuditEntry::new(
                "self_update.available",
                AuditTarget::instance(
                    "kubeify_release",
                    Some(version.to_string()),
                    version.to_string(),
                ),
            )
            .metadata(serde_json::json!({
                "version": version.to_string(),
                "current_version": current_version().to_string(),
                "release_notes_url": notes,
            })),
        )
        .await?;
        crate::notify::emit(
            &mut tx,
            crate::notify::sources::kubeify_update_available(
                &version.to_string(),
                &current_version().to_string(),
            ),
        )
        .await?;
    }
    tx.commit().await.map_err(kubeify_db::DbError::from)?;
    Ok(())
}

/// A manifest an administrator uploaded (air-gapped): verified with the
/// trusted key, stored, announced when newer.
pub async fn upload(
    state: &AppState,
    bytes: &[u8],
    sig: &str,
    by: Option<Uuid>,
) -> Result<Manifest, Error> {
    let m = verify(state, bytes, sig, None, None)?;
    store(state, &m, bytes, sig, "upload", by).await?;
    if m.version > current_version() {
        announce(state, &m.version).await?;
    }
    Ok(m)
}

/// A stored release, verified again (the row is data, not trust).
pub async fn verified_release(
    state: &AppState,
    version: &str,
) -> Result<(Manifest, db::Release), Error> {
    let r = db::release(&state.pool, version)
        .await?
        .ok_or_else(|| Error::NotFound {
            kind: "release",
            id: version.to_owned(),
        })?;
    let v: Version = version.parse().map_err(|_| Error::NotFound {
        kind: "release",
        id: version.to_owned(),
    })?;
    // Channel releases were checked against their source URL when they
    // were stored; release builds verify with the embedded key either way.
    let m = verify(state, &r.manifest, &r.signature, None, Some(&v))?;
    Ok((m, r))
}

/// The newest stored release this install is offered (newer than what
/// runs, on its channel), verified.
pub async fn available(state: &AppState) -> Result<Option<(Manifest, db::Release)>, Error> {
    let settings = db::settings(&state.pool).await?;
    let channel = channel_of(&settings);
    let current = current_version();
    let mut candidates: Vec<(Version, db::Release)> = db::releases(&state.pool)
        .await?
        .into_iter()
        .filter_map(|r| r.version.parse::<Version>().ok().map(|v| (v, r)))
        .filter(|(v, _)| update::offered(&current, channel, v))
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    for (v, _) in candidates {
        if let Ok(found) = verified_release(state, &v.to_string()).await {
            return Ok(Some(found));
        }
    }
    Ok(None)
}
