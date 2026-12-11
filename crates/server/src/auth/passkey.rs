//! WebAuthn relying-party configuration (passkeys) via `webauthn-rs`.
//!
//! - **RP ID**: `auth.webauthn_rp_id`, else the host of
//!   `server.public_base_url` (D8: the panel domain, or the bootstrap
//!   host). WebAuthn requires a domain name: when the dashboard is only
//!   reachable by IP address (the default bootstrap URL), passkeys are
//!   unavailable until a domain is configured; password + TOTP still work.
//! - **Origins**: the origin of `server.public_base_url` plus
//!   `auth.webauthn_origins`; any port of the RP ID host is accepted, so the
//!   bootstrap port and 443 both work. The active panel domain's origin is
//!   added at run time ([`RelyingParty::set_panel`], following routing
//!   settings changes) when its host is the RP ID or below it (browsers
//!   refuse any other origin for this RP ID anyway). The RP ID itself never
//!   follows the panel domain: passkeys are bound to it, and registered ones
//!   would stop working.
//! - User verification is required for every ceremony, so a passkey is a
//!   complete second factor (and passkey-only sign-in is multi-factor).
//! - Ceremony state is stored server-side (`auth_challenges`), never sent
//!   to the client.

use std::sync::{Arc, PoisonError, RwLock};

use url::Url;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, Passkey, PasskeyRegistration, Webauthn,
    WebauthnBuilder,
};

use crate::config::Config;

/// The configured relying party (cheap to clone; clones share the panel
/// origin).
#[derive(Clone)]
pub struct RelyingParty {
    /// RP ID.
    pub rp_id: String,
    inner: Arc<Inner>,
}

struct Inner {
    /// The origin of `server.public_base_url`.
    origin: Url,
    /// `auth.webauthn_origins`.
    extra: Vec<Url>,
    /// The `webauthn-rs` handle and the panel origin it was built with.
    current: RwLock<(Arc<Webauthn>, Option<Url>)>,
}

impl std::fmt::Debug for RelyingParty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelyingParty")
            .field("rp_id", &self.rp_id)
            .finish_non_exhaustive()
    }
}

/// Whether `host` may serve passkeys of `rp_id` (it is the RP ID or a
/// name below it).
fn fits_rp_id(rp_id: &str, host: &str) -> bool {
    host == rp_id || host.ends_with(&format!(".{rp_id}"))
}

fn build(
    rp_id: &str,
    origin: &Url,
    extra: &[Url],
    panel: Option<&Url>,
) -> Result<Webauthn, String> {
    let mut builder = WebauthnBuilder::new(rp_id, origin)
        .map_err(|e| format!("invalid WebAuthn configuration: {e}"))?
        .rp_name("Kubeify")
        .allow_any_port(true);
    for o in extra.iter().chain(panel) {
        builder = builder.append_allowed_origin(o);
    }
    builder
        .build()
        .map_err(|e| format!("invalid WebAuthn configuration: {e}"))
}

impl RelyingParty {
    /// Builds the relying party, or explains why passkeys are unavailable.
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let base = config.server.public_base_url.as_deref().ok_or_else(|| {
            "server.public_base_url is not set (passkeys need the dashboard's URL)".to_owned()
        })?;
        let origin = Url::parse(base).map_err(|e| format!("server.public_base_url: {e}"))?;
        let host = origin
            .host_str()
            .ok_or_else(|| "server.public_base_url has no host".to_owned())?
            .to_ascii_lowercase();
        let rp_id = match &config.auth.webauthn_rp_id {
            Some(id) => id.clone(),
            None => {
                let bare = host.trim_start_matches('[').trim_end_matches(']');
                if bare.parse::<std::net::IpAddr>().is_ok() {
                    return Err(format!(
                        "the dashboard URL uses an IP address ({host}); passkeys need a domain name \
                         (set auth.webauthn_rp_id, or point server.public_base_url at a domain)"
                    ));
                }
                host.clone()
            }
        };
        let extra: Vec<Url> = config
            .auth
            .webauthn_origins
            .iter()
            .filter_map(|o| Url::parse(o).ok())
            .collect();
        let webauthn = build(&rp_id, &origin, &extra, None)?;
        Ok(Self {
            rp_id,
            inner: Arc::new(Inner {
                origin,
                extra,
                current: RwLock::new((Arc::new(webauthn), None)),
            }),
        })
    }

    /// The `webauthn-rs` handle (with the current panel origin allowed).
    #[must_use]
    pub fn webauthn(&self) -> Arc<Webauthn> {
        self.inner
            .current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .clone()
    }

    /// Follows the active panel domain's base URL (`https://<panel>[:port]`,
    /// `None` without one): its origin is accepted when its host is the RP
    /// ID or below it. Ceremonies in progress are unaffected (their state
    /// carries no origins).
    pub fn set_panel(&self, panel_base_url: Option<&str>) {
        let panel = panel_base_url.and_then(|u| Url::parse(u).ok()).filter(|u| {
            u.host_str()
                .is_some_and(|h| fits_rp_id(&self.rp_id, &h.to_ascii_lowercase()))
        });
        let mut current = self
            .inner
            .current
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if current.1 == panel {
            return;
        }
        match build(
            &self.rp_id,
            &self.inner.origin,
            &self.inner.extra,
            panel.as_ref(),
        ) {
            Ok(w) => *current = (Arc::new(w), panel),
            Err(e) => {
                tracing::warn!(error = %e, "cannot add the panel domain's origin for passkeys")
            }
        }
    }

    /// The panel domain's origin, when it is accepted.
    #[must_use]
    pub fn panel_origin(&self) -> Option<String> {
        self.inner
            .current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .as_ref()
            .map(|u| u.origin().ascii_serialization())
    }

    /// Starts registering a passkey for a user. Asks for a discoverable
    /// credential when possible so the passkey also works for passkey-only
    /// sign-in.
    pub fn start_registration(
        &self,
        user_id: uuid::Uuid,
        email: &str,
        display_name: &str,
        existing: Vec<CredentialID>,
    ) -> Result<(serde_json::Value, PasskeyRegistration), webauthn_rs::prelude::WebauthnError> {
        let exclude = (!existing.is_empty()).then_some(existing);
        let (ccr, state) =
            self.webauthn()
                .start_passkey_registration(user_id, email, display_name, exclude)?;
        Ok((prefer_resident_key(&ccr), state))
    }
}

/// The creation options as JSON with `residentKey: "preferred"`.
fn prefer_resident_key(ccr: &CreationChallengeResponse) -> serde_json::Value {
    let mut v = serde_json::to_value(ccr).unwrap_or(serde_json::Value::Null);
    if let Some(sel) = v
        .get_mut("publicKey")
        .and_then(|p| p.get_mut("authenticatorSelection"))
        .and_then(serde_json::Value::as_object_mut)
    {
        sel.insert("residentKey".to_owned(), "preferred".into());
    }
    v
}

/// Deserializes a stored credential.
pub fn decode(credential: &serde_json::Value) -> Option<Passkey> {
    serde_json::from_value(credential.clone()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp(base: &str) -> RelyingParty {
        let env = [
            ("KUBEIFY_DATABASE_URL", "postgres://u@db/k"),
            ("KUBEIFY_SERVER_PUBLIC_BASE_URL", base),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
        let config = crate::config::load_from(None, &env).unwrap().config;
        RelyingParty::from_config(&config).unwrap()
    }

    #[test]
    fn the_panel_origin_is_added_but_the_rp_id_never_moves() {
        let rp = rp("https://example.com:8443");
        assert_eq!(rp.rp_id, "example.com");
        assert_eq!(rp.panel_origin(), None);
        let before = rp.webauthn();

        rp.set_panel(Some("https://dash.example.com"));
        assert_eq!(rp.rp_id, "example.com", "registered passkeys keep working");
        assert_eq!(
            rp.panel_origin().as_deref(),
            Some("https://dash.example.com")
        );
        assert!(!Arc::ptr_eq(&before, &rp.webauthn()), "rebuilt");
        let clone = rp.clone();
        assert_eq!(
            clone.panel_origin().as_deref(),
            Some("https://dash.example.com"),
            "clones share it"
        );

        // A name the browser would refuse for this RP ID is not added.
        rp.set_panel(Some("https://panel.example.org"));
        assert_eq!(rp.panel_origin(), None);
        rp.set_panel(Some("https://notexample.com"));
        assert_eq!(rp.panel_origin(), None);
        rp.set_panel(Some("https://example.com"));
        assert_eq!(rp.panel_origin().as_deref(), Some("https://example.com"));
        rp.set_panel(None);
        assert_eq!(rp.panel_origin(), None);
        assert_eq!(rp.rp_id, "example.com");
    }
}
