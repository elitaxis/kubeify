//! WebAuthn relying-party configuration (passkeys) via `webauthn-rs`.
//!
//! - **RP ID**: `auth.webauthn_rp_id`, else the host of
//!   `server.public_base_url` (D8: the panel domain, or the bootstrap
//!   host). WebAuthn requires a domain name: when the dashboard is only
//!   reachable by IP address (the default bootstrap URL), passkeys are
//!   unavailable until a domain is configured; password + TOTP still work.
//! - **Origins**: the origin of `server.public_base_url` plus
//!   `auth.webauthn_origins`; any port of the RP ID host is accepted, so the
//!   bootstrap port and 443 both work.
//! - User verification is required for every ceremony, so a passkey is a
//!   complete second factor (and passkey-only sign-in is multi-factor).
//! - Ceremony state is stored server-side (`auth_challenges`), never sent
//!   to the client.

use std::sync::Arc;

use url::Url;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, Passkey, PasskeyRegistration, Webauthn,
    WebauthnBuilder,
};

use crate::config::Config;

/// The configured relying party.
#[derive(Clone)]
pub struct RelyingParty {
    /// The `webauthn-rs` handle.
    pub webauthn: Arc<Webauthn>,
    /// RP ID.
    pub rp_id: String,
}

impl std::fmt::Debug for RelyingParty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelyingParty")
            .field("rp_id", &self.rp_id)
            .finish_non_exhaustive()
    }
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
                         (set a panel domain or auth.webauthn_rp_id)"
                    ));
                }
                host.clone()
            }
        };
        let mut builder = WebauthnBuilder::new(&rp_id, &origin)
            .map_err(|e| format!("invalid WebAuthn configuration: {e}"))?
            .rp_name("Kubeify")
            .allow_any_port(true);
        let extra: Vec<Url> = config
            .auth
            .webauthn_origins
            .iter()
            .filter_map(|o| Url::parse(o).ok())
            .collect();
        for o in &extra {
            builder = builder.append_allowed_origin(o);
        }
        let webauthn = builder
            .build()
            .map_err(|e| format!("invalid WebAuthn configuration: {e}"))?;
        Ok(Self {
            webauthn: Arc::new(webauthn),
            rp_id,
        })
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
            self.webauthn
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
