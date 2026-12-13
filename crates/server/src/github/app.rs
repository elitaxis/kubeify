//! GitHub Apps: endpoints (github.com or GitHub Enterprise Server), the
//! registration manifest, encrypted credentials and RS256 app JWTs.
//!
//! An app is registered by an org (owners and admins: `provider:manage`)
//! and belongs to it: its private key, webhook secret and OAuth client
//! secret are one ciphertext under the org's data key, bound to the app's
//! row (`github.app_credentials`). They are decrypted only in memory, to
//! sign a JWT, verify a webhook or mint an installation token.

use base64::Engine as _;
use kubeify_core::{Error as CoreError, OrgId};
use kubeify_db::github::GithubApp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::secrets::SecretContext;
use crate::state::AppState;

/// github.com.
pub const GITHUB_WEB: &str = "https://github.com";
/// github.com's REST API.
pub const GITHUB_API: &str = "https://api.github.com";
/// How long a started manifest flow stays valid.
pub const MANIFEST_TTL: time::Duration = time::Duration::hours(1);

/// Permissions the app asks for (least privilege). `checks` and
/// `deployments` are not requested: commit statuses carry the deploy state.
pub const PERMISSIONS: &[(&str, &str)] = &[
    ("contents", "read"),
    ("metadata", "read"),
    ("pull_requests", "write"),
    ("statuses", "write"),
];

/// Webhook events the app subscribes to. `installation` and
/// `installation_repositories` are always delivered to GitHub Apps and
/// cannot be listed in a manifest.
pub const EVENTS: &[&str] = &["push", "pull_request"];

/// Encryption context of an app's credentials.
#[must_use]
pub fn credentials_context(org: OrgId, app: Uuid) -> SecretContext {
    SecretContext::org(org, "github.app_credentials").for_object(app)
}

/// An app's secrets (only ever in memory, zeroized on drop).
#[derive(Default, Serialize, Deserialize)]
pub struct Credentials {
    /// PEM private key (PKCS#1 as GitHub issues it, or PKCS#8).
    pub pem: Zeroizing<String>,
    /// Webhook secret (HMAC-SHA256 key).
    pub webhook_secret: Zeroizing<String>,
    /// OAuth client secret (stored for completeness; unused).
    #[serde(default)]
    pub client_secret: Zeroizing<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials").finish_non_exhaustive()
    }
}

/// Encrypts credentials for an app row.
pub async fn seal(
    state: &AppState,
    org: OrgId,
    app: Uuid,
    c: &Credentials,
) -> Result<Vec<u8>, CoreError> {
    let plain = Zeroizing::new(serde_json::to_vec(c).map_err(CoreError::internal)?);
    state
        .keyring
        .encrypt(&credentials_context(org, app), &plain)
        .await
        .map_err(CoreError::from)
}

/// Decrypts an active app's credentials.
pub async fn open(state: &AppState, app: &GithubApp) -> Result<Credentials, CoreError> {
    let ct = app
        .credentials
        .as_deref()
        .ok_or_else(|| CoreError::Conflict("the GitHub App is not registered yet".into()))?;
    let plain = state
        .keyring
        .decrypt(&credentials_context(app.org_id, app.id), ct)
        .await
        .map_err(CoreError::from)?;
    serde_json::from_slice(plain.expose()).map_err(CoreError::internal)
}

/// Normalized GitHub endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// Web URL (no trailing slash).
    pub web_url: String,
    /// REST API base URL (no trailing slash).
    pub api_url: String,
}

/// Plain `http://` to a loopback address is accepted only in builds with
/// the `test-auth` feature (integration tests with an in-process GitHub
/// mock); release builds require `https://`.
fn insecure_allowed(u: &Url) -> bool {
    cfg!(feature = "test-auth")
        && u.scheme() == "http"
        && match u.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(d)) => d == "localhost",
            None => false,
        }
}

/// Checks and normalizes a base URL: `https://host[:port][/path]`, no
/// credentials, query or fragment.
pub fn base_url(s: &str) -> Result<String, String> {
    let u = Url::parse(s.trim()).map_err(|e| format!("not a URL: {e}"))?;
    if u.scheme() != "https" && !insecure_allowed(&u) {
        return Err("use an https:// URL".into());
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err("the URL has no host".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("the URL must not contain credentials".into());
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("the URL must not have a query or fragment".into());
    }
    let mut out = u.to_string();
    while out.ends_with('/') {
        out.pop();
    }
    Ok(out)
}

/// Endpoints from an optional web URL (default github.com; a GitHub
/// Enterprise Server's API is `<web>/api/v3`) and an optional explicit
/// API URL.
pub fn endpoints(
    web_url: Option<&str>,
    api_url: Option<&str>,
) -> Result<Endpoints, (String, String)> {
    let web = match web_url.map(str::trim).filter(|s| !s.is_empty()) {
        None => GITHUB_WEB.to_owned(),
        Some(w) => base_url(w).map_err(|m| ("web_url".to_owned(), m))?,
    };
    let api = match api_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(a) => base_url(a).map_err(|m| ("api_url".to_owned(), m))?,
        None if web == GITHUB_WEB => GITHUB_API.to_owned(),
        None => format!("{web}/api/v3"),
    };
    Ok(Endpoints {
        web_url: web,
        api_url: api,
    })
}

/// A clone URL GitHub reported is an `https://` URL on the app's web host
/// (so an installation token is only ever sent to that host).
#[must_use]
pub fn clone_url_allowed(web_url: &str, clone_url: &str) -> bool {
    let (Ok(w), Ok(c)) = (Url::parse(web_url), Url::parse(clone_url)) else {
        return false;
    };
    c.scheme() == "https"
        && c.username().is_empty()
        && c.password().is_none()
        && c.host_str() == w.host_str()
        && c.port_or_known_default() == w.port_or_known_default()
}

/// The webhook URL of an app.
#[must_use]
pub fn webhook_url(public_base: &str, app: Uuid) -> String {
    format!(
        "{}/api/v1/github/webhooks/{app}",
        public_base.trim_end_matches('/')
    )
}

/// Where GitHub sends the browser after the app is created (a dashboard
/// page that completes the flow through the API).
#[must_use]
pub fn redirect_url(public_base: &str) -> String {
    format!(
        "{}/settings/integrations/github/callback",
        public_base.trim_end_matches('/')
    )
}

/// The registration manifest (GitHub "Registering a GitHub App from a
/// manifest").
#[must_use]
pub fn manifest(name: &str, public_base: &str, app: Uuid, runners: bool) -> Value {
    let base = public_base.trim_end_matches('/');
    let mut permissions: serde_json::Map<String, Value> = PERMISSIONS
        .iter()
        .map(|(k, v)| ((*k).to_owned(), json!(v)))
        .collect();
    let mut events = EVENTS.to_vec();
    if runners {
        permissions.insert("actions".into(), json!("read"));
        permissions.insert("administration".into(), json!("write"));
        events.push("workflow_job");
    }
    json!({
        "name": name,
        "url": base,
        "description": "Deploys from this repository with Kubeify (self-hosted).",
        "hook_attributes": {"url": webhook_url(base, app), "active": true},
        "redirect_url": redirect_url(base),
        "setup_url": format!("{base}/settings/integrations/github?app={app}"),
        "setup_on_update": true,
        "public": false,
        "request_oauth_on_install": false,
        "default_permissions": permissions,
        "default_events": events,
    })
}

/// Where the dashboard POSTs the manifest (form field `manifest`).
#[must_use]
pub fn manifest_post_url(web_url: &str, owner: Option<&str>, state: &str) -> String {
    match owner {
        Some(o) => format!("{web_url}/organizations/{o}/settings/apps/new?state={state}"),
        None => format!("{web_url}/settings/apps/new?state={state}"),
    }
}

/// An app's RSA signing key.
pub struct AppKey(ring::rsa::KeyPair);

impl std::fmt::Debug for AppKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppKey").finish_non_exhaustive()
    }
}

impl AppKey {
    /// Parses a PEM private key (PKCS#1 `RSA PRIVATE KEY` or PKCS#8).
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        use rustls_pki_types::PrivateKeyDer;
        use rustls_pki_types::pem::PemObject as _;
        let der = PrivateKeyDer::from_pem_slice(pem.trim().as_bytes())
            .map_err(|_| "not a PEM private key".to_owned())?;
        let kp = match &der {
            PrivateKeyDer::Pkcs1(k) => ring::rsa::KeyPair::from_der(k.secret_pkcs1_der()),
            PrivateKeyDer::Pkcs8(k) => ring::rsa::KeyPair::from_pkcs8(k.secret_pkcs8_der()),
            _ => return Err("GitHub App keys are RSA keys".into()),
        }
        .map_err(|e| format!("not a usable RSA key: {e}"))?;
        Ok(Self(kp))
    }

    /// The public key (DER `RSAPublicKey`), for tests and fingerprints.
    #[must_use]
    pub fn public_der(&self) -> Vec<u8> {
        use ring::signature::KeyPair as _;
        self.0.public_key().as_ref().to_vec()
    }

    /// An app JWT (`iss` = app ID), valid from a minute ago (clock drift)
    /// for nine minutes (GitHub accepts at most ten).
    pub fn jwt(&self, app_id: i64, now_unix: i64) -> Result<String, String> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = b64.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = b64.encode(
            json!({"iat": now_unix - 60, "exp": now_unix + 540, "iss": app_id.to_string()})
                .to_string(),
        );
        let signing_input = format!("{header}.{claims}");
        let mut sig = vec![0_u8; self.0.public().modulus_len()];
        self.0
            .sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                signing_input.as_bytes(),
                &mut sig,
            )
            .map_err(|_| "signing the app JWT failed".to_owned())?;
        Ok(format!("{signing_input}.{}", b64.encode(sig)))
    }
}

/// A one-time manifest `state` and its stored hash.
pub fn new_state() -> Result<(Zeroizing<String>, String), CoreError> {
    let mut raw = Zeroizing::new([0_u8; 24]);
    getrandom::fill(raw.as_mut_slice())
        .map_err(|e| CoreError::internal(std::io::Error::other(e.to_string())))?;
    let s = Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_slice()));
    let hash = hash_state(&s);
    Ok((s, hash))
}

/// SHA-256 (hex) of a manifest `state`.
#[must_use]
pub fn hash_state(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s.as_bytes()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A 2048-bit RSA test key (PKCS#1, as GitHub issues them). Test only.
    pub(crate) const TEST_PEM: &str = include_str!("testdata/app-key-pkcs1.txt");

    #[test]
    fn endpoints_normalize() {
        let e = endpoints(None, None).unwrap();
        assert_eq!(e.web_url, GITHUB_WEB);
        assert_eq!(e.api_url, GITHUB_API);
        let e = endpoints(Some("https://ghe.example.com/"), None).unwrap();
        assert_eq!(e.web_url, "https://ghe.example.com");
        assert_eq!(e.api_url, "https://ghe.example.com/api/v3");
        let e = endpoints(
            Some("https://ghe.example.com"),
            Some("https://api.ghe.example.com"),
        )
        .unwrap();
        assert_eq!(e.api_url, "https://api.ghe.example.com");
        for bad in [
            "http://ghe.example.com",
            "https://user:pw@ghe.example.com",
            "https://ghe.example.com/?x=1",
            "ftp://x",
            "not a url",
        ] {
            assert!(endpoints(Some(bad), None).is_err(), "{bad}");
        }
        // Plain HTTP to loopback only in test-auth builds (never release).
        assert_eq!(
            endpoints(None, Some("http://127.0.0.1:9")).is_ok(),
            cfg!(feature = "test-auth")
        );
        assert!(endpoints(None, Some("http://10.0.0.1:9")).is_err());
    }

    #[test]
    fn clone_urls_stay_on_the_web_host() {
        assert!(clone_url_allowed(GITHUB_WEB, "https://github.com/a/b.git"));
        assert!(clone_url_allowed(
            "https://10.1.2.3:8443",
            "https://10.1.2.3:8443/x/a/b.git"
        ));
        assert!(!clone_url_allowed(
            GITHUB_WEB,
            "https://evil.example/a/b.git"
        ));
        assert!(!clone_url_allowed(GITHUB_WEB, "http://github.com/a/b.git"));
        assert!(!clone_url_allowed(
            GITHUB_WEB,
            "https://x:y@github.com/a/b.git"
        ));
        assert!(!clone_url_allowed(
            "https://10.1.2.3:8443",
            "https://10.1.2.3/a.git"
        ));
    }

    #[test]
    fn manifest_shape() {
        let id = Uuid::nil();
        let m = manifest("Kubeify (acme)", "https://panel.example.com/", id, false);
        assert_eq!(m["name"], "Kubeify (acme)");
        assert_eq!(
            m["hook_attributes"]["url"],
            format!("https://panel.example.com/api/v1/github/webhooks/{id}")
        );
        assert_eq!(m["hook_attributes"]["active"], true);
        assert_eq!(
            m["redirect_url"],
            "https://panel.example.com/settings/integrations/github/callback"
        );
        assert_eq!(m["public"], false);
        assert_eq!(m["default_permissions"]["contents"], "read");
        assert_eq!(m["default_permissions"]["metadata"], "read");
        assert_eq!(m["default_permissions"]["pull_requests"], "write");
        assert_eq!(m["default_permissions"]["statuses"], "write");
        assert!(m["default_permissions"].get("administration").is_none());
        assert_eq!(m["default_events"], json!(["push", "pull_request"]));
        let runners = manifest("CI", "https://panel.example.com", id, true);
        assert_eq!(runners["default_permissions"]["actions"], "read");
        assert_eq!(runners["default_permissions"]["administration"], "write");
        assert_eq!(runners["default_events"][2], "workflow_job");
        assert_eq!(
            manifest_post_url(GITHUB_WEB, Some("acme"), "s"),
            "https://github.com/organizations/acme/settings/apps/new?state=s"
        );
        assert_eq!(
            manifest_post_url(GITHUB_WEB, None, "s"),
            "https://github.com/settings/apps/new?state=s"
        );
    }

    #[test]
    fn jwt_is_rs256_and_verifies() {
        let key = AppKey::from_pem(TEST_PEM).unwrap();
        let jwt = key.jwt(42, 1_700_000_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header: Value = serde_json::from_slice(&b64.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "RS256");
        let claims: Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "42");
        assert_eq!(claims["iat"], 1_700_000_000 - 60);
        assert_eq!(claims["exp"], 1_700_000_000 + 540);
        let public = ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            key.public_der(),
        );
        let sig = b64.decode(parts[2]).unwrap();
        public
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .unwrap();
        // A tampered payload does not verify.
        assert!(public.verify(b"x.y", &sig).is_err());
        assert!(
            AppKey::from_pem(
                "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"
            )
            .is_err()
        );
        assert!(AppKey::from_pem("garbage").is_err());
    }

    #[test]
    fn states_are_random_and_hashed() {
        let (a, ha) = new_state().unwrap();
        let (b, _) = new_state().unwrap();
        assert_ne!(*a, *b);
        assert_eq!(ha, hash_state(&a));
        assert_eq!(ha.len(), 64);
    }

    #[test]
    fn credentials_debug_hides_secrets() {
        let c = Credentials {
            pem: Zeroizing::new("PEMDATA".into()),
            webhook_secret: Zeroizing::new("WHSEC".into()),
            client_secret: Zeroizing::new("CSEC".into()),
        };
        let d = format!("{c:?}");
        assert!(!d.contains("PEMDATA") && !d.contains("WHSEC") && !d.contains("CSEC"));
    }
}
