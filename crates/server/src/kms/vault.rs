//! A minimal HashiCorp Vault / OpenBao client for the Transit secrets
//! engine: `encrypt`, `decrypt` and `rewrap` on one key, authenticated with
//! a token (inline or file) or AppRole.
//!
//! - Tokens, secret IDs and key material never appear in errors or logs:
//!   errors carry the operation, the HTTP status and Vault's own `errors`
//!   strings (which never echo request bodies).
//! - Network errors, timeouts, `429` and `5xx` (a sealed or standby Vault)
//!   are retried with backoff; other `4xx` fail at once.
//! - Token files and AppRole secret-ID files are re-read on every use, so a
//!   Vault agent may rotate them.

use std::time::Duration;

use base64::Engine as _;
use kubeify_core::{SecretBytes, SecretString};
use reqwest::StatusCode;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::config::{VaultAuth, VaultTransitConfig};

/// Vault/OpenBao failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KmsError {
    /// The client could not be built (CA bundle).
    #[error("Vault client: {0}")]
    Client(String),
    /// A credential file is missing or empty.
    #[error("Vault credentials: {0}")]
    Credentials(String),
    /// No answer (after the retries).
    #[error("Vault/OpenBao at {address} is unreachable ({operation}): {detail}")]
    Unreachable {
        /// Vault address.
        address: String,
        /// What was attempted.
        operation: &'static str,
        /// Transport error.
        detail: String,
    },
    /// `401`/`403`: a wrong, expired or under-privileged token.
    #[error(
        "Vault/OpenBao denied {operation} ({status}). Check the token or AppRole \
         credentials and that their policy grants `update` on {path}. Details: {detail}"
    )]
    Denied {
        /// What was attempted.
        operation: &'static str,
        /// HTTP status.
        status: u16,
        /// Vault's errors.
        detail: String,
        /// The API path the policy must allow.
        path: String,
    },
    /// Any other error answer.
    #[error("Vault/OpenBao {operation} failed ({status}): {detail}")]
    Failed {
        /// What was attempted.
        operation: &'static str,
        /// HTTP status.
        status: u16,
        /// Vault's errors.
        detail: String,
    },
    /// A success answer without the expected fields.
    #[error("Vault/OpenBao answered {operation} with an unexpected response")]
    Protocol {
        /// What was attempted.
        operation: &'static str,
    },
}

/// A Transit client for one key.
pub struct TransitClient {
    http: reqwest::Client,
    cfg: VaultTransitConfig,
}

impl std::fmt::Debug for TransitClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransitClient")
            .field("address", &self.cfg.address)
            .field("key", &self.cfg.kms_key())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Errors {
    #[serde(default)]
    errors: Vec<String>,
}

#[derive(Deserialize)]
struct CiphertextData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct PlaintextData {
    plaintext: String,
}

#[derive(Deserialize)]
struct DataEnvelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct LoginAuth {
    client_token: String,
}

#[derive(Deserialize)]
struct LoginEnvelope {
    auth: LoginAuth,
}

/// The key version of a Transit ciphertext (`vault:v3:…` → 3).
#[must_use]
pub fn ciphertext_version(ciphertext: &str) -> Option<u32> {
    let mut parts = ciphertext.splitn(3, ':');
    let (prefix, version) = (parts.next()?, parts.next()?);
    parts.next()?;
    if prefix != "vault" {
        return None;
    }
    version.strip_prefix('v')?.parse().ok()
}

impl TransitClient {
    /// A client for `cfg` (reads the CA bundle, if any).
    pub fn new(cfg: &VaultTransitConfig) -> Result<Self, KmsError> {
        // Both ring and aws-lc-rs are in the dependency graph.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(cfg.timeout)
            .connect_timeout(cfg.timeout.min(Duration::from_secs(10)))
            .user_agent(concat!("Kubeify/", env!("CARGO_PKG_VERSION")));
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path).map_err(|e| {
                KmsError::Client(format!(
                    "cannot read secrets.vault_transit.ca_file {}: {e}",
                    path.display()
                ))
            })?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .ok()
                .filter(|c| !c.is_empty())
                .ok_or_else(|| {
                    KmsError::Client(format!(
                        "secrets.vault_transit.ca_file {} is not a PEM bundle of certificates",
                        path.display()
                    ))
                })?;
            b = b.tls_certs_merge(certs);
        }
        let http = b
            .build()
            .map_err(|e| KmsError::Client(format!("HTTP client: {e}")))?;
        Ok(Self {
            http,
            cfg: cfg.clone(),
        })
    }

    /// `<mount>/<key>`.
    #[must_use]
    pub fn kms_key(&self) -> String {
        self.cfg.kms_key()
    }

    fn read_secret_file(path: &std::path::Path, what: &str) -> Result<SecretString, KmsError> {
        let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            KmsError::Credentials(format!(
                "cannot read the {what} file {}: {e}",
                path.display()
            ))
        })?);
        let t = text.trim();
        if t.is_empty() {
            return Err(KmsError::Credentials(format!(
                "the {what} file {} is empty",
                path.display()
            )));
        }
        Ok(SecretString::new(t.to_owned()))
    }

    /// A token for one operation.
    async fn token(&self) -> Result<SecretString, KmsError> {
        match &self.cfg.auth {
            VaultAuth::Token(t) => Ok(t.clone()),
            VaultAuth::TokenFile(p) => Self::read_secret_file(p, "Vault token"),
            VaultAuth::AppRole {
                mount,
                role_id,
                secret_id_file,
            } => {
                let secret_id = Self::read_secret_file(secret_id_file, "AppRole secret ID")?;
                let body = Zeroizing::new(
                    serde_json::json!({
                        "role_id": role_id.expose(),
                        "secret_id": secret_id.expose(),
                    })
                    .to_string(),
                );
                let path = format!("auth/{mount}/login");
                let bytes = self.post("AppRole login", &path, None, &body).await?;
                let env: LoginEnvelope =
                    serde_json::from_slice(&bytes).map_err(|_| KmsError::Protocol {
                        operation: "AppRole login",
                    })?;
                Ok(SecretString::new(env.auth.client_token))
            }
        }
    }

    /// Wraps `plaintext`: a `vault:v<N>:…` ciphertext.
    pub async fn encrypt(&self, plaintext: &[u8]) -> Result<String, KmsError> {
        let token = self.token().await?;
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(plaintext));
        let body = Zeroizing::new(serde_json::json!({ "plaintext": b64.as_str() }).to_string());
        let path = format!("{}/encrypt/{}", self.cfg.mount, self.cfg.key);
        let bytes = self.post("encrypt", &path, Some(&token), &body).await?;
        let env: DataEnvelope<CiphertextData> =
            serde_json::from_slice(&bytes).map_err(|_| KmsError::Protocol {
                operation: "encrypt",
            })?;
        Ok(env.data.ciphertext)
    }

    /// Unwraps a ciphertext.
    pub async fn decrypt(&self, ciphertext: &str) -> Result<SecretBytes, KmsError> {
        let token = self.token().await?;
        let body = serde_json::json!({ "ciphertext": ciphertext }).to_string();
        let path = format!("{}/decrypt/{}", self.cfg.mount, self.cfg.key);
        let bytes = Zeroizing::new(
            self.post("decrypt", &path, Some(&token), &body)
                .await?
                .to_vec(),
        );
        let env: DataEnvelope<PlaintextData> =
            serde_json::from_slice(&bytes).map_err(|_| KmsError::Protocol {
                operation: "decrypt",
            })?;
        let b64 = Zeroizing::new(env.data.plaintext);
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.as_str())
            .map_err(|_| KmsError::Protocol {
                operation: "decrypt",
            })?;
        Ok(SecretBytes::new(raw))
    }

    /// Re-wraps a ciphertext with the key's latest version (the plaintext
    /// never leaves Vault).
    pub async fn rewrap(&self, ciphertext: &str) -> Result<String, KmsError> {
        let token = self.token().await?;
        let body = serde_json::json!({ "ciphertext": ciphertext }).to_string();
        let path = format!("{}/rewrap/{}", self.cfg.mount, self.cfg.key);
        let bytes = self.post("rewrap", &path, Some(&token), &body).await?;
        let env: DataEnvelope<CiphertextData> =
            serde_json::from_slice(&bytes).map_err(|_| KmsError::Protocol {
                operation: "rewrap",
            })?;
        Ok(env.data.ciphertext)
    }

    /// `POST /v1/<path>` with retries; the body of a success answer.
    async fn post(
        &self,
        operation: &'static str,
        path: &str,
        token: Option<&SecretString>,
        body: &str,
    ) -> Result<bytes::Bytes, KmsError> {
        let url = format!("{}/v1/{path}", self.cfg.address);
        let attempts = self.cfg.retries.saturating_add(1);
        let mut last: Option<KmsError> = None;
        for attempt in 0..attempts {
            if attempt > 0 {
                let ms = 200_u64.saturating_mul(1 << attempt.min(4)).min(3_000);
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            let mut req = self
                .http
                .post(&url)
                .header("X-Vault-Request", "true")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_owned());
            if let Some(t) = token {
                let mut v = reqwest::header::HeaderValue::from_str(t.expose()).map_err(|_| {
                    KmsError::Credentials("the Vault token is not a valid header value".into())
                })?;
                v.set_sensitive(true);
                req = req.header("X-Vault-Token", v);
            }
            if let Some(ns) = &self.cfg.namespace {
                req = req.header("X-Vault-Namespace", ns.as_str());
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let detail = e.without_url().to_string();
                    tracing::debug!(operation, attempt, "Vault request failed: {detail}");
                    last = Some(KmsError::Unreachable {
                        address: self.cfg.address.clone(),
                        operation,
                        detail,
                    });
                    continue;
                }
            };
            let status = resp.status();
            let bytes = match resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    last = Some(KmsError::Unreachable {
                        address: self.cfg.address.clone(),
                        operation,
                        detail: e.without_url().to_string(),
                    });
                    continue;
                }
            };
            if status.is_success() {
                return Ok(bytes);
            }
            let detail = error_detail(&bytes);
            let err = if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                KmsError::Denied {
                    operation,
                    status: status.as_u16(),
                    detail,
                    path: path.to_owned(),
                }
            } else {
                KmsError::Failed {
                    operation,
                    status: status.as_u16(),
                    detail,
                }
            };
            if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                tracing::debug!(
                    operation,
                    attempt,
                    status = status.as_u16(),
                    "Vault request failed"
                );
                last = Some(err);
                continue;
            }
            return Err(err);
        }
        Err(last.unwrap_or(KmsError::Protocol { operation }))
    }
}

/// Vault's `errors` strings, bounded.
fn error_detail(body: &[u8]) -> String {
    let joined = serde_json::from_slice::<Errors>(body)
        .map(|e| e.errors.join("; "))
        .unwrap_or_default();
    let joined = joined.trim();
    if joined.is_empty() {
        return "no error message".to_owned();
    }
    let mut s: String = joined.chars().take(300).collect();
    if joined.chars().count() > 300 {
        s.push('…');
    }
    s
}

#[cfg(test)]
pub(crate) mod mock {
    //! An in-memory Transit server for tests: `encrypt`/`decrypt`/`rewrap`
    //! with versioned keys, token and AppRole auth, namespace checks, and
    //! injected transient failures.

    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use base64::Engine as _;
    use serde_json::{Value, json};

    /// Mutable state of the mock.
    #[derive(Default)]
    pub(crate) struct Inner {
        /// Accepted tokens.
        pub tokens: Vec<String>,
        /// AppRole (role_id, secret_id) → token issued.
        pub approles: Vec<(String, String)>,
        /// Required namespace header.
        pub namespace: Option<String>,
        /// Key name → versions (XOR pads, for the test only).
        pub keys: HashMap<String, Vec<[u8; 32]>>,
        /// Answer this many requests with 503 first.
        pub fail_next: u32,
        /// Requests seen.
        pub requests: u32,
    }

    pub(crate) type Shared = Arc<Mutex<Inner>>;

    fn err(status: StatusCode, msg: &str) -> Response {
        (status, Json(json!({"errors": [msg]}))).into_response()
    }

    fn pad(version: &[u8; 32], data: &[u8]) -> Vec<u8> {
        data.iter()
            .enumerate()
            .map(|(i, b)| b ^ version[i % 32])
            .collect()
    }

    fn check(st: &Shared, headers: &HeaderMap) -> Result<(), Response> {
        let mut s = st.lock().unwrap();
        s.requests += 1;
        if s.fail_next > 0 {
            s.fail_next -= 1;
            return Err(err(StatusCode::SERVICE_UNAVAILABLE, "Vault is sealed"));
        }
        if let Some(ns) = &s.namespace
            && headers
                .get("x-vault-namespace")
                .and_then(|v| v.to_str().ok())
                != Some(ns.as_str())
        {
            return Err(err(StatusCode::FORBIDDEN, "permission denied"));
        }
        let token = headers
            .get("x-vault-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !s.tokens.iter().any(|t| t == token) {
            return Err(err(StatusCode::FORBIDDEN, "permission denied"));
        }
        Ok(())
    }

    async fn transit(
        State(st): State<Shared>,
        Path((op, key)): Path<(String, String)>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> Response {
        if let Err(r) = check(&st, &headers) {
            return r;
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut s = st.lock().unwrap();
        let Some(versions) = s.keys.get_mut(&key) else {
            return err(StatusCode::BAD_REQUEST, "encryption key not found");
        };
        let decode = |ct: &str, versions: &[[u8; 32]]| -> Option<Vec<u8>> {
            let mut p = ct.splitn(3, ':');
            if p.next()? != "vault" {
                return None;
            }
            let v: usize = p.next()?.strip_prefix('v')?.parse().ok()?;
            let raw = b64.decode(p.next()?).ok()?;
            Some(pad(versions.get(v.checked_sub(1)?)?, &raw))
        };
        let latest = versions.len();
        match op.as_str() {
            "encrypt" => {
                let Some(pt) = body["plaintext"].as_str().and_then(|p| b64.decode(p).ok()) else {
                    return err(StatusCode::BAD_REQUEST, "invalid plaintext");
                };
                let ct = b64.encode(pad(&versions[latest - 1], &pt));
                Json(json!({"data": {"ciphertext": format!("vault:v{latest}:{ct}")}}))
                    .into_response()
            }
            "decrypt" => match body["ciphertext"]
                .as_str()
                .and_then(|c| decode(c, versions))
            {
                Some(pt) => Json(json!({"data": {"plaintext": b64.encode(pt)}})).into_response(),
                None => err(StatusCode::BAD_REQUEST, "invalid ciphertext"),
            },
            "rewrap" => match body["ciphertext"]
                .as_str()
                .and_then(|c| decode(c, versions))
            {
                Some(pt) => {
                    let ct = b64.encode(pad(&versions[latest - 1], &pt));
                    Json(json!({"data": {"ciphertext": format!("vault:v{latest}:{ct}")}}))
                        .into_response()
                }
                None => err(StatusCode::BAD_REQUEST, "invalid ciphertext"),
            },
            _ => err(StatusCode::NOT_FOUND, "unsupported path"),
        }
    }

    async fn login(State(st): State<Shared>, Json(body): Json<Value>) -> Response {
        let mut s = st.lock().unwrap();
        s.requests += 1;
        let role = body["role_id"].as_str().unwrap_or("").to_owned();
        let secret = body["secret_id"].as_str().unwrap_or("").to_owned();
        if !s.approles.contains(&(role.clone(), secret)) {
            return err(StatusCode::BAD_REQUEST, "invalid role or secret ID");
        }
        let token = format!("s.approle-{role}");
        s.tokens.push(token.clone());
        Json(json!({"auth": {"client_token": token}})).into_response()
    }

    /// Starts the mock; returns its address and state.
    pub(crate) async fn start(inner: Inner) -> (SocketAddr, Shared) {
        let st: Shared = Arc::new(Mutex::new(inner));
        let app = axum::Router::new()
            .route("/v1/transit/{op}/{key}", post(transit))
            .route("/v1/auth/approle/login", post(login))
            .with_state(st.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, st)
    }

    /// Adds a key version.
    pub(crate) fn rotate(st: &Shared, key: &str) {
        let mut v = [0_u8; 32];
        getrandom::fill(&mut v).unwrap();
        st.lock()
            .unwrap()
            .keys
            .entry(key.to_owned())
            .or_default()
            .push(v);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::mock::{self, Inner};
    use super::*;

    fn cfg(addr: std::net::SocketAddr, auth: VaultAuth) -> VaultTransitConfig {
        VaultTransitConfig {
            address: format!("http://{addr}"),
            mount: "transit".into(),
            key: "kubeify".into(),
            namespace: None,
            auth,
            ca_file: None,
            timeout: Duration::from_secs(5),
            retries: 2,
        }
    }

    fn token(t: &str) -> VaultAuth {
        VaultAuth::Token(SecretString::new(t.to_owned()))
    }

    async fn server() -> (std::net::SocketAddr, mock::Shared) {
        let (addr, st) = mock::start(Inner {
            tokens: vec!["s.good".into()],
            ..Inner::default()
        })
        .await;
        mock::rotate(&st, "kubeify");
        (addr, st)
    }

    #[test]
    fn ciphertext_versions() {
        assert_eq!(ciphertext_version("vault:v1:abc"), Some(1));
        assert_eq!(ciphertext_version("vault:v12:a:b"), Some(12));
        assert_eq!(ciphertext_version("vault:x1:abc"), None);
        assert_eq!(ciphertext_version("other:v1:abc"), None);
        assert_eq!(ciphertext_version("vault:v1"), None);
    }

    #[tokio::test]
    async fn encrypt_decrypt_rewrap_roundtrip() {
        let (addr, st) = server().await;
        let c = TransitClient::new(&cfg(addr, token("s.good"))).unwrap();
        let ct = c.encrypt(&[7_u8; 32]).await.unwrap();
        assert_eq!(ciphertext_version(&ct), Some(1));
        assert_eq!(c.decrypt(&ct).await.unwrap().expose(), &[7_u8; 32]);
        mock::rotate(&st, "kubeify");
        let ct2 = c.rewrap(&ct).await.unwrap();
        assert_eq!(ciphertext_version(&ct2), Some(2));
        assert_eq!(c.decrypt(&ct2).await.unwrap().expose(), &[7_u8; 32]);
    }

    #[tokio::test]
    async fn wrong_token_is_denied_without_retries_or_leaks() {
        let (addr, st) = server().await;
        let c = TransitClient::new(&cfg(addr, token("s.wrong-secret-token"))).unwrap();
        let e = c.encrypt(&[1_u8; 32]).await.unwrap_err();
        let msg = e.to_string();
        assert!(matches!(e, KmsError::Denied { status: 403, .. }), "{msg}");
        assert!(msg.contains("transit/encrypt/kubeify"), "{msg}");
        assert!(!msg.contains("s.wrong-secret-token"), "{msg}");
        assert!(!format!("{c:?}").contains("s.wrong"));
        assert_eq!(st.lock().unwrap().requests, 1, "4xx is not retried");
    }

    #[tokio::test]
    async fn transient_failures_are_retried() {
        let (addr, st) = server().await;
        st.lock().unwrap().fail_next = 2;
        let c = TransitClient::new(&cfg(addr, token("s.good"))).unwrap();
        let ct = c.encrypt(&[2_u8; 32]).await.unwrap();
        assert!(ct.starts_with("vault:v1:"));
        st.lock().unwrap().fail_next = 10;
        let e = c.decrypt(&ct).await.unwrap_err();
        assert!(
            matches!(e, KmsError::Failed { status: 503, .. }),
            "{e}: gives up after the retries"
        );
        assert!(e.to_string().contains("sealed"));
    }

    #[tokio::test]
    async fn unreachable_vault_fails_clearly() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut c = cfg(port, token("s.good"));
        c.retries = 1;
        c.timeout = Duration::from_secs(2);
        let e = TransitClient::new(&c)
            .unwrap()
            .decrypt("vault:v1:AAAA")
            .await
            .unwrap_err();
        assert!(matches!(e, KmsError::Unreachable { .. }), "{e}");
        assert!(e.to_string().contains("unreachable"));
    }

    #[tokio::test]
    async fn token_file_approle_and_namespace() {
        let (addr, st) = server().await;
        st.lock().unwrap().namespace = Some("team-a".into());
        st.lock()
            .unwrap()
            .approles
            .push(("role-1".into(), "secret-1".into()));
        let dir = tempfile::tempdir().unwrap();
        let tf = dir.path().join("token");
        std::fs::write(&tf, "s.good\n").unwrap();
        let mut c = cfg(addr, VaultAuth::TokenFile(tf.clone()));
        // Missing namespace header → denied.
        let e = TransitClient::new(&c)
            .unwrap()
            .encrypt(&[3_u8; 32])
            .await
            .unwrap_err();
        assert!(matches!(e, KmsError::Denied { .. }), "{e}");
        c.namespace = Some("team-a".into());
        let ct = TransitClient::new(&c)
            .unwrap()
            .encrypt(&[3_u8; 32])
            .await
            .unwrap();
        // AppRole.
        let sf = dir.path().join("secret-id");
        std::fs::write(&sf, "secret-1").unwrap();
        c.auth = VaultAuth::AppRole {
            mount: "approle".into(),
            role_id: SecretString::new("role-1"),
            secret_id_file: sf.clone(),
        };
        let client = TransitClient::new(&c).unwrap();
        assert_eq!(client.decrypt(&ct).await.unwrap().expose(), &[3_u8; 32]);
        std::fs::write(&sf, "wrong-secret").unwrap();
        let e = client.decrypt(&ct).await.unwrap_err();
        assert!(matches!(e, KmsError::Failed { status: 400, .. }), "{e}");
        assert!(!e.to_string().contains("wrong-secret"));
        // Empty token file.
        std::fs::write(&tf, "\n").unwrap();
        c.auth = VaultAuth::TokenFile(tf);
        let e = TransitClient::new(&c)
            .unwrap()
            .decrypt(&ct)
            .await
            .unwrap_err();
        assert!(matches!(e, KmsError::Credentials(_)), "{e}");
    }

    #[test]
    fn bad_ca_bundle_is_a_client_error() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, "not a certificate").unwrap();
        let mut c = cfg("127.0.0.1:1".parse().unwrap(), token("t"));
        c.ca_file = Some(ca);
        assert!(matches!(
            TransitClient::new(&c).unwrap_err(),
            KmsError::Client(_)
        ));
    }
}
