//! Helpers for authentication tests: a cookie-keeping browser client, a
//! software WebAuthn authenticator, an in-process OIDC/GitHub mock and a
//! base32/TOTP helper.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use http::{HeaderMap, Method, StatusCode};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn b64u(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn b64u_decode(s: &str) -> Vec<u8> {
    let s = s.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .unwrap()
}

// ------------------------------------------------------------------ browser

/// A client that keeps cookies like a browser and sends the CSRF header.
#[derive(Clone)]
pub struct Browser {
    pub base: String,
    pub cookies: Arc<Mutex<BTreeMap<String, String>>>,
    pub http: reqwest::Client,
    pub csrf: bool,
    pub bearer: Option<String>,
    pub origin: Option<String>,
}

pub const SESSION_COOKIE: &str = "__Host-kubeify_session";
pub const CSRF_COOKIE: &str = "__Host-kubeify_csrf";
pub const OAUTH_COOKIE: &str = "__Host-kubeify_oauth";

pub struct Reply {
    pub status: StatusCode,
    pub body: Value,
    pub headers: HeaderMap,
}

impl Reply {
    #[track_caller]
    pub fn expect(&self, want: u16) -> Value {
        assert_eq!(
            self.status.as_u16(),
            want,
            "unexpected status; body: {}",
            self.body
        );
        self.body.clone()
    }

    pub fn location(&self) -> String {
        self.headers
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    }
}

impl Browser {
    pub fn new(addr: std::net::SocketAddr) -> Self {
        Self {
            base: format!("http://{addr}"),
            cookies: Arc::default(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            csrf: true,
            bearer: None,
            origin: None,
        }
    }

    /// A fresh browser (no cookies) against the same server.
    pub fn fresh(&self) -> Self {
        let mut b = self.clone();
        b.cookies = Arc::default();
        b.bearer = None;
        b
    }

    pub fn with_bearer(&self, token: &str) -> Self {
        let mut b = self.fresh();
        b.bearer = Some(token.to_owned());
        b
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.cookies.lock().unwrap().get(name).cloned()
    }

    pub fn set_cookie(&self, name: &str, value: &str) {
        self.cookies
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.to_owned());
    }

    pub async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let mut req = self
            .http
            .request(method.clone(), format!("{}{path}", self.base))
            .header("user-agent", "kubeify-auth-tests/1.0");
        let cookie_header = {
            let jar = self.cookies.lock().unwrap();
            jar.iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ")
        };
        if !cookie_header.is_empty() {
            req = req.header(http::header::COOKIE, cookie_header);
        }
        if self.csrf
            && method != Method::GET
            && let Some(csrf) = self.cookie(CSRF_COOKIE)
        {
            req = req.header("x-csrf-token", csrf);
        }
        if let Some(t) = &self.bearer {
            req = req.bearer_auth(t);
        }
        if let Some(o) = &self.origin {
            req = req.header(http::header::ORIGIN, o);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        for v in headers.get_all(http::header::SET_COOKIE) {
            let s = v.to_str().unwrap();
            let (pair, attrs) = s.split_once(';').unwrap_or((s, ""));
            let (name, value) = pair.split_once('=').unwrap();
            let mut jar = self.cookies.lock().unwrap();
            if attrs.contains("Max-Age=0") {
                jar.remove(name);
            } else {
                jar.insert(name.to_owned(), value.to_owned());
            }
        }
        let text = resp.text().await.unwrap();
        let body = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        Reply {
            status,
            body,
            headers,
        }
    }

    pub async fn get(&self, path: &str) -> Reply {
        self.send(Method::GET, path, None).await
    }
    pub async fn post(&self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(body)).await
    }
    pub async fn patch(&self, path: &str, body: Value) -> Reply {
        self.send(Method::PATCH, path, Some(body)).await
    }
    pub async fn put(&self, path: &str, body: Value) -> Reply {
        self.send(Method::PUT, path, Some(body)).await
    }
    pub async fn delete(&self, path: &str, body: Option<Value>) -> Reply {
        self.send(Method::DELETE, path, body).await
    }
}

// -------------------------------------------------------------------- TOTP

pub fn base32_decode(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = A.iter().position(|x| *x == c.to_ascii_uppercase()).unwrap() as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

/// The TOTP code for `offset` steps from now.
pub fn totp_code(secret_b32: &str, offset: i64) -> String {
    let secret = base32_decode(secret_b32);
    let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
    let step = (kubeify_server::auth::totp::step_at(now) as i64 + offset) as u64;
    format!("{:06}", kubeify_server::auth::totp::hotp(&secret, step, 6))
}

// ---------------------------------------------------------------- passkeys

/// A software passkey (ES256, "none" attestation, UV always set).
pub struct SoftPasskey {
    pub key: SigningKey,
    pub cred_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub counter: u32,
    pub origin: String,
    pub rp_id: String,
}

fn cbor(v: &serde_cbor_2::Value) -> Vec<u8> {
    serde_cbor_2::to_vec(v).unwrap()
}

impl SoftPasskey {
    pub fn new(origin: &str, rp_id: &str) -> Self {
        let key = loop {
            let mut b = [0_u8; 32];
            getrandom::fill(&mut b).unwrap();
            if let Ok(k) = SigningKey::from_slice(&b) {
                break k;
            }
        };
        let mut cred_id = vec![0_u8; 16];
        getrandom::fill(&mut cred_id).unwrap();
        Self {
            key,
            cred_id,
            user_handle: Vec::new(),
            counter: 0,
            origin: origin.to_owned(),
            rp_id: rp_id.to_owned(),
        }
    }

    fn rp_hash(&self) -> Vec<u8> {
        Sha256::digest(self.rp_id.as_bytes()).to_vec()
    }

    /// Answers `navigator.credentials.create()` options.
    pub fn register(&mut self, options: &Value) -> Value {
        use serde_cbor_2::Value as C;
        let pk = &options["publicKey"];
        let challenge = b64u(&b64u_decode(pk["challenge"].as_str().unwrap()));
        self.user_handle = b64u_decode(pk["user"]["id"].as_str().unwrap());
        let point = self.key.verifying_key().to_sec1_point(false);
        let mut cose = BTreeMap::new();
        cose.insert(C::Integer(1), C::Integer(2));
        cose.insert(C::Integer(3), C::Integer(-7));
        cose.insert(C::Integer(-1), C::Integer(1));
        cose.insert(C::Integer(-2), C::Bytes(point.x().unwrap().to_vec()));
        cose.insert(C::Integer(-3), C::Bytes(point.y().unwrap().to_vec()));
        let mut auth_data = self.rp_hash();
        auth_data.push(0x45); // UP | UV | AT
        auth_data.extend_from_slice(&0_u32.to_be_bytes());
        auth_data.extend_from_slice(&[0_u8; 16]);
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cbor(&C::Map(cose)));
        let mut att = BTreeMap::new();
        att.insert(C::Text("fmt".into()), C::Text("none".into()));
        att.insert(C::Text("attStmt".into()), C::Map(BTreeMap::new()));
        att.insert(C::Text("authData".into()), C::Bytes(auth_data));
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string();
        json!({
            "id": b64u(&self.cred_id),
            "rawId": b64u(&self.cred_id),
            "type": "public-key",
            "response": {
                "attestationObject": b64u(&cbor(&C::Map(att))),
                "clientDataJSON": b64u(client_data.as_bytes()),
                "transports": ["internal"],
            },
            "extensions": {},
        })
    }

    /// Answers `navigator.credentials.get()` options.
    pub fn assert(&mut self, options: &Value, tamper: bool) -> Value {
        let pk = &options["publicKey"];
        let challenge = b64u(&b64u_decode(pk["challenge"].as_str().unwrap()));
        self.counter += 1;
        let mut auth_data = self.rp_hash();
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        if tamper {
            signed.push(0);
        }
        let sig: Signature = self.key.sign(&signed);
        json!({
            "id": b64u(&self.cred_id),
            "rawId": b64u(&self.cred_id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64u(&auth_data),
                "clientDataJSON": b64u(client_data.as_bytes()),
                "signature": b64u(sig.to_der().as_bytes()),
                "userHandle": b64u(&self.user_handle),
            },
            "extensions": {},
        })
    }
}

// --------------------------------------------------------- provider mock

/// What the mock issues for one authorization code.
#[derive(Debug, Clone)]
pub struct Grant {
    pub claims: Value,
    pub code_challenge: String,
    /// Overrides the nonce in the ID token (tests a mismatch).
    pub nonce_override: Option<String>,
    /// The authorization request's `redirect_uri`: the token request must
    /// repeat it (RFC 6749 §4.1.3).
    pub redirect_uri: Option<String>,
}

#[derive(Clone)]
pub struct MockIdp {
    pub base: String,
    pub client_id: String,
    key: SigningKey,
    pub grants: Arc<Mutex<HashMap<String, Grant>>>,
    pub tokens: Arc<Mutex<HashMap<String, Value>>>,
    /// GitHub-style emails list for the GitHub mock.
    pub github_emails: Arc<Mutex<Value>>,
    /// Held (write) by a test to pause token exchanges mid-flow.
    pub token_gate: Arc<tokio::sync::RwLock<()>>,
    /// Token requests received (before passing the gate).
    pub token_requests: Arc<std::sync::atomic::AtomicUsize>,
    /// The `redirect_uri` of every token request that matched its
    /// authorization request.
    pub token_redirect_uris: Arc<Mutex<Vec<String>>>,
}

impl MockIdp {
    pub async fn start(client_id: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let key = loop {
            let mut b = [0_u8; 32];
            getrandom::fill(&mut b).unwrap();
            if let Ok(k) = SigningKey::from_slice(&b) {
                break k;
            }
        };
        let idp = Self {
            base,
            client_id: client_id.to_owned(),
            key,
            grants: Arc::default(),
            tokens: Arc::default(),
            github_emails: Arc::new(Mutex::new(json!([]))),
            token_gate: Arc::default(),
            token_requests: Arc::default(),
            token_redirect_uris: Arc::default(),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .route("/login/oauth/access_token", post(token))
            .route("/api/v3/user", get(gh_user))
            .route("/api/v3/user/emails", get(gh_emails))
            .with_state(idp.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        idp
    }

    /// Registers an authorization code for the flow started with
    /// `authorize_url`, returning (code, state).
    pub fn authorize(&self, authorize_url: &str, claims: Value) -> (String, String) {
        self.authorize_with(authorize_url, claims, None)
    }

    pub fn authorize_with(
        &self,
        authorize_url: &str,
        mut claims: Value,
        nonce_override: Option<String>,
    ) -> (String, String) {
        let url = url::Url::parse(authorize_url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["code_challenge_method"], "S256", "PKCE S256 required");
        assert_eq!(q["client_id"], self.client_id);
        if let Some(n) = q.get("nonce") {
            claims["nonce"] = json!(n);
        }
        let mut code = [0_u8; 12];
        getrandom::fill(&mut code).unwrap();
        let code = b64u(&code);
        self.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                claims,
                code_challenge: q["code_challenge"].clone(),
                nonce_override,
                redirect_uri: q.get("redirect_uri").cloned(),
            },
        );
        (code, q["state"].clone())
    }

    fn id_token(&self, claims: &Value) -> String {
        let header = json!({"alg": "ES256", "typ": "JWT", "kid": "k1"});
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut payload = claims.clone();
        payload["iss"] = json!(self.base);
        payload["aud"] = json!(self.client_id);
        payload["iat"] = json!(now);
        payload["exp"] = json!(now + 300);
        let signing_input = format!(
            "{}.{}",
            b64u(header.to_string().as_bytes()),
            b64u(payload.to_string().as_bytes())
        );
        let sig: Signature = self.key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", b64u(&sig.to_bytes()))
    }
}

async fn discovery(State(idp): State<MockIdp>) -> Json<Value> {
    let b = &idp.base;
    Json(json!({
        "issuer": b,
        "authorization_endpoint": format!("{b}/authorize"),
        "token_endpoint": format!("{b}/token"),
        "userinfo_endpoint": format!("{b}/userinfo"),
        "jwks_uri": format!("{b}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
    }))
}

async fn jwks(State(idp): State<MockIdp>) -> Json<Value> {
    let p = idp.key.verifying_key().to_sec1_point(false);
    Json(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "k1",
        "x": b64u(p.x().unwrap()), "y": b64u(p.y().unwrap()),
    }]}))
}

async fn token(
    State(idp): State<MockIdp>,
    Form(form): Form<HashMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    idp.token_requests
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    drop(idp.token_gate.read().await);
    let Some(grant) = idp.grants.lock().unwrap().remove(&form["code"]) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        );
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if b64u(&Sha256::digest(verifier.as_bytes())) != grant.code_challenge {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant", "error_description": "PKCE"})),
        );
    }
    if form.get("redirect_uri") != grant.redirect_uri.as_ref() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant", "error_description": "redirect_uri mismatch"})),
        );
    }
    if let Some(r) = &grant.redirect_uri {
        idp.token_redirect_uris.lock().unwrap().push(r.clone());
    }
    let access = format!("at-{}", form["code"]);
    idp.tokens
        .lock()
        .unwrap()
        .insert(access.clone(), grant.claims.clone());
    let mut claims = grant.claims.clone();
    if let Some(n) = grant.nonce_override {
        claims["nonce"] = json!(n);
    }
    // The ID token carries no groups; userinfo adds them (merge test).
    if let Some(obj) = claims.as_object_mut() {
        obj.remove("groups");
    }
    (
        StatusCode::OK,
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": idp.id_token(&claims),
        })),
    )
}

fn bearer(headers: &HeaderMap) -> String {
    headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned()
}

async fn userinfo(State(idp): State<MockIdp>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    match idp.tokens.lock().unwrap().get(&bearer(&headers)) {
        Some(c) => (StatusCode::OK, Json(c.clone())),
        None => (StatusCode::UNAUTHORIZED, Json(json!({}))),
    }
}

async fn gh_user(State(idp): State<MockIdp>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    match idp.tokens.lock().unwrap().get(&bearer(&headers)) {
        Some(c) => (StatusCode::OK, Json(c.clone())),
        None => (StatusCode::UNAUTHORIZED, Json(json!({}))),
    }
}

async fn gh_emails(State(idp): State<MockIdp>) -> Json<Value> {
    Json(idp.github_emails.lock().unwrap().clone())
}

/// Extracts a token with `prefix` from a raw SMTP message (handles
/// quoted-printable soft breaks and base64 bodies).
pub fn token_in_mail(data: &str, prefix: &str) -> Option<String> {
    let find = |text: &str| {
        let start = text.find(prefix)?;
        let token: String = text[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        (token.len() == prefix.len() + 43).then_some(token)
    };
    let unfolded = data
        .replace("=\r\n", "")
        .replace("=\n", "")
        .replace("=3D", "=");
    if let Some(t) = find(&unfolded) {
        return Some(t);
    }
    // base64 parts: decode every long base64 line block.
    let mut block = String::new();
    for line in data.lines() {
        let l = line.trim();
        if !l.is_empty()
            && l.len() >= 20
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        {
            block.push_str(l);
        } else if !block.is_empty() {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&block)
                && let Some(t) = find(&String::from_utf8_lossy(&bytes))
            {
                return Some(t);
            }
            block.clear();
        }
    }
    None
}
