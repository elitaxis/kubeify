//! `PushImageIndex` (decision n86): one OCI image index over the
//! per-platform images a multi-arch build pushed, each from its own build
//! server.
//!
//! ```text
//!  sources (repo@sha256:…, one per native group)
//!    GET manifest  index → its platform entries (attestations dropped)
//!                  image → one entry, platform from its config blob
//!  check           digests match the bodies; no platform twice
//!  PUT manifest    repo:<tag>  (application/vnd.oci.image.index.v1+json,
//!                  or a Docker manifest list when every entry is Docker v2)
//! ```
//!
//! The registry is the build's: the managed one (bearer token from the
//! control plane, its CA) or an external one (username/password, Basic or
//! the token flow its `WWW-Authenticate` names). External registries and
//! token realms pass the builds' SSRF guard; credentials never reach a
//! redirect or a log line.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use kubeify_core::validate::ImageRef;
use kubeify_proto::agent::v1 as pb;
use serde_json::{Value, json};
use sha2::Digest as _;
use tokio_util::sync::CancellationToken;

use super::{Report, RuntimeError};

/// OCI image index.
pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
/// OCI image manifest.
pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// Docker manifest list.
pub const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
/// Docker image manifest.
pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

/// Most sources one index lists.
const MAX_SOURCES: usize = 16;
/// Largest manifest or config read (bytes).
const MAX_DOCUMENT: u64 = 4 * 1024 * 1024;
/// Longest one registry request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

fn accept() -> String {
    [OCI_INDEX, DOCKER_LIST, OCI_MANIFEST, DOCKER_MANIFEST].join(", ")
}

/// How requests authenticate.
#[derive(Clone)]
enum Auth {
    /// The managed registry's token, or one an external realm issued.
    Bearer(String),
    /// Username and password (sent only after a `Basic` challenge).
    Basic(String),
    /// Nothing.
    None,
}

/// A small registry v2 client for one registry.
#[allow(missing_debug_implementations)]
pub struct Client {
    agent: ureq::Agent,
    base: String,
    registry: pb::BuildRegistry,
    /// External registry: hosts are guarded and token realms followed.
    external: bool,
    internal: Vec<String>,
    allowed: Vec<String>,
    /// Per repository: what the last challenge asked for.
    auth: std::sync::Mutex<std::collections::BTreeMap<String, Auth>>,
}

/// `host:port` → the address to connect to instead.
pub type ConnectOverrides = std::collections::BTreeMap<String, std::net::SocketAddr>;

/// Resolves overridden authorities to their address, others as usual.
#[derive(Debug)]
struct OverrideResolver(ConnectOverrides);

impl ureq::unversioned::resolver::Resolver for OverrideResolver {
    fn resolve(
        &self,
        uri: &http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let key = uri
            .authority()
            .map(|a| a.as_str().to_owned())
            .unwrap_or_default();
        if let Some(addr) = self.0.get(&key) {
            let mut out = self.empty();
            out.push(*addr);
            return Ok(out);
        }
        ureq::unversioned::resolver::DefaultResolver::default().resolve(uri, config, timeout)
    }
}

/// Test builds only (`hostmaint-sim`): `<state dir>/test-connect.json`
/// (`{"host:port": "ip:port"}`) lets an agent reach a registry that only a
/// published port makes reachable from where the test runs (a registry
/// inside Docker-in-Docker on Docker Desktop). Empty in release builds.
#[must_use]
pub fn test_connect_overrides(state_dir: &std::path::Path) -> ConnectOverrides {
    #[cfg(feature = "hostmaint-sim")]
    if let Ok(text) = std::fs::read_to_string(state_dir.join("test-connect.json")) {
        return serde_json::from_str(&text).unwrap_or_default();
    }
    let _ = state_dir;
    ConnectOverrides::new()
}

/// One HTTP answer.
struct Answer {
    status: u16,
    content_type: String,
    digest: String,
    location: String,
    challenge: String,
    body: Vec<u8>,
}

fn unreachable_error(what: &str, e: &ureq::Error) -> RuntimeError {
    RuntimeError::new(
        "registry_unreachable",
        format!(
            "Kubeify couldn’t reach the image registry ({what}). Details: {}",
            kubeify_core::validate::net::short_summary(&e.to_string(), 200)
        ),
    )
}

/// Parses a `WWW-Authenticate` challenge: the scheme and its parameters.
fn parse_challenge(h: &str) -> (String, Vec<(String, String)>) {
    let h = h.trim();
    let (scheme, rest) = h.split_once(' ').unwrap_or((h, ""));
    let mut params = Vec::new();
    let mut rest = rest.trim();
    while !rest.is_empty() {
        let Some((k, tail)) = rest.split_once('=') else {
            break;
        };
        let tail = tail.trim_start();
        let (v, after) = if let Some(t) = tail.strip_prefix('"') {
            match t.find('"') {
                Some(i) => (&t[..i], &t[i + 1..]),
                None => (t, ""),
            }
        } else {
            match tail.find(',') {
                Some(i) => (&tail[..i], &tail[i..]),
                None => (tail, ""),
            }
        };
        params.push((k.trim().to_ascii_lowercase(), v.to_owned()));
        rest = after.trim_start_matches([',', ' ']).trim();
    }
    (scheme.to_ascii_lowercase(), params)
}

fn sha256(body: &[u8]) -> String {
    let d = sha2::Sha256::digest(body);
    format!(
        "sha256:{}",
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

impl Client {
    /// A client for `registry` (`internal`/`allowed`: the SSRF guard of
    /// builds, applied to external registries).
    ///
    /// # Errors
    /// An unusable CA bundle.
    pub fn new(
        registry: &pb::BuildRegistry,
        internal: &[String],
        allowed: &[String],
    ) -> Result<Self, RuntimeError> {
        Self::with_connect_overrides(registry, internal, allowed, ConnectOverrides::new())
    }

    /// [`Client::new`] that connects to other addresses for some
    /// `host:port` authorities (TLS still verifies the named host). Tests
    /// only: see [`test_connect_overrides`].
    ///
    /// # Errors
    /// An unusable CA bundle.
    pub fn with_connect_overrides(
        registry: &pb::BuildRegistry,
        internal: &[String],
        allowed: &[String],
        overrides: ConnectOverrides,
    ) -> Result<Self, RuntimeError> {
        let mut tls = ureq::tls::TlsConfig::builder();
        if !registry.ca_pem.is_empty() {
            let certs: Vec<ureq::tls::Certificate<'static>> =
                ureq::tls::parse_pem(&registry.ca_pem)
                    .filter_map(|i| match i {
                        Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                        _ => None,
                    })
                    .collect();
            if certs.is_empty() {
                return Err(RuntimeError::new(
                    "invalid_command",
                    "The image registry’s certificate file contains no certificates. Check the file.",
                ));
            }
            tls = tls.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)));
        }
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            .user_agent(format!("kubeify-agent/{}", crate::VERSION))
            .http_status_as_error(false)
            // Redirects are followed by hand (guarded, without credentials).
            .max_redirects(0)
            .tls_config(tls.build())
            .build();
        let agent = if overrides.is_empty() {
            ureq::Agent::new_with_config(config)
        } else {
            ureq::Agent::with_parts(
                config,
                ureq::unversioned::transport::DefaultConnector::new(),
                OverrideResolver(overrides),
            )
        };
        Ok(Self {
            agent,
            base: format!("https://{}", registry.address),
            registry: registry.clone(),
            external: registry.ca_pem.is_empty(),
            internal: internal.to_vec(),
            allowed: allowed.to_vec(),
            auth: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        })
    }

    fn auth_for(&self, repo: &str) -> Auth {
        if !self.registry.token.is_empty() {
            return Auth::Bearer(self.registry.token.clone());
        }
        self.auth
            .lock()
            .ok()
            .and_then(|m| m.get(repo).cloned())
            .unwrap_or(Auth::None)
    }

    async fn guard(&self, what: &str, host: &str, port: u16) -> Result<(), RuntimeError> {
        if !self.external {
            return Ok(());
        }
        super::build::check_host(what, host, port, &self.internal, &self.allowed).await
    }

    /// One request, in a blocking task.
    async fn send(
        &self,
        method: &'static str,
        url: String,
        auth: Auth,
        accept_header: Option<String>,
        body: Option<(String, Vec<u8>)>,
    ) -> Result<Answer, RuntimeError> {
        let agent = self.agent.clone();
        let what = format!("{method} {}", url.split('?').next().unwrap_or_default());
        let what2 = what.clone();
        tokio::task::spawn_blocking(move || -> Result<Answer, RuntimeError> {
            let authorization = match &auth {
                Auth::Bearer(t) => Some(format!("Bearer {t}")),
                Auth::Basic(b) => Some(format!("Basic {b}")),
                Auth::None => None,
            };
            let resp = match method {
                "PUT" | "POST" => {
                    let mut r = if method == "PUT" {
                        agent.put(&url)
                    } else {
                        agent.post(&url)
                    };
                    if let Some(a) = &authorization {
                        r = r.header("Authorization", a);
                    }
                    let (ct, data) = body.unwrap_or_default();
                    if !ct.is_empty() {
                        r = r.header("Content-Type", &ct);
                    }
                    r.send(&data[..])
                }
                _ => {
                    let mut r = if method == "HEAD" {
                        agent.head(&url)
                    } else {
                        agent.get(&url)
                    };
                    if let Some(a) = &authorization {
                        r = r.header("Authorization", a);
                    }
                    if let Some(a) = &accept_header {
                        r = r.header("Accept", a);
                    }
                    r.call()
                }
            }
            .map_err(|e| unreachable_error(&what, &e))?;
            let h = |n: &str| {
                resp.headers()
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };
            let status = resp.status().as_u16();
            let content_type = h("content-type");
            let digest = h("docker-content-digest");
            let location = h("location");
            let challenge = h("www-authenticate");
            let mut resp = resp;
            let body = if method == "HEAD" {
                Vec::new()
            } else {
                resp.body_mut()
                    .with_config()
                    .limit(MAX_DOCUMENT)
                    .read_to_vec()
                    .map_err(|e| unreachable_error(&what, &e))?
            };
            Ok(Answer {
                status,
                content_type,
                digest,
                location,
                challenge,
                body,
            })
        })
        .await
        .map_err(|e| RuntimeError::new("push_failed", format!("{what2}: {e}")))?
    }

    /// Answers a `401` challenge for `repo` (external registries with a
    /// username): Basic, or a token from the realm. Returns whether a retry
    /// may succeed.
    async fn answer_challenge(&self, repo: &str, challenge: &str) -> Result<bool, RuntimeError> {
        use base64::Engine as _;
        if !self.registry.token.is_empty() || self.registry.username.is_empty() {
            return Ok(false);
        }
        let basic = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            self.registry.username, self.registry.password
        ));
        let (scheme, params) = parse_challenge(challenge);
        let auth = match scheme.as_str() {
            "basic" => Auth::Basic(basic),
            "bearer" => {
                let get = |k: &str| {
                    params
                        .iter()
                        .find(|(n, _)| n == k)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                let realm = get("realm");
                let Some(rest) = realm.strip_prefix("https://") else {
                    return Err(RuntimeError::new(
                        "push_failed",
                        "Kubeify won’t send sign-in details over an unencrypted connection. Set up HTTPS for the image registry’s token service.",
                    ));
                };
                let host_port = rest.split(['/', '?']).next().unwrap_or_default();
                let (host, port) = super::build::registry_host(host_port);
                self.guard("registry token service", &host, port).await?;
                let mut url = format!(
                    "{realm}{}scope={}",
                    if realm.contains('?') { "&" } else { "?" },
                    urlencode(&format!("repository:{repo}:pull,push"))
                );
                let service = get("service");
                if !service.is_empty() {
                    url.push_str(&format!("&service={}", urlencode(&service)));
                }
                let a = self
                    .send("GET", url, Auth::Basic(basic), None, None)
                    .await?;
                if a.status == 401 || a.status == 403 {
                    return Err(refused(a.status));
                }
                if a.status != 200 {
                    return Err(RuntimeError::new(
                        "push_failed",
                        format!(
                            "Kubeify couldn’t get access to the image registry. The token service returned {}.",
                            a.status
                        ),
                    ));
                }
                let v: Value = serde_json::from_slice(&a.body).unwrap_or_default();
                let token = v["token"]
                    .as_str()
                    .or_else(|| v["access_token"].as_str())
                    .unwrap_or_default();
                if token.is_empty() {
                    return Err(RuntimeError::new(
                        "push_failed",
                        "The image registry’s sign-in service didn’t return an access token.",
                    ));
                }
                Auth::Bearer(token.to_owned())
            }
            _ => return Ok(false),
        };
        if let Ok(mut m) = self.auth.lock() {
            m.insert(repo.to_owned(), auth);
        }
        Ok(true)
    }

    /// A request to `repo`, answering one authentication challenge.
    async fn request(
        &self,
        method: &'static str,
        repo: &str,
        path: &str,
        accept_header: Option<String>,
        body: Option<(String, Vec<u8>)>,
    ) -> Result<Answer, RuntimeError> {
        let url = if path.starts_with("https://") {
            path.to_owned()
        } else {
            format!("{}/v2/{repo}/{path}", self.base)
        };
        let a = self
            .send(
                method,
                url.clone(),
                self.auth_for(repo),
                accept_header.clone(),
                body.clone(),
            )
            .await?;
        if a.status == 401 && self.answer_challenge(repo, &a.challenge).await? {
            return self
                .send(method, url, self.auth_for(repo), accept_header, body)
                .await;
        }
        Ok(a)
    }

    /// Reads a manifest by digest or tag: its media type and body (checked
    /// against the digest when one is asked for).
    ///
    /// # Errors
    /// Unreachable, refused, missing or not matching its digest.
    pub async fn manifest(
        &self,
        repo: &str,
        reference: &str,
    ) -> Result<(String, Vec<u8>), RuntimeError> {
        let a = self
            .request(
                "GET",
                repo,
                &format!("manifests/{reference}"),
                Some(accept()),
                None,
            )
            .await?;
        match a.status {
            200 => {}
            401 | 403 => return Err(refused(a.status)),
            404 => {
                return Err(RuntimeError::new(
                    "push_failed",
                    format!(
                        "The image registry has no image at {repo}@{reference}. Check whether it was removed."
                    ),
                ));
            }
            s => {
                return Err(RuntimeError::new(
                    "push_failed",
                    format!(
                        "Kubeify couldn’t read {repo}@{reference}. The image registry returned {s}."
                    ),
                ));
            }
        }
        if reference.starts_with("sha256:") && sha256(&a.body) != reference {
            return Err(RuntimeError::new(
                "push_failed",
                format!(
                    "The file from the image registry for {repo}@{reference} doesn’t match its fingerprint."
                ),
            ));
        }
        let ct = a
            .content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        let ct = if ct.is_empty() || ct == "application/json" {
            serde_json::from_slice::<Value>(&a.body)
                .ok()
                .and_then(|v| v["mediaType"].as_str().map(str::to_owned))
                .unwrap_or_default()
        } else {
            ct
        };
        Ok((ct, a.body))
    }

    /// Reads a small blob (an image config), following one redirect
    /// (guarded, without credentials).
    async fn blob(&self, repo: &str, digest: &str) -> Result<Vec<u8>, RuntimeError> {
        let mut a = self
            .request("GET", repo, &format!("blobs/{digest}"), None, None)
            .await?;
        if (300..400).contains(&a.status) && a.location.starts_with("https://") {
            let rest = a.location.trim_start_matches("https://");
            let (host, port) =
                super::build::registry_host(rest.split(['/', '?']).next().unwrap_or_default());
            self.guard("registry blob storage", &host, port).await?;
            a = self
                .send("GET", a.location.clone(), Auth::None, None, None)
                .await?;
        }
        match a.status {
            200 if sha256(&a.body) == digest => Ok(a.body),
            200 => Err(RuntimeError::new(
                "push_failed",
                format!(
                    "The image file for {repo}@{digest} from the image registry doesn’t match the requested version."
                ),
            )),
            401 | 403 => Err(refused(a.status)),
            s => Err(RuntimeError::new(
                "push_failed",
                format!("Kubeify couldn’t read {repo}@{digest}. The image registry returned {s}."),
            )),
        }
    }

    /// Puts a manifest under `reference`; returns its digest.
    ///
    /// # Errors
    /// Unreachable, refused or rejected.
    pub async fn put_manifest(
        &self,
        repo: &str,
        reference: &str,
        media_type: &str,
        body: Vec<u8>,
    ) -> Result<String, RuntimeError> {
        let digest = sha256(&body);
        let a = self
            .request(
                "PUT",
                repo,
                &format!("manifests/{reference}"),
                None,
                Some((media_type.to_owned(), body)),
            )
            .await?;
        match a.status {
            200 | 201 => {}
            401 | 403 => return Err(refused(a.status)),
            s => {
                let detail = String::from_utf8_lossy(&a.body);
                return Err(RuntimeError::new(
                    "push_failed",
                    format!(
                        "Kubeify couldn’t upload {repo}:{reference}. The image registry returned {s}: {}",
                        kubeify_core::validate::net::short_summary(&detail, 200)
                    ),
                ));
            }
        }
        if !a.digest.is_empty() && a.digest != digest {
            return Err(RuntimeError::new(
                "push_failed",
                format!(
                    "The image registry saved {repo}:{reference} as {} instead of the expected version {digest}.",
                    a.digest
                ),
            ));
        }
        Ok(digest)
    }

    /// Uploads a blob (monolithic; tests and small documents).
    ///
    /// # Errors
    /// Unreachable, refused or rejected.
    pub async fn upload_blob(&self, repo: &str, body: Vec<u8>) -> Result<String, RuntimeError> {
        let digest = sha256(&body);
        let a = self
            .request(
                "POST",
                repo,
                "blobs/uploads/",
                None,
                Some((String::new(), Vec::new())),
            )
            .await?;
        if a.status == 401 || a.status == 403 {
            return Err(refused(a.status));
        }
        if a.status != 202 || a.location.is_empty() {
            return Err(RuntimeError::new(
                "push_failed",
                format!(
                    "Kubeify couldn’t start the upload. The image registry returned {}.",
                    a.status
                ),
            ));
        }
        let loc = if a.location.starts_with("https://") {
            a.location
        } else {
            format!("{}{}", self.base, a.location)
        };
        let url = format!(
            "{loc}{}digest={}",
            if loc.contains('?') { "&" } else { "?" },
            urlencode(&digest)
        );
        let a = self
            .request(
                "PUT",
                repo,
                &url,
                None,
                Some(("application/octet-stream".to_owned(), body)),
            )
            .await?;
        if a.status != 201 {
            return Err(RuntimeError::new(
                "push_failed",
                format!(
                    "Kubeify couldn’t upload the image file. The image registry returned {}.",
                    a.status
                ),
            ));
        }
        Ok(digest)
    }
}

fn refused(status: u16) -> RuntimeError {
    RuntimeError::new(
        "push_failed",
        format!(
            "The image registry rejected the sign-in details for this build. Check the organization’s username and password in Settings → Registry. Details: {status}"
        ),
    )
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `os/architecture[/variant]` of an index entry or image config.
fn platform_key(p: &Value) -> Option<String> {
    let os = p["os"].as_str()?;
    let arch = p["architecture"].as_str()?;
    Some(match p["variant"].as_str().filter(|v| !v.is_empty()) {
        Some(v) => format!("{os}/{arch}/{v}"),
        None => format!("{os}/{arch}"),
    })
}

/// The index entries one source contributes.
async fn entries_of(client: &Client, repo: &str, digest: &str) -> Result<Vec<Value>, RuntimeError> {
    let (ct, body) = client.manifest(repo, digest).await?;
    let doc: Value = serde_json::from_slice(&body).map_err(|e| {
        RuntimeError::new(
            "push_failed",
            format!("Kubeify couldn’t read the list of files for {repo}@{digest}. Details: {e}"),
        )
    })?;
    match ct.as_str() {
        OCI_INDEX | DOCKER_LIST => Ok(doc["manifests"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            // BuildKit's attestation manifests (`unknown/unknown`) belong
            // to their own index.
            .filter(|m| m["platform"]["os"].as_str().is_some_and(|o| o != "unknown"))
            .filter(|m| {
                m["annotations"]["vnd.docker.reference.type"].as_str()
                    != Some("attestation-manifest")
            })
            .collect()),
        OCI_MANIFEST | DOCKER_MANIFEST => {
            let config = doc["config"]["digest"].as_str().unwrap_or_default();
            if !config.starts_with("sha256:") {
                return Err(RuntimeError::new(
                    "push_failed",
                    format!("The image {repo}@{digest} doesn’t list its configuration file."),
                ));
            }
            let cfg: Value =
                serde_json::from_slice(&client.blob(repo, config).await?).unwrap_or_default();
            let mut platform = json!({
                "architecture": cfg["architecture"],
                "os": cfg["os"],
            });
            if let Some(v) = cfg["variant"].as_str().filter(|v| !v.is_empty()) {
                platform["variant"] = json!(v);
            }
            if platform_key(&platform).is_none() {
                return Err(RuntimeError::new(
                    "push_failed",
                    format!("The image {repo}@{digest} doesn’t say which platform it runs on."),
                ));
            }
            Ok(vec![json!({
                "mediaType": ct,
                "digest": digest,
                "size": body.len(),
                "platform": platform,
            })])
        }
        other => Err(RuntimeError::new(
            "push_failed",
            format!("The image {repo}@{digest} uses a format Kubeify can’t read (“{other}”)."),
        )),
    }
}

/// Builds the index document over `entries` (OCI unless every entry is a
/// Docker v2 manifest). Refuses a platform listed twice.
///
/// # Errors
/// `image_index_conflict` for a duplicate platform, `push_failed` for none.
pub fn index_document(entries: Vec<Value>) -> Result<(String, Vec<u8>), RuntimeError> {
    let mut seen = BTreeSet::new();
    for e in &entries {
        let key = platform_key(&e["platform"]).unwrap_or_default();
        if !seen.insert(key.clone()) {
            return Err(RuntimeError::new(
                "image_index_conflict",
                format!("Two builds produced an image for {key}. Build each platform only once."),
            ));
        }
    }
    if entries.is_empty() {
        return Err(RuntimeError::new(
            "push_failed",
            "None of the platform builds produced an image.",
        ));
    }
    let media = if entries.iter().all(|e| e["mediaType"] == DOCKER_MANIFEST) {
        DOCKER_LIST
    } else {
        OCI_INDEX
    };
    let doc = json!({"schemaVersion": 2, "mediaType": media, "manifests": entries});
    Ok((media.to_owned(), doc.to_string().into_bytes()))
}

/// Splits `registry/repository[:tag|@digest]` into the repository and the
/// tag or digest, requiring the registry `address`. A reference with both
/// (`repository:tag@digest`, how builds report what they pushed) gives the
/// digest; the tag is dropped.
fn split_ref(r: &str, address: &str) -> Result<(String, String), RuntimeError> {
    let bad = || {
        RuntimeError::new(
            "invalid_command",
            format!("Check the image name and version in “{r}”."),
        )
    };
    ImageRef::parse(r).map_err(|_| bad())?;
    let rest = r
        .strip_prefix(address)
        .and_then(|x| x.strip_prefix('/'))
        .ok_or_else(bad)?;
    if let Some((name, d)) = rest.split_once('@') {
        let repo = match name.rsplit_once(':') {
            Some((repo, tag)) if !tag.contains('/') => repo,
            _ => name,
        };
        return Ok((repo.to_owned(), d.to_owned()));
    }
    match rest.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => Ok((repo.to_owned(), tag.to_owned())),
        _ => Err(bad()),
    }
}

/// `PushImageIndex`.
///
/// # Errors
/// Invalid command, guarded host, unreachable or refusing registry,
/// duplicate platforms.
pub async fn push(
    cmd: &pb::PushImageIndex,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::ImageIndexPushed, RuntimeError> {
    push_with(cmd, ConnectOverrides::new(), report, cancel).await
}

/// [`push`] with [`ConnectOverrides`] (tests).
///
/// # Errors
/// As [`push`].
pub async fn push_with(
    cmd: &pb::PushImageIndex,
    overrides: ConnectOverrides,
    report: &dyn Report,
    cancel: &CancellationToken,
) -> Result<pb::ImageIndexPushed, RuntimeError> {
    let registry = cmd
        .registry
        .as_ref()
        .ok_or_else(|| RuntimeError::new("invalid_command", "Choose an image registry first."))?;
    if cmd.images.is_empty() {
        return Err(RuntimeError::new(
            "invalid_command",
            "There’s no list of platform images to upload.",
        ));
    }
    let client = Client::with_connect_overrides(
        registry,
        &cmd.internal_networks,
        &cmd.allowed_hosts,
        overrides,
    )?;
    let (host, port) = super::build::registry_host(&registry.address);
    client.guard("registry", &host, port).await?;
    let mut out = pb::ImageIndexPushed::default();
    for img in &cmd.images {
        let (repo, tag) = split_ref(&img.push_ref, &registry.address)?;
        if tag.starts_with("sha256:") || !super::build::valid_tag(&repo, &tag) {
            return Err(RuntimeError::new(
                "invalid_command",
                format!("Check the version tag in “{}”.", img.push_ref),
            ));
        }
        if img.sources.is_empty() || img.sources.len() > MAX_SOURCES {
            return Err(RuntimeError::new(
                "invalid_command",
                format!("Choose 1 to {MAX_SOURCES} images for the list of platforms."),
            ));
        }
        let mut entries = Vec::new();
        for s in &img.sources {
            if cancel.is_cancelled() {
                return Err(RuntimeError::new("cancelled", "cancelled"));
            }
            let (src_repo, digest) = split_ref(s, &registry.address)?;
            if src_repo != repo || !digest.starts_with("sha256:") {
                return Err(RuntimeError::new(
                    "invalid_command",
                    format!("Choose an exact version from {repo} instead of “{s}”."),
                ));
            }
            entries.extend(entries_of(&client, &repo, &digest).await?);
        }
        let platforms: Vec<String> = entries
            .iter()
            .filter_map(|e| platform_key(&e["platform"]))
            .collect();
        let (media, body) = index_document(entries)?;
        let digest = client.put_manifest(&repo, &tag, &media, body).await?;
        let pinned = format!("{}/{repo}@{digest}", registry.address);
        report.log(
            pb::log_chunk::Stream::System,
            &format!("[index] {pinned} ({})", platforms.join(", ")),
        );
        out.images.push(pb::BuiltImage {
            component: img.component.clone(),
            digest,
            pinned,
            builder: String::new(),
            exposed_port: 0,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_challenges() {
        let (s, p) = parse_challenge(
            r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:a/b:pull""#,
        );
        assert_eq!(s, "bearer");
        assert_eq!(p[0], ("realm".into(), "https://auth.example/token".into()));
        assert_eq!(p[1], ("service".into(), "registry.example".into()));
        assert_eq!(p[2].1, "repository:a/b:pull");
        let (s, p) = parse_challenge(r#"Basic realm="Registry Realm""#);
        assert_eq!(s, "basic");
        assert_eq!(p[0].1, "Registry Realm");
    }

    #[test]
    fn splits_references() {
        assert_eq!(
            split_ref("reg.example:5000/o/r:abc", "reg.example:5000").unwrap(),
            ("o/r".into(), "abc".into())
        );
        let d = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            split_ref(&format!("reg.example:5000/o/r@{d}"), "reg.example:5000").unwrap(),
            ("o/r".into(), d.clone())
        );
        // What a build reports as pinned: the tag goes, the digest stays.
        assert_eq!(
            split_ref(
                &format!("reg.example:5000/o/r:abc-linux-amd64@{d}"),
                "reg.example:5000"
            )
            .unwrap(),
            ("o/r".into(), d)
        );
        assert!(split_ref("other.example/o/r:abc", "reg.example:5000").is_err());
    }

    #[test]
    fn index_documents_refuse_duplicate_platforms() {
        let e = |arch: &str, mt: &str| {
            json!({"mediaType": mt, "digest": format!("sha256:{}", "b".repeat(64)), "size": 10,
                   "platform": {"os": "linux", "architecture": arch}})
        };
        let (media, body) =
            index_document(vec![e("amd64", OCI_MANIFEST), e("arm64", DOCKER_MANIFEST)]).unwrap();
        assert_eq!(media, OCI_INDEX);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["manifests"].as_array().unwrap().len(), 2);
        let (media, _) =
            index_document(vec![e("amd64", DOCKER_MANIFEST), e("386", DOCKER_MANIFEST)]).unwrap();
        assert_eq!(media, DOCKER_LIST);
        let err =
            index_document(vec![e("amd64", OCI_MANIFEST), e("amd64", OCI_MANIFEST)]).unwrap_err();
        assert_eq!(err.code, "image_index_conflict");
        assert_eq!(index_document(vec![]).unwrap_err().code, "push_failed");
    }

    #[test]
    fn urlencodes_scopes() {
        assert_eq!(
            urlencode("repository:a/b:pull,push"),
            "repository%3Aa%2Fb%3Apull%2Cpush"
        );
    }
}
