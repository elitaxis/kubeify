//! S3-compatible object storage (AWS S3, Cloudflare R2, Backblaze B2,
//! MinIO): a small SigV4 client over `reqwest`.
//!
//! - Requests are signed with AWS Signature Version 4 ([`sign`]), payloads
//!   hashed (`x-amz-content-sha256`; parts are buffered, so every body is
//!   hashed exactly).
//! - Path-style (`https://host/bucket/key`, MinIO's default) or
//!   virtual-host style (`https://bucket.host/key`).
//! - Objects larger than one part use multipart uploads (parts of 16 MiB,
//!   growing to 64 and 128 MiB after 1,000 and 2,000 parts, so the 10,000
//!   part limit allows ~1.1 TiB); a failed upload is aborted.
//! - The endpoint's addresses pass the SSRF guard ([`crate::net`]) and the
//!   connection is pinned to them; redirects are not followed. TLS uses
//!   the Mozilla root store (plus an optional custom CA for self-hosted
//!   MinIO with a private CA).

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::TryStreamExt;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

use super::{
    Destination, DestinationError, ObjectInfo, ObjectReader, OpenContext, check_key, check_prefix,
    normalize_prefix,
};

/// Configuration of an S3-compatible destination.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3Config {
    /// `https://s3.us-east-1.amazonaws.com`, `https://<account>.r2.cloudflarestorage.com`,
    /// `http://minio.internal:9000`, ...
    pub endpoint: String,
    /// Signing region (`us-east-1`; R2: `auto`).
    pub region: String,
    /// Bucket.
    pub bucket: String,
    /// Key prefix inside the bucket.
    #[serde(default)]
    pub prefix: String,
    /// Path-style addressing (MinIO) instead of virtual-host style.
    #[serde(default)]
    pub path_style: bool,
    /// Access key ID.
    pub access_key_id: String,
    /// Secret access key (write-only in the API).
    #[serde(default)]
    pub secret_access_key: String,
    /// Extra trusted CA certificate(s), PEM (private MinIO).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("path_style", &self.path_style)
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

impl S3Config {
    /// Field errors.
    #[must_use]
    pub fn validate(&self) -> Vec<(String, String)> {
        let mut e = Vec::new();
        match url::Url::parse(&self.endpoint) {
            Ok(u) => {
                if !matches!(u.scheme(), "https" | "http") {
                    e.push(("endpoint".into(), "must be an http(s) URL".into()));
                }
                if u.host_str().is_none_or(str::is_empty) {
                    e.push(("endpoint".into(), "needs a host".into()));
                }
                if !u.username().is_empty() || u.password().is_some() {
                    e.push(("endpoint".into(), "must not contain credentials".into()));
                }
                if u.query().is_some() || u.fragment().is_some() || u.path() != "/" {
                    e.push((
                        "endpoint".into(),
                        "scheme, host and port only (no path or query)".into(),
                    ));
                }
            }
            Err(_) => e.push(("endpoint".into(), "not a valid URL".into())),
        }
        if self.region.is_empty()
            || self.region.len() > 64
            || !self
                .region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            e.push((
                "region".into(),
                "letters, digits and '-' (e.g. us-east-1, auto)".into(),
            ));
        }
        let b = &self.bucket;
        if b.len() < 3
            || b.len() > 63
            || !b
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
            || b.starts_with(['-', '.'])
            || b.ends_with(['-', '.'])
        {
            e.push((
                "bucket".into(),
                "3-63 lowercase letters, digits, '-' and '.'".into(),
            ));
        }
        if let Err(m) = normalize_prefix(&self.prefix) {
            e.push(("prefix".into(), m));
        }
        if self.access_key_id.is_empty() || self.access_key_id.len() > 256 {
            e.push(("access_key_id".into(), "required".into()));
        }
        if self.secret_access_key.is_empty() {
            e.push(("secret_access_key".into(), "required".into()));
        }
        if !self.path_style && b.contains('.') && self.endpoint.starts_with("https") {
            e.push((
                "path_style".into(),
                "buckets with dots need path-style addressing over HTTPS".into(),
            ));
        }
        e
    }
}

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length.
    let mut m = match <HmacSha256 as KeyInit>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Characters SigV4 leaves unencoded: `A-Z a-z 0-9 - _ . ~`.
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// URI-encodes per SigV4 (`/` kept in paths, encoded in query values).
#[must_use]
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    if keep_slash {
        s.split('/')
            .map(|seg| utf8_percent_encode(seg, UNRESERVED).to_string())
            .collect::<Vec<_>>()
            .join("/")
    } else {
        utf8_percent_encode(s, UNRESERVED).to_string()
    }
}

/// A request to sign.
#[derive(Debug, Clone)]
pub struct SignRequest<'a> {
    /// `GET`, `PUT`, ...
    pub method: &'a str,
    /// `Host` header value (with a non-default port).
    pub host: &'a str,
    /// Absolute path, already URI-encoded (`/bucket/key`).
    pub path: &'a str,
    /// Query parameters (unencoded; sorted by the signer).
    pub query: &'a [(String, String)],
    /// Extra headers to sign (lowercase names), e.g. `range`.
    pub headers: &'a [(String, String)],
    /// Hex SHA-256 of the body.
    pub payload_sha256: &'a str,
}

/// Signs `req`. Returns the headers to send: `authorization`,
/// `x-amz-date`, `x-amz-content-sha256`.
#[must_use]
pub fn sign(
    req: &SignRequest<'_>,
    access_key_id: &str,
    secret_access_key: &str,
    region: &str,
    now: OffsetDateTime,
) -> Vec<(String, String)> {
    let amz_date = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let date = &amz_date[..8];
    let mut query: Vec<(String, String)> = req
        .query
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    query.sort();
    let canonical_query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), req.host.to_owned()),
        ("x-amz-content-sha256".into(), req.payload_sha256.to_owned()),
        ("x-amz-date".into(), amz_date.clone()),
    ];
    for (k, v) in req.headers {
        headers.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    headers.sort();
    let mut canonical_headers = String::new();
    for (k, v) in &headers {
        let _ = writeln!(canonical_headers, "{k}:{v}");
    }
    let signed_headers = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        req.path,
        canonical_query,
        canonical_headers,
        signed_headers,
        req.payload_sha256
    );
    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = Zeroizing::new(hmac(k_secret.as_bytes(), date.as_bytes()));
    let k_region = Zeroizing::new(hmac(&k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac(&k_region, b"s3"));
    let k_signing = Zeroizing::new(hmac(&k_service, b"aws4_request"));
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    vec![
        (
            "authorization".into(),
            format!(
                "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
            ),
        ),
        ("x-amz-date".into(), amz_date),
        ("x-amz-content-sha256".into(), req.payload_sha256.to_owned()),
    ]
}

/// SHA-256 of the empty body.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// First part size.
const PART_SIZE: usize = 16 * 1024 * 1024;

fn part_size(part_number: u32) -> usize {
    match part_number {
        0..=1000 => PART_SIZE,
        1001..=2000 => 4 * PART_SIZE,
        _ => 8 * PART_SIZE,
    }
}

/// An S3 destination.
#[derive(Clone)]
pub struct S3 {
    http: reqwest::Client,
    cfg: Arc<S3Config>,
    /// `scheme://host[:port]` requests go to.
    base: String,
    /// Host header.
    host: String,
    prefix: String,
}

impl std::fmt::Debug for S3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

/// Reads PEM certificates into a root store with the Mozilla roots.
fn tls_config(ca_pem: Option<&str>) -> Result<rustls::ClientConfig, DestinationError> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem.filter(|p| !p.trim().is_empty()) {
        let mut n = 0;
        for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let c =
                c.map_err(|_| DestinationError::Config("ca_pem: not PEM certificates".into()))?;
            roots
                .add(c)
                .map_err(|e| DestinationError::Config(format!("ca_pem: {e}")))?;
            n += 1;
        }
        if n == 0 {
            return Err(DestinationError::Config(
                "ca_pem: no certificate found".into(),
            ));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DestinationError::Config(format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(cfg)
}

impl S3 {
    /// Validates, resolves (SSRF guard) and builds the client.
    pub async fn connect(cfg: &S3Config, ctx: &OpenContext) -> Result<Self, DestinationError> {
        let u = url::Url::parse(&cfg.endpoint)
            .map_err(|_| DestinationError::Config("endpoint: not a valid URL".into()))?;
        let scheme = u.scheme().to_owned();
        let ep_host = u
            .host_str()
            .ok_or_else(|| DestinationError::Config("endpoint: needs a host".into()))?
            .to_owned();
        let port = u.port_or_known_default().unwrap_or(443);
        let default_port = u.port().is_none();
        let host_name = if cfg.path_style {
            ep_host.clone()
        } else {
            format!("{}.{ep_host}", cfg.bucket)
        };
        let addrs: Vec<SocketAddr> =
            crate::net::resolve_checked(&host_name, port, ctx.allow_private_endpoints).await?;
        // Plain HTTP carries the SigV4 `Authorization` header (access key ID
        // and signature) in the clear: only to private addresses (a LAN or
        // mesh MinIO) the instance allows, never across the internet.
        if scheme == "http"
            && !(ctx.allow_private_endpoints
                && addrs.iter().all(|a| crate::net::is_private(a.ip())))
        {
            return Err(DestinationError::Config(
                "endpoint: plain http:// is only allowed for private endpoints (with private \
                 backup endpoints allowed in the instance settings); use https://"
                    .into(),
            ));
        }
        let host = if default_port {
            host_name.clone()
        } else {
            format!("{host_name}:{port}")
        };
        let base = format!("{scheme}://{host}");
        // `no_proxy`: a proxy from the environment would make the
        // connection go somewhere other than the checked addresses (and
        // let the proxy resolve the name again), bypassing the SSRF guard.
        let mut b = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(300))
            .user_agent(concat!("Kubeify-backup/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured(tls_config(cfg.ca_pem.as_deref())?);
        if host_name.parse::<std::net::IpAddr>().is_err() {
            b = b.resolve_to_addrs(host_name.trim_matches(['[', ']']), &addrs);
        }
        let http = b
            .build()
            .map_err(|e| DestinationError::Config(format!("HTTP client: {e}")))?;
        Ok(Self {
            http,
            prefix: normalize_prefix(&cfg.prefix).map_err(DestinationError::Config)?,
            cfg: Arc::new(cfg.clone()),
            base,
            host,
        })
    }

    fn full_key(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}/{key}", self.prefix)
        }
    }

    /// Encoded request path for an object key (`None` = the bucket).
    fn path(&self, full_key: Option<&str>) -> String {
        let k = full_key.map(|k| uri_encode(k, true)).unwrap_or_default();
        if self.cfg.path_style {
            if k.is_empty() {
                format!("/{}", self.cfg.bucket)
            } else {
                format!("/{}/{k}", self.cfg.bucket)
            }
        } else {
            format!("/{k}")
        }
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(String, String)],
        body: Option<Bytes>,
    ) -> Result<reqwest::Response, DestinationError> {
        let payload_hash = body
            .as_ref()
            .map_or_else(|| EMPTY_SHA256.to_owned(), |b| sha256_hex(b));
        let headers = sign(
            &SignRequest {
                method: method.as_str(),
                host: &self.host,
                path,
                query,
                headers: &[],
                payload_sha256: &payload_hash,
            },
            &self.cfg.access_key_id,
            &self.cfg.secret_access_key,
            &self.cfg.region,
            OffsetDateTime::now_utc(),
        );
        let mut url = format!("{}{path}", self.base);
        if !query.is_empty() {
            url.push('?');
            url.push_str(
                &query
                    .iter()
                    .map(|(k, v)| {
                        if v.is_empty() && k == "uploads" {
                            format!("{}=", uri_encode(k, false))
                        } else {
                            format!("{}={}", uri_encode(k, false), uri_encode(v, false))
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("&"),
            );
        }
        let mut rb = self.http.request(method, &url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        if let Some(b) = body {
            rb = rb.header("content-length", b.len().to_string()).body(b);
        }
        rb.send().await.map_err(|e| {
            DestinationError::Unreachable(format!("{}: {}", self.base, error_chain(&e)))
        })
    }

    async fn check(
        &self,
        resp: reqwest::Response,
        what: &str,
    ) -> Result<reqwest::Response, DestinationError> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body = text_capped(resp, ERROR_BODY_MAX).await.unwrap_or_default();
        let code = tag(&body, "Code").unwrap_or_default();
        let message = tag(&body, "Message").unwrap_or_default();
        let detail = if code.is_empty() {
            format!("HTTP {}", status.as_u16())
        } else {
            format!("HTTP {} {code}: {message}", status.as_u16())
        };
        Err(match status.as_u16() {
            404 => DestinationError::NotFound(format!("{what}: {detail}")),
            401 | 403 => DestinationError::Auth(format!("{what}: {detail}")),
            301 | 307 | 308 => DestinationError::Config(format!(
                "{what}: {detail} (wrong region or addressing style?)"
            )),
            _ => DestinationError::Remote(format!("{what}: {detail}")),
        })
    }

    async fn multipart(
        &self,
        full: &str,
        first: Vec<u8>,
        body: &mut ObjectReader,
    ) -> Result<u64, DestinationError> {
        let path = self.path(Some(full));
        let resp = self
            .send(
                reqwest::Method::POST,
                &path,
                &[("uploads".into(), String::new())],
                Some(Bytes::new()),
            )
            .await?;
        let resp = self.check(resp, "create multipart upload").await?;
        let text = text_capped(resp, ERROR_BODY_MAX).await?;
        let upload_id = tag(&text, "UploadId")
            .ok_or_else(|| DestinationError::Remote("no UploadId in the response".into()))?;
        let res = self.upload_parts(&path, &upload_id, first, body).await;
        match res {
            Ok((parts, total)) => {
                let mut xml = String::from("<CompleteMultipartUpload>");
                for (n, etag) in &parts {
                    let _ = write!(
                        xml,
                        "<Part><PartNumber>{n}</PartNumber><ETag>{}</ETag></Part>",
                        xml_escape(etag)
                    );
                }
                xml.push_str("</CompleteMultipartUpload>");
                let resp = self
                    .send(
                        reqwest::Method::POST,
                        &path,
                        &[("uploadId".into(), upload_id.clone())],
                        Some(Bytes::from(xml)),
                    )
                    .await?;
                let resp = self.check(resp, "complete multipart upload").await?;
                // S3 may report an error inside a 200 response.
                let text = text_capped(resp, ERROR_BODY_MAX).await.unwrap_or_default();
                if text.contains("<Error>") {
                    let _ = self.abort(&path, &upload_id).await;
                    return Err(DestinationError::Remote(format!(
                        "complete multipart upload: {}",
                        tag(&text, "Message").unwrap_or_default()
                    )));
                }
                Ok(total)
            }
            Err(e) => {
                let _ = self.abort(&path, &upload_id).await;
                Err(e)
            }
        }
    }

    async fn abort(&self, path: &str, upload_id: &str) -> Result<(), DestinationError> {
        let resp = self
            .send(
                reqwest::Method::DELETE,
                path,
                &[("uploadId".into(), upload_id.to_owned())],
                None,
            )
            .await?;
        self.check(resp, "abort multipart upload").await?;
        Ok(())
    }

    async fn upload_parts(
        &self,
        path: &str,
        upload_id: &str,
        first: Vec<u8>,
        body: &mut ObjectReader,
    ) -> Result<(Vec<(u32, String)>, u64), DestinationError> {
        let mut parts = Vec::new();
        let mut total: u64 = 0;
        let mut n: u32 = 1;
        let mut chunk = first;
        loop {
            total += chunk.len() as u64;
            let sent = Bytes::from(std::mem::take(&mut chunk));
            let resp = self
                .send(
                    reqwest::Method::PUT,
                    path,
                    &[
                        ("partNumber".into(), n.to_string()),
                        ("uploadId".into(), upload_id.to_owned()),
                    ],
                    Some(sent.clone()),
                )
                .await?;
            let resp = self.check(resp, "upload part").await?;
            let etag = resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| DestinationError::Remote("upload part: no ETag".into()))?
                .to_owned();
            parts.push((n, etag));
            n += 1;
            if n > 10_000 {
                return Err(DestinationError::Remote(
                    "the object is larger than 10,000 parts".into(),
                ));
            }
            // The next part reuses this one's buffer once the request let
            // go of it (no copy either way).
            chunk = sent.try_into_mut().map(Vec::from).unwrap_or_default();
            read_part(body, &mut chunk, part_size(n)).await?;
            if chunk.is_empty() {
                break;
            }
        }
        Ok((parts, total))
    }
}

/// Fills `buf` (emptied first) with up to `max` bytes. The part's size is
/// reserved up front, so the buffer never grows (and doubles) while read;
/// bytes are read into it directly (untouched capacity stays unused for a
/// small object).
async fn read_part(
    r: &mut ObjectReader,
    buf: &mut Vec<u8>,
    max: usize,
) -> Result<(), DestinationError> {
    buf.clear();
    buf.reserve_exact(max);
    while buf.len() < max {
        let left = (max - buf.len()) as u64;
        match (&mut *r).take(left).read_buf(buf).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                buf.clear();
                return Err(e.into());
            }
        }
    }
    Ok(())
}

fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let _ = write!(s, ": {c}");
        cur = c.source();
    }
    s
}

/// The text of the first `<name>…</name>` element (XML entities decoded).
fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml_unescape(&xml[start..end]))
}

/// Every `<name>…</name>` block's inner text.
fn blocks<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[async_trait]
impl Destination for S3 {
    fn describe(&self) -> String {
        let style = if self.cfg.path_style {
            "path"
        } else {
            "virtual-host"
        };
        format!(
            "s3 {} bucket {} prefix {:?} ({style} style)",
            self.cfg.endpoint, self.cfg.bucket, self.prefix
        )
    }

    async fn put(&self, key: &str, mut body: ObjectReader) -> Result<u64, DestinationError> {
        check_key(key)?;
        let full = self.full_key(key);
        let mut first = Vec::new();
        read_part(&mut body, &mut first, PART_SIZE).await?;
        if first.len() < PART_SIZE {
            let n = first.len() as u64;
            let path = self.path(Some(&full));
            let resp = self
                .send(reqwest::Method::PUT, &path, &[], Some(Bytes::from(first)))
                .await?;
            self.check(resp, "put object").await?;
            return Ok(n);
        }
        self.multipart(&full, first, &mut body).await
    }

    async fn get(&self, key: &str) -> Result<ObjectReader, DestinationError> {
        check_key(key)?;
        let path = self.path(Some(&self.full_key(key)));
        let resp = self.send(reqwest::Method::GET, &path, &[], None).await?;
        let resp = self.check(resp, key).await?;
        let stream = resp
            .bytes_stream()
            .map_err(|e| std::io::Error::other(error_chain(&e)));
        Ok(Box::pin(tokio_util::io::StreamReader::new(stream)))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ObjectInfo>, DestinationError> {
        check_prefix(prefix)?;
        let full_prefix = if self.prefix.is_empty() {
            prefix.to_owned()
        } else {
            format!("{}/{prefix}", self.prefix)
        };
        let strip = if self.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.prefix)
        };
        let path = self.path(None);
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..10_000 {
            let mut q = vec![
                ("list-type".to_owned(), "2".to_owned()),
                ("prefix".to_owned(), full_prefix.clone()),
            ];
            if let Some(t) = &token {
                q.push(("continuation-token".into(), t.clone()));
            }
            let resp = self.send(reqwest::Method::GET, &path, &q, None).await?;
            let resp = self.check(resp, "list objects").await?;
            let text = text_capped(resp, LIST_BODY_MAX).await?;
            for c in blocks(&text, "Contents") {
                let Some(k) = tag(c, "Key") else { continue };
                let Some(rel) = k.strip_prefix(&strip) else {
                    continue;
                };
                let size = tag(c, "Size").and_then(|s| s.parse().ok()).unwrap_or(0);
                let modified = tag(c, "LastModified").and_then(|s| {
                    OffsetDateTime::parse(&s, &time::format_description::well_known::Rfc3339).ok()
                });
                out.push(ObjectInfo {
                    key: rel.to_owned(),
                    size,
                    modified,
                });
            }
            if tag(&text, "IsTruncated").as_deref() == Some("true") {
                token = tag(&text, "NextContinuationToken");
                if token.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(out)
    }

    async fn delete(&self, key: &str) -> Result<(), DestinationError> {
        check_key(key)?;
        let path = self.path(Some(&self.full_key(key)));
        let resp = self.send(reqwest::Method::DELETE, &path, &[], None).await?;
        match self.check(resp, key).await {
            Ok(_) | Err(DestinationError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Most bytes of an S3 error or control answer read.
const ERROR_BODY_MAX: usize = 64 * 1024;
/// Most bytes of one listing page read (1000 keys).
const LIST_BODY_MAX: usize = 16 * 1024 * 1024;

/// Reads an answer as text, refusing it past `cap` bytes (a misbehaving
/// endpoint cannot make Kubeify buffer without bound).
async fn text_capped(mut resp: reqwest::Response, cap: usize) -> Result<String, DestinationError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| DestinationError::Remote(e.without_url().to_string()))?
    {
        if out.len() + chunk.len() > cap {
            return Err(DestinationError::Remote(format!(
                "the endpoint's answer is larger than {cap} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A multipart upload (three parts, the last one short) against a real
    /// S3 server reads back byte for byte. Runs when
    /// `KUBEIFY_TEST_S3=<endpoint>|<bucket>|<key id>|<secret>` names one
    /// (e.g. MinIO with the bucket created).
    #[tokio::test]
    async fn multipart_round_trip() {
        let Ok(spec) = std::env::var("KUBEIFY_TEST_S3") else {
            eprintln!("KUBEIFY_TEST_S3 unset; skipping");
            return;
        };
        let f: Vec<&str> = spec.split('|').collect();
        let cfg = S3Config {
            endpoint: f[0].into(),
            region: "us-east-1".into(),
            bucket: f[1].into(),
            prefix: "multipart-test".into(),
            path_style: true,
            access_key_id: f[2].into(),
            secret_access_key: f[3].into(),
            ca_pem: None,
        };
        let ctx = super::super::OpenContext {
            allow_private_endpoints: true,
            ..Default::default()
        };
        let dest = super::super::open(&super::super::DestinationConfig::S3(cfg), &ctx)
            .await
            .unwrap();
        let data: Vec<u8> = (0..(2 * PART_SIZE + 12_345))
            .map(|i| (i % 253) as u8)
            .collect();
        let n = dest
            .put("big.bin", Box::pin(std::io::Cursor::new(data.clone())))
            .await
            .unwrap();
        assert_eq!(n, data.len() as u64);
        let mut back = Vec::new();
        dest.get("big.bin")
            .await
            .unwrap()
            .read_to_end(&mut back)
            .await
            .unwrap();
        assert!(back == data, "the object read back differs");
        dest.delete("big.bin").await.unwrap();
    }

    /// Parts are read into a buffer of exactly their size, which is
    /// reused (never grown while read).
    #[tokio::test]
    async fn parts_fill_an_exact_buffer() {
        let data: Vec<u8> = (0..(3 * 1024 * 1024 + 17))
            .map(|i| (i % 251) as u8)
            .collect();
        let mut r: ObjectReader = Box::pin(std::io::Cursor::new(data.clone()));
        let mut buf = Vec::new();
        let part = 1024 * 1024;
        let mut got = Vec::new();
        loop {
            read_part(&mut r, &mut buf, part).await.unwrap();
            assert!(buf.capacity() >= part && buf.capacity() < 2 * part);
            if buf.is_empty() {
                break;
            }
            got.extend_from_slice(&buf);
        }
        assert_eq!(got, data);
    }

    /// Accepts connections on 127.0.0.1 and counts them, answering each
    /// with an empty 404.
    fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read as _, Write as _};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = n.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0_u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n");
            }
        });
        (port, n)
    }

    /// Child half of [`proxy_env_is_ignored`]: runs only with the
    /// variables the parent sets.
    #[tokio::test]
    #[ignore = "run by proxy_env_is_ignored in a child process"]
    async fn proxy_env_child() {
        let Ok(port) = std::env::var("KUBEIFY_S3_PROXY_TEST_PORT") else {
            return;
        };
        let s3 = S3::connect(
            &S3Config {
                endpoint: format!("http://127.0.0.1:{port}"),
                region: "us-east-1".into(),
                bucket: "b".into(),
                prefix: String::new(),
                path_style: true,
                access_key_id: AK.into(),
                secret_access_key: SK.into(),
                ca_pem: None,
            },
            &OpenContext {
                allow_private_endpoints: true,
                ..OpenContext::default()
            },
        )
        .await
        .unwrap();
        let _ = s3.get("x").await;
    }

    /// L4: proxy variables never redirect S3 traffic past the SSRF guard
    /// (the child process gets them; tests cannot set the environment).
    #[test]
    fn proxy_env_is_ignored() {
        let (s3_port, s3_hits) = counting_listener();
        let (proxy_port, proxy_hits) = counting_listener();
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "destination::s3::tests::proxy_env_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("KUBEIFY_S3_PROXY_TEST_PORT", s3_port.to_string())
            .env("HTTP_PROXY", &proxy)
            .env("http_proxy", &proxy)
            .env("HTTPS_PROXY", &proxy)
            .env("ALL_PROXY", &proxy)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert_eq!(proxy_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(s3_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    const AK: &str = "AKIAIOSFODNN7EXAMPLE";
    const SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    /// AWS documentation example "GET Object" (Signature Version 4,
    /// examplebucket, 2013-05-24).
    #[test]
    fn sigv4_get_object_example() {
        let h = sign(
            &SignRequest {
                method: "GET",
                host: "examplebucket.s3.amazonaws.com",
                path: "/test.txt",
                query: &[],
                headers: &[("range".into(), "bytes=0-9".into())],
                payload_sha256: EMPTY_SHA256,
            },
            AK,
            SK,
            "us-east-1",
            at("2013-05-24T00:00:00Z"),
        );
        assert_eq!(
            h[0].1,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(h[1].1, "20130524T000000Z");
    }

    /// AWS documentation example "GET Bucket (List Objects)".
    #[test]
    fn sigv4_list_objects_example() {
        let h = sign(
            &SignRequest {
                method: "GET",
                host: "examplebucket.s3.amazonaws.com",
                path: "/",
                query: &[
                    ("prefix".into(), "J".into()),
                    ("max-keys".into(), "2".into()),
                ],
                headers: &[],
                payload_sha256: EMPTY_SHA256,
            },
            AK,
            SK,
            "us-east-1",
            at("2013-05-24T00:00:00Z"),
        );
        assert!(
            h[0].1.ends_with(
                "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
            ),
            "{}",
            h[0].1
        );
    }

    #[test]
    fn encoding_and_xml() {
        assert_eq!(uri_encode("a b/c+d~e", true), "a%20b/c%2Bd~e");
        assert_eq!(uri_encode("a/b", false), "a%2Fb");
        let xml = "<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>p/a&amp;b</Key><Size>3</Size></Contents><Contents><Key>p/c</Key><Size>4</Size></Contents><NextContinuationToken>t1</NextContinuationToken></ListBucketResult>";
        let b = blocks(xml, "Contents");
        assert_eq!(b.len(), 2);
        assert_eq!(tag(b[0], "Key").unwrap(), "p/a&b");
        assert_eq!(tag(xml, "NextContinuationToken").unwrap(), "t1");
        assert_eq!(part_size(1), PART_SIZE);
        assert_eq!(part_size(1500), 4 * PART_SIZE);
    }

    fn cfg() -> S3Config {
        S3Config {
            endpoint: "https://s3.example.com".into(),
            region: "us-east-1".into(),
            bucket: "backups".into(),
            prefix: "kubeify/prod".into(),
            path_style: false,
            access_key_id: "AK".into(),
            secret_access_key: "SK".into(),
            ca_pem: None,
        }
    }

    #[test]
    fn validation() {
        assert!(cfg().validate().is_empty());
        let bad = |f: &dyn Fn(&mut S3Config)| {
            let mut c = cfg();
            f(&mut c);
            c.validate()
        };
        assert!(!bad(&|c| c.endpoint = "ftp://x".into()).is_empty());
        assert!(!bad(&|c| c.endpoint = "https://u:p@x".into()).is_empty());
        assert!(!bad(&|c| c.endpoint = "https://x/path".into()).is_empty());
        assert!(!bad(&|c| c.bucket = "UP".into()).is_empty());
        assert!(!bad(&|c| c.prefix = "../x".into()).is_empty());
        assert!(!bad(&|c| c.secret_access_key = String::new()).is_empty());
        assert!(!bad(&|c| c.bucket = "a.b.c".into()).is_empty());
    }

    #[tokio::test]
    async fn ssrf_guard_on_connect() {
        let mut c = cfg();
        c.endpoint = "http://169.254.169.254".into();
        c.path_style = true;
        let e = S3::connect(&c, &OpenContext::default()).await.unwrap_err();
        assert!(matches!(e, DestinationError::Refused(_)), "{e}");
        c.endpoint = "http://127.0.0.1:9000".into();
        assert!(matches!(
            S3::connect(&c, &OpenContext::default()).await,
            Err(DestinationError::Refused(_))
        ));
        let ok = S3::connect(
            &c,
            &OpenContext {
                allow_private_endpoints: true,
                mesh_tls: None,
                read_only: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            ok.path(Some("kubeify/prod/a b")),
            "/backups/kubeify/prod/a%20b"
        );
        assert_eq!(ok.host, "127.0.0.1:9000");
    }

    /// DS R1 F12: credentials never cross the internet over plain HTTP.
    #[tokio::test]
    async fn plain_http_only_to_private_endpoints() {
        let mut c = cfg();
        c.path_style = true;
        c.endpoint = "http://93.184.216.34".into();
        let allow = OpenContext {
            allow_private_endpoints: true,
            mesh_tls: None,
            read_only: false,
        };
        let e = S3::connect(&c, &allow).await.unwrap_err();
        assert!(
            matches!(&e, DestinationError::Config(m) if m.contains("https")),
            "{e}"
        );
        c.endpoint = "https://93.184.216.34".into();
        assert!(S3::connect(&c, &allow).await.is_ok());
        c.endpoint = "http://10.1.2.3:9000".into();
        assert!(S3::connect(&c, &allow).await.is_ok());
    }
}
