//! The dashboard: the web app's static export (`web/out`, built with
//! `output: "export"`), served on the API's origin so no Node.js process
//! runs in production.
//!
//! - **Files**: the export is indexed once at startup (`server.web_root`,
//!   default [`DEFAULT_WEB_ROOT`] in the server image). Only indexed regular
//!   files are ever opened, so a request path cannot reach anything else.
//!   A missing directory disables the dashboard (API-only, as in
//!   development without a build).
//! - **Routes with ids** (`/resources/<id>/logs`): the export builds each
//!   such route once, for the placeholder id [`PLACEHOLDER`]. A path segment
//!   with no file or directory of its own name falls back to the
//!   placeholder's (`/resources/_/logs.html`), the way Next.js picks a
//!   static segment before a dynamic one. The same mapping serves the
//!   route's client-navigation payloads (`.txt`). The page reads the real
//!   ids from the address.
//! - **`/`** redirects to `/projects`; anything else unknown gets the
//!   export's `404.html` with status 404.
//! - **Content-Security-Policy** (the policy `web/src/proxy.ts` applied
//!   before this module replaced the Node.js server): every HTML response
//!   gets a fresh nonce, put on each `<script>` (and script preload) of the
//!   page as it is served; `script-src` allows that nonce with
//!   `'strict-dynamic'` and nothing inline otherwise.
//! - **Caching**: `/_next/static/` (content-hashed names) is immutable for
//!   a year; everything else is `no-cache`. Files with a precompressed
//!   `.br`/`.gz` sibling (made at image build) are sent compressed when the
//!   client accepts it; the router's compression layer handles the rest.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};

use crate::error::ApiError;

/// Where the server image keeps the dashboard.
pub const DEFAULT_WEB_ROOT: &str = "/usr/share/kubeify/web";
/// The id a route with ids is built for (`web/src/lib/static-params.ts`).
pub const PLACEHOLDER: &str = "_";
/// Where `/` goes.
pub const HOME: &str = "/projects";
/// Content-hashed build output.
const STATIC_PREFIX: &str = "_next/static/";
/// `Cache-Control` of content-hashed files.
pub const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";
/// `Cache-Control` of pages and everything else: revalidate every time (a
/// new release changes them under the same name).
pub const CACHE_REVALIDATE: &str = "no-cache";
/// The body of a missing build file's 404.
pub const MISSING_FILE: &str = "Not found (kubeify-server dashboard)";
/// Upper bound of indexed entries (the export has well under a thousand).
const MAX_ENTRIES: usize = 50_000;

/// Marks a response as the dashboard's own (its 404 page is HTML, not
/// problem+json; see `super::problem_safety_net`).
#[derive(Debug, Clone, Copy)]
pub struct UiResponse;

/// The indexed export.
#[derive(Debug)]
pub struct Ui {
    root: PathBuf,
    /// Relative paths (`/`-separated) of regular files.
    files: HashSet<String>,
    /// Relative paths of directories.
    dirs: HashSet<String>,
}

/// Whether `path` belongs to the API (never answered by the dashboard).
#[must_use]
pub fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

impl Ui {
    /// Indexes `root`. `Ok(None)`: no such directory (no dashboard).
    pub fn load(root: &Path) -> std::io::Result<Option<Self>> {
        if !root.is_dir() {
            return Ok(None);
        }
        let mut ui = Self {
            root: root.to_path_buf(),
            files: HashSet::new(),
            dirs: HashSet::new(),
        };
        let mut pending = vec![(root.to_path_buf(), String::new())];
        while let Some((dir, rel)) = pending.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                // file_type() does not follow symlinks: links are skipped.
                let kind = entry.file_type()?;
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let path = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                if kind.is_dir() {
                    ui.dirs.insert(path.clone());
                    pending.push((entry.path(), path));
                } else if kind.is_file() {
                    ui.files.insert(path);
                }
                if ui.files.len() + ui.dirs.len() > MAX_ENTRIES {
                    return Err(std::io::Error::other(format!(
                        "{} has more than {MAX_ENTRIES} entries; is server.web_root the dashboard build?",
                        root.display()
                    )));
                }
            }
        }
        if !ui.files.contains("404.html") {
            return Err(std::io::Error::other(format!(
                "{} has no 404.html; is server.web_root the dashboard build (web/out)?",
                root.display()
            )));
        }
        Ok(Some(ui))
    }

    /// Indexed files (tests, startup log).
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// The file serving `path` (already split into decoded segments): the
    /// file itself, else the page (`<path>.html`, `<path>/index.html`),
    /// with placeholder fallback for segments that don't exist as named.
    fn resolve(&self, segments: &[String]) -> Option<(String, bool)> {
        if segments.first().is_some_and(|s| s == "_next") {
            let rel = segments.join("/");
            return self.files.contains(&rel).then_some((rel, false));
        }
        if let Some(rel) = self.walk("", segments) {
            let page = rel.ends_with(".html");
            return Some((rel, page));
        }
        let (last, parents) = segments.split_last()?;
        let mut html: Vec<String> = parents.to_vec();
        html.push(format!("{last}.html"));
        if let Some(rel) = self.walk("", &html) {
            return Some((rel, true));
        }
        let mut index = segments.to_vec();
        index.push("index.html".into());
        self.walk("", &index).map(|rel| (rel, true))
    }

    /// Depth-first: each directory segment as named, else the placeholder
    /// directory; the last segment as named, else the placeholder with the
    /// same extension (`<id>.txt` → `_.txt`).
    fn walk(&self, prefix: &str, segments: &[String]) -> Option<String> {
        let join = |name: &str| {
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            }
        };
        let (first, rest) = segments.split_first()?;
        if rest.is_empty() {
            let named = join(first);
            if self.files.contains(&named) {
                return Some(named);
            }
            let ext = first.rfind('.').map_or("", |i| &first[i..]);
            let placeholder = join(&format!("{PLACEHOLDER}{ext}"));
            return self.files.contains(&placeholder).then_some(placeholder);
        }
        for dir in [join(first), join(PLACEHOLDER)] {
            if self.dirs.contains(&dir)
                && let Some(found) = self.walk(&dir, rest)
            {
                return Some(found);
            }
        }
        None
    }

    /// Answers a dashboard request (never an `/api` path; see
    /// [`is_api_path`]).
    pub async fn serve(self: Arc<Self>, req: Request) -> Response {
        if req.method() != Method::GET && req.method() != Method::HEAD {
            let mut r = ApiError::http(StatusCode::METHOD_NOT_ALLOWED, None).into_response();
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return r;
        }
        let path = req.uri().path();
        if path == "/" {
            return marked(
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [
                        (header::LOCATION, HOME),
                        (header::CACHE_CONTROL, CACHE_REVALIDATE),
                    ],
                )
                    .into_response(),
            );
        }
        let found = segments(path).and_then(|s| self.resolve(&s));
        let Some((rel, page)) = found else {
            if path.starts_with("/_next/") {
                // A missing asset (an old page asking for a previous
                // release's chunk): no HTML for a script tag.
                return marked(
                    (
                        StatusCode::NOT_FOUND,
                        [
                            (header::CACHE_CONTROL, CACHE_REVALIDATE),
                            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                        ],
                        // The installer's upgrade check looks for this text
                        // (`kubeify_cli::commands::install`).
                        MISSING_FILE,
                    )
                        .into_response(),
                );
            }
            return self
                .page("404.html", StatusCode::NOT_FOUND, req.headers())
                .await;
        };
        if page {
            return self.page(&rel, StatusCode::OK, req.headers()).await;
        }
        self.asset(&rel, req.headers()).await
    }

    async fn read(&self, rel: &str) -> std::io::Result<Vec<u8>> {
        let path = self.root.join(rel);
        tokio::task::spawn_blocking(move || std::fs::read(path))
            .await
            .map_err(std::io::Error::other)?
    }

    async fn page(&self, rel: &str, status: StatusCode, headers: &HeaderMap) -> Response {
        let html = match self.read(rel).await {
            Ok(html) => html,
            Err(e) => return unreadable(rel, &e),
        };
        let nonce = new_nonce();
        let body = add_nonce(&html, &nonce);
        let csp = content_security_policy(headers, &nonce);
        let mut r = (status, body).into_response();
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(CACHE_REVALIDATE),
        );
        if let Ok(v) = HeaderValue::from_str(&csp) {
            h.insert(header::CONTENT_SECURITY_POLICY, v);
        }
        // Traefik's kubeify-headers middleware sets these too; here they
        // also hold when the server is reached directly.
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        h.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
        marked(r)
    }

    async fn asset(&self, rel: &str, headers: &HeaderMap) -> Response {
        let (encoding, file) = match accepted_encoding(headers, |enc| {
            self.files.contains(&format!("{rel}.{}", enc.extension()))
        }) {
            Some(enc) => (Some(enc), format!("{rel}.{}", enc.extension())),
            None => (None, rel.to_owned()),
        };
        let body = match self.read(&file).await {
            Ok(body) => body,
            Err(e) => return unreadable(&file, &e),
        };
        let mut r = Body::from(body).into_response();
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(content_type(rel)),
        );
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(if rel.starts_with(STATIC_PREFIX) {
                CACHE_IMMUTABLE
            } else {
                CACHE_REVALIDATE
            }),
        );
        h.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
        if let Some(enc) = encoding {
            h.insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_static(enc.token()),
            );
        }
        marked(r)
    }
}

fn marked(mut r: Response) -> Response {
    r.extensions_mut().insert(UiResponse);
    r
}

fn unreadable(rel: &str, e: &std::io::Error) -> Response {
    tracing::error!(file = rel, error = %e, "cannot read a dashboard file");
    ApiError::http(StatusCode::INTERNAL_SERVER_ERROR, None).into_response()
}

/// The request path as decoded segments; `None` for anything that is not a
/// plain relative name (`.`, `..`, separators, NUL, bad escapes).
fn segments(path: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for raw in path.split('/').filter(|s| !s.is_empty()) {
        let s = percent_decode(raw)?;
        if s == "." || s == ".." || s.contains(['/', '\\', '\0']) {
            return None;
        }
        out.push(s);
    }
    (!out.is_empty()).then_some(out)
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A fresh CSP nonce (128 random bits, base64).
fn new_nonce() -> String {
    base64::engine::general_purpose::STANDARD.encode(uuid::Uuid::new_v4().as_bytes())
}

/// The page with `nonce` on every `<script>` and on script preloads
/// (`<link rel="modulepreload">`, `<link … as="script">`). Script bodies and
/// comments are skipped, so only real tags change. The export is our own
/// build output; nothing user-supplied is in it.
#[must_use]
pub fn add_nonce(html: &[u8], nonce: &str) -> Vec<u8> {
    let attr = format!(" nonce=\"{nonce}\"");
    let mut out = Vec::with_capacity(html.len() + 64 * attr.len());
    let mut i = 0;
    while i < html.len() {
        let Some(lt) = find(html, i, b"<") else {
            break;
        };
        out.extend_from_slice(&html[i..lt]);
        let rest = &html[lt..];
        if rest.starts_with(b"<!--") {
            let end = find(html, lt + 4, b"-->").map_or(html.len(), |e| e + 3);
            out.extend_from_slice(&html[lt..end]);
            i = end;
        } else if tag_is(rest, b"<script") {
            let open_end = find(html, lt, b">").map_or(html.len(), |e| e + 1);
            out.extend_from_slice(b"<script");
            out.extend_from_slice(attr.as_bytes());
            out.extend_from_slice(&html[lt + 7..open_end]);
            // The body runs to `</script` (case-insensitive).
            let close = find_ci(html, open_end, b"</script").unwrap_or(html.len());
            out.extend_from_slice(&html[open_end..close]);
            i = close;
            if close < html.len() {
                out.extend_from_slice(&html[close..close + 8]);
                i = close + 8;
            }
        } else if tag_is(rest, b"<link") {
            let end = find(html, lt, b">").map_or(html.len(), |e| e + 1);
            let tag = &html[lt..end];
            let script =
                contains_ci(tag, b"as=\"script\"") || contains_ci(tag, b"rel=\"modulepreload\"");
            out.extend_from_slice(b"<link");
            if script {
                out.extend_from_slice(attr.as_bytes());
            }
            out.extend_from_slice(&html[lt + 5..end]);
            i = end;
        } else {
            out.push(b'<');
            i = lt + 1;
        }
    }
    if i < html.len() {
        out.extend_from_slice(&html[i..]);
    }
    out
}

fn tag_is(rest: &[u8], name: &[u8]) -> bool {
    rest.len() > name.len()
        && rest[..name.len()].eq_ignore_ascii_case(name)
        && matches!(rest[name.len()], b' ' | b'>' | b'\t' | b'\n' | b'\r' | b'/')
}

fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn find_ci(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|p| p + from)
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    find_ci(hay, 0, needle).is_some()
}

/// The page's Content-Security-Policy (formerly `web/src/proxy.ts`): no
/// script without this response's nonce (`'strict-dynamic'` lets those
/// load the rest), no `eval`, same-origin WebSockets for job streams and
/// terminals. Styles keep `'unsafe-inline'` (React style attributes).
/// `form-action` allows https targets: registering a GitHub App posts its
/// manifest to GitHub (or a GitHub Enterprise Server).
#[must_use]
pub fn content_security_policy(headers: &HeaderMap, nonce: &str) -> String {
    let https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("https"));
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    // 'self' does not match ws: in every browser.
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:[]-".contains(&b));
    let sockets = if host_ok {
        format!(" {}://{host}", if https { "wss" } else { "ws" })
    } else {
        String::new()
    };
    let mut policy = vec![
        "default-src 'self'".to_owned(),
        format!("script-src 'self' 'nonce-{nonce}' 'strict-dynamic'"),
        "style-src 'self' 'unsafe-inline'".to_owned(),
        "img-src 'self' blob: data:".to_owned(),
        "font-src 'self'".to_owned(),
        format!("connect-src 'self'{sockets}"),
        "object-src 'none'".to_owned(),
        "base-uri 'self'".to_owned(),
        "form-action 'self' https:".to_owned(),
        "frame-ancestors 'none'".to_owned(),
    ];
    if https {
        policy.push("upgrade-insecure-requests".to_owned());
    }
    policy.join("; ")
}

/// A precompressed encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Br,
    Gzip,
}

impl Encoding {
    fn extension(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gz",
        }
    }
    fn token(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// The best precompressed encoding the client accepts (`q=0` refuses) and
/// that exists, brotli first.
fn accepted_encoding(headers: &HeaderMap, exists: impl Fn(Encoding) -> bool) -> Option<Encoding> {
    let accept = headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let accepts = |token: &str| {
        accept.split(',').any(|item| {
            let mut parts = item.split(';').map(str::trim);
            let name = parts.next().unwrap_or_default();
            let refused = parts.any(|p| {
                p.strip_prefix("q=")
                    .and_then(|q| q.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            });
            name.eq_ignore_ascii_case(token) && !refused
        })
    };
    [Encoding::Br, Encoding::Gzip]
        .into_iter()
        .find(|&enc| accepts(enc.token()) && exists(enc))
}

fn content_type(rel: &str) -> &'static str {
    let ext = rel.rsplit_once('.').map_or("", |(_, e)| e);
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        // Client-navigation payloads: Next.js accepts text/plain from a
        // static export.
        "txt" => "text/plain; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::middleware;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    /// A small export: pages, a route with an id (and one nested under it),
    /// a static sibling of a dynamic segment, payloads and assets.
    fn export() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let page = |title: &str| {
            format!(
                "<!DOCTYPE html><html><head><link rel=\"preload\" as=\"script\" href=\"/_next/static/chunks/a.js\"/>\
                 <link rel=\"stylesheet\" href=\"/_next/static/chunks/a.css\"/>\
                 <script src=\"/_next/static/chunks/a.js\" async=\"\"></script></head><body><!-- <script>not a tag</script> -->\
                 <h1>{title}</h1><script>self.__next_f.push([1,\"\\u003cscript\\u003e\"])</script></body></html>"
            )
        };
        for (rel, body) in [
            ("404.html", page("Not found")),
            ("projects.html", page("Projects")),
            ("projects.txt", "payload projects".into()),
            ("projects/approvals.html", page("Approvals")),
            ("projects/_.html", page("Project")),
            ("projects/_.txt", "payload project".into()),
            ("projects/_/activity.html", page("Activity")),
            ("projects/_/__next.project.txt", "segment".into()),
            ("projects/approvals/_.html", page("Request")),
            ("_next/static/chunks/a.js", "console.log(1)".into()),
            ("_next/static/chunks/a.js.br", "brotli".into()),
            ("_next/static/chunks/a.js.gz", "gzip".into()),
            ("_next/static/chunks/a.css", "body{}".into()),
        ] {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        dir
    }

    fn router(dir: &Path) -> Router {
        let ui = Arc::new(Ui::load(dir).unwrap().unwrap());
        Router::new()
            .fallback(move |req: Request| ui.clone().serve(req))
            .layer(middleware::from_fn(super::super::problem_safety_net))
    }

    async fn get(
        dir: &Path,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
        let mut req = Request::get(uri);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let res = router(dir)
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    fn h1(body: &str) -> &str {
        body.split("<h1>")
            .nth(1)
            .and_then(|s| s.split("</h1>").next())
            .unwrap()
    }

    #[tokio::test]
    async fn deep_links_fall_back_to_the_placeholder_page() {
        let dir = export();
        let d = dir.path();
        for (uri, title) in [
            ("/projects", "Projects"),
            ("/projects/", "Projects"),
            ("/projects/0198c1f0-aaaa-7000-8000-000000000001", "Project"),
            ("/projects/abc?environment=prod&resource=web", "Project"),
            ("/projects/abc/activity", "Activity"),
            // A static segment beats the placeholder, at any depth.
            ("/projects/approvals", "Approvals"),
            ("/projects/approvals/req-1", "Request"),
            ("/projects/%61pprovals", "Approvals"),
        ] {
            let (status, headers, body) = get(d, uri, &[]).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(h1(&body), title, "{uri}");
            assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        }
        // Client navigation payloads take the same fallback.
        let (status, headers, body) = get(d, "/projects/abc.txt?_rsc=1", &[]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "payload project"));
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        let (status, _, body) = get(d, "/projects/abc/__next.project.txt", &[]).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "segment"));
        let (_, _, body) = get(d, "/projects.txt", &[]).await;
        assert_eq!(body, "payload projects");
    }

    #[tokio::test]
    async fn unknown_paths_get_the_404_page_not_a_problem() {
        let dir = export();
        for uri in [
            "/nope",
            "/projects/abc/nope",
            "/projects/abc/activity/more",
            "/..",
            "/a/../404.html",
            "/%2e%2e/x",
            "/x%00",
        ] {
            let (status, headers, body) = get(dir.path(), uri, &[]).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(h1(&body), "Not found", "{uri}");
            assert!(
                headers.contains_key(header::CONTENT_SECURITY_POLICY),
                "{uri}"
            );
        }
        // Assets never fall back (to a placeholder or to HTML).
        let (status, headers, _) = get(dir.path(), "/_next/static/chunks/missing.js", &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        let (status, _, _) = get(dir.path(), "/_next/static/chunks/_.js", &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn root_redirects_to_projects() {
        let dir = export();
        let (status, headers, _) = get(dir.path(), "/", &[]).await;
        assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(headers[header::LOCATION], "/projects");
    }

    #[tokio::test]
    async fn pages_get_a_fresh_nonce_on_every_script_matching_the_policy() {
        let dir = export();
        let headers = [
            ("host", "panel.example.com"),
            ("x-forwarded-proto", "https"),
        ];
        let (_, h, body) = get(dir.path(), "/projects/abc", &headers).await;
        let csp = h[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_owned();
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .and_then(|s| s.split('\'').next())
            .unwrap()
            .to_owned();
        assert!(nonce.len() >= 22, "{nonce}");
        assert_eq!(
            csp,
            format!(
                "default-src 'self'; script-src 'self' 'nonce-{nonce}' 'strict-dynamic'; \
                 style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; font-src 'self'; \
                 connect-src 'self' wss://panel.example.com; object-src 'none'; base-uri 'self'; \
                 form-action 'self' https:; frame-ancestors 'none'; upgrade-insecure-requests"
            )
        );
        assert!(!csp.contains("unsafe-inline' 'strict") && !csp.contains("unsafe-eval"));
        let attr = format!("nonce=\"{nonce}\"");
        // Both script tags and the script preload; not the stylesheet, not
        // the commented-out tag, not script text.
        assert_eq!(body.matches(&attr).count(), 3, "{body}");
        assert_eq!(
            body.matches(&format!("<script {attr}")).count(),
            2,
            "{body}"
        );
        assert!(body.contains(&format!("<script {attr} src=")), "{body}");
        assert!(
            body.contains(&format!("<link {attr} rel=\"preload\" as=\"script\"")),
            "{body}"
        );
        assert!(body.contains("<link rel=\"stylesheet\""), "{body}");
        assert!(
            body.contains("<!-- <script>not a tag</script> -->"),
            "{body}"
        );
        assert!(body.contains(r#"push([1,"\u003cscript\u003e"])"#), "{body}");
        assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(h[header::CACHE_CONTROL], CACHE_REVALIDATE);
        // Plain HTTP: ws:, no upgrade.
        let (_, h2, body2) = get(dir.path(), "/projects", &[("host", "localhost:3100")]).await;
        let csp2 = h2[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(
            csp2.contains("connect-src 'self' ws://localhost:3100;"),
            "{csp2}"
        );
        assert!(!csp2.contains("upgrade-insecure-requests"));
        assert!(!csp2.contains(&nonce), "a nonce is never reused");
        assert!(!body2.contains(&attr));
        // A Host header that could inject into the policy is left out.
        let (_, h3, _) = get(
            dir.path(),
            "/projects",
            &[("host", "evil.com; script-src *")],
        )
        .await;
        assert!(
            h3[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("connect-src 'self';")
        );
    }

    #[tokio::test]
    async fn hashed_assets_are_immutable_and_precompressed() {
        let dir = export();
        let d = dir.path();
        let (status, h, body) = get(
            d,
            "/_next/static/chunks/a.js",
            &[("accept-encoding", "gzip, br")],
        )
        .await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "brotli"));
        assert_eq!(h[header::CONTENT_ENCODING], "br");
        assert_eq!(h[header::CACHE_CONTROL], CACHE_IMMUTABLE);
        assert_eq!(h[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
        assert_eq!(h[header::VARY], "accept-encoding");
        let (_, h, body) = get(
            d,
            "/_next/static/chunks/a.js",
            &[("accept-encoding", "gzip, br;q=0")],
        )
        .await;
        assert_eq!(
            (body.as_str(), &h[header::CONTENT_ENCODING]),
            ("gzip", &HeaderValue::from_static("gzip"))
        );
        let (_, h, body) = get(d, "/_next/static/chunks/a.js", &[]).await;
        assert_eq!(body, "console.log(1)");
        assert!(!h.contains_key(header::CONTENT_ENCODING));
        // No precompressed copy: as is (the router's compression layer
        // compresses it on the way out).
        let (_, h, body) = get(
            d,
            "/_next/static/chunks/a.css",
            &[("accept-encoding", "br")],
        )
        .await;
        assert_eq!(body, "body{}");
        assert!(!h.contains_key(header::CONTENT_ENCODING));
        // Payloads are not content-hashed.
        let (_, h, _) = get(d, "/projects.txt", &[]).await;
        assert_eq!(h[header::CACHE_CONTROL], CACHE_REVALIDATE);
    }

    #[tokio::test]
    async fn only_get_and_head() {
        let dir = export();
        let res = router(dir.path())
            .oneshot(Request::post("/projects").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(res.headers()[header::ALLOW], "GET, HEAD");
    }

    #[test]
    fn missing_root_means_no_dashboard_and_a_wrong_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Ui::load(&dir.path().join("absent")).unwrap().is_none());
        assert!(Ui::load(dir.path()).is_err(), "no 404.html");
    }

    #[test]
    fn api_paths_are_never_the_dashboards() {
        assert!(is_api_path("/api"));
        assert!(is_api_path("/api/v1/health"));
        assert!(!is_api_path("/apiary"));
        assert!(!is_api_path("/projects"));
    }
}
