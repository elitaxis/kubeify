//! The "no site here" page (decision n65).
//!
//! A host name pointed at a Kubeify server that nothing is linked to used to
//! get Traefik's plain `404 page not found`. Every Traefik Kubeify runs on a
//! Docker host — the edge on every server and, on a control-plane host, the
//! installer's Traefik — has a lowest-priority catch-all router
//! ([`kubeify_core::routing::traefik::not_found_routing`]) to this
//! responder, which answers `404` with a small self-contained page naming
//! the requested host.
//!
//! ```text
//!   client ─▶ kubeify-edge :80/:443 ── no router matched the host name
//!               └─ kubeify-not-found (priority 1) ─▶ 127.0.0.1:9181
//!                    (a socket the agent opened inside the edge's own
//!                     network namespace) ─▶ 404 + page
//! ```
//!
//! **Where it listens.** The agent opens the listening socket *inside the
//! network namespace of the Traefik container* ([`bind_in_netns`]: a
//! short-lived thread joins the namespace with `setns(2)`, binds
//! `127.0.0.1:9181` and exits; the socket stays in that namespace). Only
//! that container's own processes can connect: nothing is published on the
//! host, no firewall rule changes, no container or image is added, and the
//! page keeps working with every firewall backend and without a mesh. A
//! container restart gives it a new namespace, so [`run`] re-checks every
//! few seconds (and at once when the agent recreated the edge) and binds
//! again; meanwhile unknown names answer 502 for a moment.
//!
//! **Only once it works.** The catch-all goes into the edge's files only
//! after a socket was bound successfully on this host ([`available`]): an
//! agent that cannot join namespaces (not root, Docker in a VM, a different
//! PID namespace than Docker's) leaves Traefik's own 404 in place instead
//! of turning unknown names into 502s. The process found through Docker's
//! PID is checked to belong to the container (its cgroup names the
//! container's ID) before its namespace is used. The check and the
//! namespace go through one handle on that process ([`ProcHandle`]: a
//! pidfd plus its `/proc` directory), so a PID reused in between cannot
//! put the socket into an unrelated process's namespace; the container is
//! confirmed again before the route is installed.
//!
//! **The response** is the same for every method and path: `404`,
//! `text/html`, `Cache-Control: no-store`, a CSP that allows nothing but
//! the inline style, no `Server` header, no version, no instance or panel
//! name. The host name comes from the request's `Host` header and is
//! printed only when it is a plain host name, HTML-escaped.
//!
//! **HTTPS** (decision n92). Names visitors ask for are reported to the
//! control plane ([`Pages`], [`report`]), which orders a certificate for
//! those whose DNS points here. Once the edge has a certificate browsers
//! trust for a name, a plain HTTP visit is redirected to HTTPS (`302`, never
//! cached: the name may get a site tomorrow); before that the page is
//! served over HTTP, not behind a certificate warning.
//!
//! **Bounded.** 64 connections at once (Traefik also rate-limits the
//! catch-all per client address), request heads up to 8 KiB read within
//! 5 s, one request per connection.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use std::os::fd::OwnedFd;

use bollard::Docker;
use kubeify_core::deploy::naming;
use kubeify_core::routing::traefik as render;
use rustix::fs::{Mode, OFlags};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

/// Largest request head read.
const MAX_HEAD: usize = 8192;
/// Time Traefik has to send a request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Time to write the answer.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Connections served at once (all namespaces together).
const MAX_CONNECTIONS: usize = 64;
/// How often [`run`] checks the containers' namespaces.
const POLL: Duration = Duration::from_secs(5);
/// How often [`run`] looks for the installer's Traefik.
const CP_LOOKUP: Duration = Duration::from_secs(60);
/// Longest host name printed on the page.
const MAX_HOST: usize = 253;

/// How often seen names are reported.
const REPORT_EVERY: Duration = Duration::from_secs(2);
/// A name is reported once per this long.
const REPORT_AGAIN: Duration = Duration::from_secs(3600);
/// Names reported per [`REPORT_AGAIN`] (scanners send made-up ones).
const MAX_REPORTED: usize = 200;
/// Names in one report (the control plane reads no more).
const REPORT_BATCH: usize = 32;

/// Set once a socket was bound in a Traefik's namespace on this host.
static AVAILABLE: AtomicBool = AtomicBool::new(false);
/// Wakes [`run`] (the agent just (re)created the edge).
static KICK: Notify = Notify::const_new();

/// Whether the responder works on this host: the edge's files then carry
/// the catch-all (`kubeify-not-found.yml`).
#[must_use]
pub fn available() -> bool {
    AVAILABLE.load(Ordering::Relaxed)
}

/// What the responder shares with the rest of the agent: the edge's
/// certificates and the names to report.
#[derive(Debug, Clone)]
pub struct Pages {
    edge_dir: Arc<PathBuf>,
    seen: Arc<Mutex<Seen>>,
}

#[derive(Debug, Default)]
struct Seen {
    since: Option<Instant>,
    /// Names seen since then (reported or waiting).
    known: HashSet<String>,
    waiting: BTreeSet<String>,
}

impl Seen {
    fn add(&mut self, host: &str, now: Instant) {
        if self
            .since
            .is_none_or(|t| now.duration_since(t) >= REPORT_AGAIN)
        {
            self.since = Some(now);
            // What still waits counts against the new hour.
            self.known = self.waiting.iter().cloned().collect();
        }
        if self.known.len() < MAX_REPORTED && self.known.insert(host.to_owned()) {
            self.waiting.insert(host.to_owned());
        }
    }

    fn take(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        while out.len() < REPORT_BATCH {
            let Some(h) = self.waiting.pop_first() else {
                break;
            };
            out.push(h);
        }
        out
    }
}

impl Pages {
    /// For the edge whose state is in `edge_dir`.
    #[must_use]
    pub fn new(edge_dir: PathBuf) -> Self {
        Self {
            edge_dir: Arc::new(edge_dir),
            seen: Arc::default(),
        }
    }

    /// Remembers that a visitor asked for `host`.
    fn saw(&self, host: &str) {
        if let Ok(mut s) = self.seen.lock() {
            s.add(host, Instant::now());
        }
    }

    /// Whether the edge serves `host` with a certificate browsers trust.
    async fn trusts(&self, host: &str) -> bool {
        let dir = self.edge_dir.clone();
        let host = host.to_owned();
        tokio::task::spawn_blocking(move || {
            crate::tls_store::edge_state(&dir)
                .trusts(&host, time::OffsetDateTime::now_utc().unix_timestamp())
        })
        .await
        .unwrap_or(false)
    }
}

/// Reports the names visitors asked for until `stop`, while `connected`
/// (they wait here meanwhile, [`MAX_REPORTED`] at most).
pub async fn report(
    pages: Pages,
    connected: impl Fn() -> bool,
    send: impl Fn(Vec<String>),
    stop: CancellationToken,
) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(REPORT_EVERY) => {}
        }
        if !connected() {
            continue;
        }
        let hosts = pages.seen.lock().map(|mut s| s.take()).unwrap_or_default();
        if !hosts.is_empty() {
            send(hosts);
        }
    }
}

/// Asks [`run`] to check the namespaces now (after the edge was
/// recreated).
pub fn kick() {
    KICK.notify_one();
}

/// The value of a request header.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .skip(1)
        .take_while(|l| !l.is_empty())
        .find_map(|l| {
            let (n, value) = l.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
}

/// Where a plain HTTP request for a page goes over HTTPS: `None` when it
/// already came over HTTPS (Traefik's `X-Forwarded-Proto`), through a CDN
/// or a proxy that says so (which ends the visitor's HTTPS and may itself use HTTP here: a redirect
/// would loop), or is not a page visit.
#[must_use]
pub fn https_location(head: &str) -> Option<String> {
    let mut line = head.split("\r\n").next()?.split(' ');
    let (method, path) = (line.next()?, line.next()?);
    if !matches!(method, "GET" | "HEAD")
        || !path.starts_with('/')
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || header(head, "x-forwarded-proto") != Some("http")
        || header(head, "cf-connecting-ip").is_some()
        || header(head, "cf-ray").is_some()
        || header(head, "cdn-loop").is_some()
        || header(head, "via").is_some()
    {
        return None;
    }
    Some(format!("https://{}{path}", requested_host(head)?))
}

/// The redirect to `location`.
#[must_use]
pub fn redirect(location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 302 Found\r\n\
         Location: {location}\r\n\
         Content-Length: 0\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Robots-Tag: noindex\r\n\
         Connection: close\r\n\r\n"
    )
    .into_bytes()
}

/// The host name a request asked for (from its `Host` header): lowercase,
/// without port, `None` unless it is a plain DNS name or a literal address.
#[must_use]
pub fn requested_host(head: &str) -> Option<String> {
    let value = header(head, "host")?;
    let host = if let Some(rest) = value.strip_prefix('[') {
        // [v6]:port
        &value[..=rest.find(']')? + 1]
    } else {
        match value.rsplit_once(':') {
            Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => value,
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ok = !host.is_empty()
        && host.len() <= MAX_HOST
        && host.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'[' | b']' | b':')
        });
    ok.then_some(host)
}

/// Escapes text for HTML element content and attribute values.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The page (Swiss monochrome, `docs/design-options/01-mono`; system fonts
/// after Geist, no external assets, light and dark).
#[must_use]
pub fn page(host: Option<&str>) -> String {
    let at = host.map_or_else(
        || "this address".to_owned(),
        |h| format!("<span class=\"host\">{}</span>", escape_html(h)),
    );
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Site not found</title>
<style>
:root{{color-scheme:light dark;--bg:#FCFCFB;--text:#121212;--muted:#52524E;--faint:#6E6E69;--line:#E7E7E4}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0F0F0E;--text:#EDEDEA;--muted:#ACACA7;--faint:#8A8A85;--line:#262624}}}}
*{{box-sizing:border-box;margin:0}}
html{{height:100%}}
body{{min-height:100%;display:flex;align-items:center;justify-content:center;padding:32px 16px;background:var(--bg);color:var(--text);font:15px/24px "Geist",ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}}
main{{width:100%;max-width:480px}}
.code{{padding-bottom:16px;margin-bottom:24px;border-bottom:1px solid var(--line);color:var(--faint);font:12px/16px "Geist Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}}
h1{{margin-bottom:8px;font-size:24px;line-height:32px;font-weight:600;letter-spacing:-0.01em}}
p{{color:var(--muted)}}
.host{{color:var(--text);font-family:"Geist Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:14px;overflow-wrap:anywhere}}
</style>
</head>
<body>
<main>
<p class="code">404</p>
<h1>This site doesn't exist</h1>
<p>No site is set up at {at}.</p>
</main>
</body>
</html>
"#
    )
}

/// The full answer to a request head.
#[must_use]
pub fn response(head: &str) -> Vec<u8> {
    let head_only = head.starts_with("HEAD ");
    let body = page(requested_host(head).as_deref());
    let mut out = format!(
        "HTTP/1.1 404 Not Found\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Robots-Tag: noindex\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(end + 4);
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
    }
}

/// The answer to a request: the page, or a redirect to it over HTTPS.
async fn answer(head: &str, pages: &Pages) -> Vec<u8> {
    let Some(host) = requested_host(head) else {
        return response(head);
    };
    pages.saw(&host);
    match https_location(head) {
        Some(to) if pages.trusts(&host).await => redirect(&to),
        _ => response(head),
    }
}

async fn handle(mut stream: TcpStream, pages: Pages) {
    let Ok(Some(head)) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream)).await else {
        return;
    };
    let answer = answer(&head, &pages).await;
    let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(&answer).await?;
        stream.shutdown().await?;
        // Read what is left of a request body briefly, so closing does not
        // reset the connection before the answer arrived.
        let mut sink = [0u8; 4096];
        let mut left: usize = 1 << 20;
        while left > 0 {
            let n = stream.read(&mut sink).await?;
            if n == 0 {
                break;
            }
            left = left.saturating_sub(n);
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
}

/// Serves the page on `listener` until `stop`.
pub async fn serve(listener: TcpListener, pages: Pages, stop: CancellationToken) {
    static SLOTS: Semaphore = Semaphore::const_new(MAX_CONNECTIONS);
    loop {
        let permit = tokio::select! {
            () = stop.cancelled() => return,
            p = SLOTS.acquire() => match p { Ok(p) => p, Err(_) => return },
        };
        let accepted = tokio::select! {
            () = stop.cancelled() => return,
            a = listener.accept() => a,
        };
        match accepted {
            Ok((stream, _)) => {
                let pages = pages.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle(stream, pages).await;
                });
            }
            Err(e) => {
                tracing::debug!(error = %e, "not-found responder: accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// A handle on one process, so everything read about it is about the same
/// process even if its PID is reused meanwhile (Sol R1 #10): a pidfd
/// (Linux 5.8 and later) and its `/proc/<pid>` directory, whose files are
/// opened relative to it. The directory is opened while the pidfd's
/// process is alive (checked after), so both name the same process; on
/// older kernels the directory alone pins it (its files fail once that
/// process is gone, whoever gets the PID next).
#[derive(Debug)]
pub struct ProcHandle {
    pid: i64,
    pidfd: Option<OwnedFd>,
    dir: OwnedFd,
}

impl ProcHandle {
    /// Opens a handle on `pid`.
    ///
    /// # Errors
    ///
    /// No such process (or it exited while the handle was opened).
    pub fn open(pid: i64) -> std::io::Result<Self> {
        let raw = i32::try_from(pid)
            .ok()
            .filter(|p| *p > 0)
            .and_then(rustix::process::Pid::from_raw)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid PID"))?;
        let pidfd = rustix::process::pidfd_open(raw, rustix::process::PidfdFlags::empty()).ok();
        let dir = rustix::fs::open(
            format!("/proc/{pid}"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let h = Self { pid, pidfd, dir };
        if !h.alive() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("process {pid} exited"),
            ));
        }
        Ok(h)
    }

    /// The PID it was opened for.
    #[must_use]
    pub const fn pid(&self) -> i64 {
        self.pid
    }

    /// The process still runs (a pidfd turns readable when it exits;
    /// without one, its `/proc` files are gone).
    #[must_use]
    pub fn alive(&self) -> bool {
        match &self.pidfd {
            Some(fd) => {
                let mut fds = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
                let zero = rustix::event::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                matches!(rustix::event::poll(&mut fds, Some(&zero)), Ok(0))
            }
            None => self.open_file("ns/net").is_ok(),
        }
    }

    fn open_file(&self, name: &str) -> std::io::Result<OwnedFd> {
        Ok(rustix::fs::openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    }

    /// Its cgroup membership (`/proc/<pid>/cgroup`).
    ///
    /// # Errors
    ///
    /// The process is gone.
    pub fn cgroup(&self) -> std::io::Result<String> {
        use std::io::Read as _;
        let mut s = String::new();
        std::fs::File::from(self.open_file("cgroup")?).read_to_string(&mut s)?;
        Ok(s)
    }

    /// Its network namespace (`/proc/<pid>/ns/net`) and that namespace's
    /// identity (device and inode).
    ///
    /// # Errors
    ///
    /// The process is gone.
    pub fn netns(&self) -> std::io::Result<(OwnedFd, (u64, u64))> {
        let fd = self.open_file("ns/net")?;
        let id = ns_id(&fd)?;
        Ok((fd, id))
    }
}

/// The identity (device and inode) of a namespace file.
fn ns_id(fd: &OwnedFd) -> std::io::Result<(u64, u64)> {
    let st = rustix::fs::fstat(fd)?;
    #[allow(clippy::useless_conversion)]
    Ok((u64::from(st.st_dev), u64::from(st.st_ino)))
}

/// Binds `addr` inside the network namespace `ns` (a `/proc/<pid>/ns/net`
/// file, opened through a [`ProcHandle`]). A dedicated thread joins it,
/// binds and exits, so no other work runs there.
pub fn bind_in_netns(ns: OwnedFd, addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    std::thread::Builder::new()
        .name("kubeify-netns-bind".into())
        .spawn(move || {
            rustix::thread::move_into_link_name_space(
                std::os::fd::AsFd::as_fd(&ns),
                Some(rustix::thread::LinkNameSpaceType::Network),
            )?;
            let l = std::net::TcpListener::bind(addr)?;
            l.set_nonblocking(true)?;
            Ok(l)
        })?
        .join()
        .map_err(|_| std::io::Error::other("the bind thread panicked"))?
}

/// The identity of a process's network namespace (device and inode).
fn netns_id(pid: i64) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(format!("/proc/{pid}/ns/net")).ok()?;
    Some((m.dev(), m.ino()))
}

/// Whether process `pid` (as this agent sees it) belongs to container `id`:
/// its cgroup path names the container. A different PID namespace than
/// Docker's would otherwise pick an unrelated process.
#[must_use]
pub fn pid_is_container(cgroup: &str, id: &str) -> bool {
    id.len() >= 12 && cgroup.lines().any(|l| l.contains(id))
}

/// One bound socket.
struct Binding {
    container_id: String,
    netns: (u64, u64),
    /// The process whose namespace it is in.
    process: ProcHandle,
    stop: CancellationToken,
}

/// A container to serve: its name and, for the installer's Traefik, the
/// directory its dynamic files go to.
#[derive(Clone)]
struct Target {
    name: String,
    cp_dynamic: Option<PathBuf>,
}

struct Supervisor {
    pages: Pages,
    bound: HashMap<String, Binding>,
    warned: HashMap<String, String>,
    cp: Option<Target>,
    cp_checked: Option<Instant>,
}

impl Supervisor {
    fn new(pages: Pages) -> Self {
        Self {
            pages,
            bound: HashMap::new(),
            warned: HashMap::new(),
            cp: None,
            cp_checked: None,
        }
    }

    async fn tick(&mut self, docker: &Docker, stop: &CancellationToken, kicked: bool) {
        if kicked || self.cp_checked.is_none_or(|t| t.elapsed() >= CP_LOOKUP) {
            self.cp_checked = Some(Instant::now());
            self.cp = crate::docker::edge::control_plane_traefik(docker)
                .await
                .map(|c| Target {
                    name: c.name,
                    cp_dynamic: Some(c.config_dir.join("dynamic")),
                });
        }
        let mut targets = vec![Target {
            name: naming::EDGE_CONTAINER.to_owned(),
            cp_dynamic: None,
        }];
        targets.extend(self.cp.clone());
        self.bound
            .retain(|name, _| targets.iter().any(|t| &t.name == name));
        for t in targets {
            match self.ensure(docker, &t, stop).await {
                Ok(fresh) => {
                    self.warned.remove(&t.name);
                    // The container may have been replaced while binding:
                    // install the route only for the one bound now.
                    if fresh && self.confirm(docker, &t).await {
                        self.install(docker, &t).await;
                    }
                }
                Err(why) => {
                    if let Some(b) = self.bound.remove(&t.name) {
                        b.stop.cancel();
                    }
                    if self.warned.get(&t.name) != Some(&why) {
                        tracing::info!(container = %t.name, reason = %why,
                            "the not-found page is not served there");
                        self.warned.insert(t.name.clone(), why);
                    }
                }
            }
        }
    }

    /// Makes sure a socket listens in `t`'s current namespace. `Ok(true)`
    /// when one was bound now, `Ok(false)` when it already was or the
    /// container is not running.
    async fn ensure(
        &mut self,
        docker: &Docker,
        t: &Target,
        stop: &CancellationToken,
    ) -> Result<bool, String> {
        let Ok(info) = docker
            .inspect_container(
                &t.name,
                None::<bollard::query_parameters::InspectContainerOptions>,
            )
            .await
        else {
            if let Some(b) = self.bound.remove(&t.name) {
                b.stop.cancel();
            }
            return Ok(false);
        };
        let id = info.id.clone().unwrap_or_default();
        let state = info.state.as_ref();
        let pid = state.and_then(|s| s.pid).unwrap_or(0);
        if state.and_then(|s| s.running) != Some(true) || pid <= 0 {
            if let Some(b) = self.bound.remove(&t.name) {
                b.stop.cancel();
            }
            return Ok(false);
        }
        if self.bound.get(&t.name).is_some_and(|b| {
            b.container_id == id
                && b.process.pid() == pid
                && b.process.alive()
                && netns_id(pid) == Some(b.netns)
        }) {
            return Ok(false);
        }
        // One handle for the check and the namespace: a PID reused after
        // Docker named it cannot slip in between.
        let process =
            ProcHandle::open(pid).map_err(|e| format!("cannot open process {pid}: {e}"))?;
        let cgroup = process.cgroup().unwrap_or_default();
        if !pid_is_container(&cgroup, &id) {
            return Err(format!(
                "process {pid} is not the container's (the agent does not share Docker's process namespace)"
            ));
        }
        let (ns, netns) = process
            .netns()
            .map_err(|e| format!("cannot open the network namespace of process {pid}: {e}"))?;
        let addr: SocketAddr = render::NOT_FOUND_ADDR.parse().map_err(|e| format!("{e}"))?;
        let listener = tokio::task::spawn_blocking(move || bind_in_netns(ns, addr))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("binding {addr} in the container's network namespace: {e}"))?;
        // The namespace may have changed while binding (a restart): the
        // next check binds again.
        let listener = TcpListener::from_std(listener).map_err(|e| e.to_string())?;
        if let Some(old) = self.bound.remove(&t.name) {
            old.stop.cancel();
        }
        let child = stop.child_token();
        tokio::spawn(serve(listener, self.pages.clone(), child.clone()));
        self.bound.insert(
            t.name.clone(),
            Binding {
                container_id: id,
                netns,
                process,
                stop: child,
            },
        );
        AVAILABLE.store(true, Ordering::Relaxed);
        Ok(true)
    }

    /// The socket bound for `t` is still in the namespace of the container
    /// Docker runs under that name now (same ID and PID, process alive).
    /// Otherwise the binding is dropped and the next check binds again.
    async fn confirm(&mut self, docker: &Docker, t: &Target) -> bool {
        let info = docker
            .inspect_container(
                &t.name,
                None::<bollard::query_parameters::InspectContainerOptions>,
            )
            .await
            .ok();
        let same = info.as_ref().is_some_and(|info| {
            let state = info.state.as_ref();
            self.bound.get(&t.name).is_some_and(|b| {
                info.id.as_deref() == Some(b.container_id.as_str())
                    && state.and_then(|s| s.running) == Some(true)
                    && state.and_then(|s| s.pid) == Some(b.process.pid())
                    && b.process.alive()
                    && b.process.netns().is_ok_and(|(_, ns)| ns == b.netns)
            })
        });
        if !same && let Some(b) = self.bound.remove(&t.name) {
            b.stop.cancel();
        }
        same
    }

    /// Puts the catch-all into `t`'s dynamic configuration.
    async fn install(&self, docker: &Docker, t: &Target) {
        let result = match &t.cp_dynamic {
            None => crate::docker::edge::install_not_found(docker)
                .await
                .map(|_| ())
                .map_err(|e| e.message),
            Some(dir) => install_control_plane(dir),
        };
        if let Err(e) = result {
            tracing::warn!(container = %t.name, error = %e, "cannot install the not-found route");
        }
    }
}

/// Writes the installer Traefik's catch-all file into `dir` (its dynamic
/// directory) when it differs.
fn install_control_plane(dir: &Path) -> Result<(), String> {
    let path = dir.join(render::NOT_FOUND_FILE);
    let body = render::to_file(&render::control_plane_not_found(render::NOT_FOUND_ADDR));
    if std::fs::read(&path).is_ok_and(|b| b == body.as_bytes()) {
        return Ok(());
    }
    let tmp = dir.join(format!(".{}.tmp", render::NOT_FOUND_FILE));
    std::fs::write(&tmp, body.as_bytes()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    }
    // The installer's Traefik runs as uid 65532 (distroless nonroot).
    let _ = std::os::unix::fs::chown(&tmp, Some(65532), Some(65532));
    std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Keeps a responder socket in the edge's (and the installer Traefik's)
/// network namespace until `stop`.
pub async fn run(rt: crate::docker::Runtime, pages: Pages, stop: CancellationToken) {
    let mut sup = Supervisor::new(pages);
    let mut kicked = true;
    loop {
        if let Ok(docker) = rt.client() {
            sup.tick(&docker, &stop, kicked).await;
        }
        kicked = tokio::select! {
            () = stop.cancelled() => break,
            () = KICK.notified() => true,
            () = tokio::time::sleep(POLL) => false,
        };
    }
    for b in sup.bound.values() {
        b.stop.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "GET /x HTTP/1.1\r\nHost: App.Example.com:443\r\nUser-Agent: t\r\n\r\n";

    #[test]
    fn the_requested_host_is_read_from_the_host_header() {
        assert_eq!(requested_host(HEAD).as_deref(), Some("app.example.com"));
        let h = |v: &str| requested_host(&format!("GET / HTTP/1.1\r\nhost: {v}\r\n\r\n"));
        assert_eq!(h("example.com.").as_deref(), Some("example.com"));
        assert_eq!(h("[2001:db8::1]:80").as_deref(), Some("[2001:db8::1]"));
        assert_eq!(h("a<b>.example.com"), None);
        assert_eq!(h(""), None);
        assert_eq!(h(&"a".repeat(254)), None);
        // No Host header (HTTP/1.0), or one only in the body.
        assert_eq!(requested_host("GET / HTTP/1.0\r\n\r\n"), None);
        assert_eq!(
            requested_host("GET / HTTP/1.1\r\nX-Host: evil\r\n\r\nHost: x\r\n"),
            None
        );
    }

    #[test]
    fn the_page_names_the_host_escaped() {
        let p = page(Some("app.example.com"));
        assert!(p.contains("<h1>This site doesn't exist</h1>"));
        assert!(p.contains("No site is set up at <span class=\"host\">app.example.com</span>."));
        assert!(p.contains("prefers-color-scheme:dark"));
        // Self-contained: no links, scripts or external resources.
        for no in ["<a ", "<script", "<link", "http://", "https://", "src="] {
            assert!(!p.contains(no), "{no}");
        }
        assert!(page(None).contains("No site is set up at this address."));
        assert_eq!(
            escape_html(r#"<x a="1">&'"#),
            "&lt;x a=&quot;1&quot;&gt;&amp;&#39;"
        );
        assert!(page(Some("<script>")).contains("&lt;script&gt;"));
    }

    #[test]
    fn the_answer_is_a_404_that_is_never_cached() {
        let r = String::from_utf8(response(HEAD)).expect("utf-8");
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(head.contains("\r\nCache-Control: no-store\r\n"));
        assert!(head.contains("\r\nContent-Type: text/html; charset=utf-8\r\n"));
        assert!(head.contains(&format!("\r\nContent-Length: {}\r\n", body.len())));
        assert!(head.contains("Content-Security-Policy: default-src 'none'"));
        assert!(!head.to_ascii_lowercase().contains("server:"));
        assert!(!r.to_ascii_lowercase().contains("kubeify"));
        assert!(!r.contains(crate::VERSION));
        assert!(body.contains("app.example.com"));
        // HEAD: the same head, no body.
        let h = String::from_utf8(response(&HEAD.replacen("GET", "HEAD", 1))).unwrap();
        assert!(h.ends_with("\r\n\r\n"));
        assert!(h.contains(&format!("Content-Length: {}", body.len())));
    }

    #[test]
    fn plain_http_visits_have_an_https_address() {
        let to = |line: &str, more: &str| {
            https_location(&format!("{line}\r\nHost: App.example.com:80\r\n{more}\r\n"))
        };
        let http = "X-Forwarded-Proto: http\r\n";
        assert_eq!(
            to("GET /a?b=%0d HTTP/1.1", http).as_deref(),
            Some("https://app.example.com/a?b=%0d")
        );
        assert!(to("HEAD / HTTP/1.1", http).is_some());
        assert_eq!(to("POST / HTTP/1.1", http), None);
        assert_eq!(to("GET http://evil.example/ HTTP/1.1", http), None);
        assert_eq!(to("GET / HTTP/1.1", ""), None);
        assert_eq!(to("GET / HTTP/1.1", "X-Forwarded-Proto: https\r\n"), None);
        // A CDN or proxy in front would loop.
        assert_eq!(
            to("GET / HTTP/1.1", &format!("{http}Via: 1.1 lb\r\n")),
            None
        );
        assert_eq!(to("GET / HTTP/1.1", &format!("{http}CF-Ray: 1\r\n")), None);
    }

    #[tokio::test]
    async fn only_names_with_a_trusted_certificate_are_redirected() {
        let dir = tempfile::tempdir().unwrap();
        let certs = crate::tls_store::edge_host_dir(dir.path());
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::write(
            certs.join("state.json"),
            r#"{"revision":1,"installed":1,"names":[],"trusted":[{"names":["gone.example.com"],"not_after":99999999999}]}"#,
        )
        .unwrap();
        let pages = Pages::new(dir.path().to_owned());
        let ask = async |host: &str| {
            let head =
                format!("GET /x HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Proto: http\r\n\r\n");
            String::from_utf8(answer(&head, &pages).await).unwrap()
        };
        let r = ask("gone.example.com").await;
        assert!(r.starts_with("HTTP/1.1 302 Found\r\n"), "{r}");
        assert!(r.contains("\r\nLocation: https://gone.example.com/x\r\n"));
        assert!(ask("new.example.com").await.starts_with("HTTP/1.1 404 "));
        // Both visits are reported, once.
        ask("new.example.com").await;
        let mut seen = pages.seen.lock().unwrap();
        assert_eq!(seen.take(), ["gone.example.com", "new.example.com"]);
        assert!(seen.take().is_empty());
    }

    #[test]
    fn reports_are_bounded_and_repeat_after_an_hour() {
        let mut s = Seen::default();
        let t = Instant::now();
        for i in 0..1000 {
            s.add(&format!("h{i}.example.com"), t);
        }
        let mut n = 0;
        loop {
            let batch = s.take().len();
            assert!(batch <= REPORT_BATCH);
            if batch == 0 {
                break;
            }
            n += batch;
        }
        assert_eq!(n, MAX_REPORTED);
        s.add("h1.example.com", t);
        assert!(s.take().is_empty());
        s.add("h1.example.com", t + REPORT_AGAIN);
        assert_eq!(s.take(), ["h1.example.com"]);
        // Nothing is sent while disconnected: still bounded, for days.
        let mut s = Seen::default();
        for day in 0..50u32 {
            for i in 0..100 {
                s.add(&format!("d{day}-{i}.example.com"), t + REPORT_AGAIN * day);
            }
        }
        assert_eq!(s.waiting.len(), MAX_REPORTED);
    }

    #[test]
    fn only_the_containers_own_process_is_used() {
        let id = "4f1c0e2d9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e";
        assert!(pid_is_container(
            &format!("0::/system.slice/docker-{id}.scope\n"),
            id
        ));
        assert!(pid_is_container(&format!("12:pids:/docker/{id}\n"), id));
        assert!(!pid_is_container("0::/user.slice/user-1000.slice\n", id));
        assert!(!pid_is_container("0::/\n", ""));
    }

    #[tokio::test]
    async fn serves_the_page_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve(
            listener,
            Pages::new(PathBuf::from("/nonexistent")),
            stop.clone(),
        ));
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"POST /api HTTP/1.1\r\nHost: gone.example.com\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("HTTP/1.1 404 Not Found\r\n"), "{out}");
        assert!(out.contains("<span class=\"host\">gone.example.com</span>"));
        // A client that never sends a full head is dropped, not answered.
        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET / HTTP/1.1\r\nHost: x").await.unwrap();
        drop(slow);
        stop.cancel();
    }

    /// The real thing: a socket bound inside a container's network
    /// namespace answers from the container's loopback, and a restart
    /// (new namespace) is noticed and bound again. Needs root in Docker's
    /// PID namespace, so it runs only with `KUBEIFY_TEST_NETNS=1` (on
    /// Docker Desktop: inside a `--privileged --pid=host` container with
    /// the Docker socket mounted).
    #[tokio::test]
    async fn binds_inside_a_containers_network_namespace() {
        if std::env::var("KUBEIFY_TEST_NETNS").as_deref() != Ok("1") {
            return;
        }
        const IMAGE: &str = "mirror.gcr.io/library/traefik:v3.5";
        let docker = crate::docker::shared_client("/var/run/docker.sock").unwrap();
        let name = format!(
            "knf-netns-{}",
            &uuid::Uuid::now_v7().simple().to_string()[20..]
        );
        docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(name.clone()),
                    platform: String::new(),
                }),
                bollard::models::ContainerCreateBody {
                    image: Some(IMAGE.into()),
                    entrypoint: Some(vec!["sleep".into(), "300".into()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        struct Rm(Docker, String);
        impl Drop for Rm {
            fn drop(&mut self) {
                let (d, n) = (self.0.clone(), self.1.clone());
                let _ = std::thread::spawn(move || {
                    tokio::runtime::Runtime::new()
                        .unwrap()
                        .block_on(crate::docker::stop_and_remove(&d, &n, 0))
                })
                .join();
            }
        }
        let _rm = Rm(docker.clone(), name.clone());
        docker
            .start_container(
                &name,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await
            .unwrap();
        let fetch = || async {
            crate::docker::exec(
                &docker,
                &name,
                vec![
                    "wget".into(),
                    "-S".into(),
                    "-T".into(),
                    "3".into(),
                    "-O".into(),
                    "-".into(),
                    "--header".into(),
                    "Host: netns.example.com".into(),
                    format!("http://{}/", render::NOT_FOUND_ADDR),
                ],
                Duration::from_secs(10),
            )
            .await
            .unwrap()
            .output
        };
        // Nothing listens there before.
        assert!(!fetch().await.contains("404 Not Found"));
        let stop = CancellationToken::new();
        let target = Target {
            name: name.clone(),
            cp_dynamic: None,
        };
        let mut sup = Supervisor::new(Pages::new(PathBuf::from("/nonexistent")));
        assert_eq!(sup.ensure(&docker, &target, &stop).await, Ok(true));
        let out = fetch().await;
        assert!(out.contains("HTTP/1.1 404 Not Found"), "{out}");
        assert!(available());
        // Already bound: nothing to do.
        assert_eq!(sup.ensure(&docker, &target, &stop).await, Ok(false));
        // A restart: new namespace, bound again.
        docker
            .restart_container(
                &name,
                Some(bollard::query_parameters::RestartContainerOptions {
                    t: Some(0),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        assert!(!fetch().await.contains("404 Not Found"));
        assert_eq!(sup.ensure(&docker, &target, &stop).await, Ok(true));
        let out = fetch().await;
        assert!(out.contains("HTTP/1.1 404 Not Found"), "{out}");
        stop.cancel();
    }

    /// Sol R1 #10: the cgroup check and the namespace go through one handle
    /// on the process; once that process is gone (its PID free for reuse)
    /// the handle reads nothing instead of another process's files.
    #[test]
    fn the_process_handle_reads_one_process_only() {
        let me = i64::from(std::process::id());
        let h = ProcHandle::open(me).unwrap();
        assert!(h.alive());
        assert_eq!(h.pid(), me);
        assert_eq!(
            h.cgroup().unwrap(),
            std::fs::read_to_string("/proc/self/cgroup").unwrap()
        );
        let (ns, id) = h.netns().unwrap();
        assert_eq!(Some(id), netns_id(me));
        // The namespace fd is what the bind thread joins (joining needs
        // CAP_SYS_ADMIN, so only as root).
        if rustix::process::geteuid().is_root() {
            let l = bind_in_netns(ns, "127.0.0.1:0".parse().unwrap()).unwrap();
            assert!(l.local_addr().unwrap().ip().is_loopback());
        }

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let h = ProcHandle::open(i64::from(child.id())).unwrap();
        assert!(h.alive());
        assert!(h.netns().is_ok());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!h.alive());
        assert!(h.netns().is_err(), "a gone process has no namespace");
        assert!(h.cgroup().is_err());
        assert!(ProcHandle::open(-1).is_err());
        assert!(ProcHandle::open(i64::from(i32::MAX) + 1).is_err());
    }
}
