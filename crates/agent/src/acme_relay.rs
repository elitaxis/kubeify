//! HTTP-01 relay on k3s nodes (Phase 6).
//!
//! The cluster's Traefik answers `/.well-known/acme-challenge/<token>` on
//! port 80 for names routed only in the cluster, but pods never reach the
//! mesh (host firewall). So each node's agent listens on
//! `<node mesh address>:8448` ([`kubeify_core::cluster::k3s::ACME_RELAY_PORT`])
//! — the one extra mesh port pods may reach — and forwards exactly one kind
//! of request to the control plane's responder over the mesh:
//!
//! - only `GET`/`HEAD /.well-known/acme-challenge/<token>` with a base64url
//!   token is forwarded; everything else answers 404 without leaving the
//!   node;
//! - only a key authorization (`<token>.<thumbprint>`, base64url and one
//!   dot) comes back; any other answer becomes 502;
//! - the request sent upstream is rebuilt from the token (no client header,
//!   body or path crosses), over HTTP/1.0 to `ip:port` literals the control
//!   plane listed (`<state>/k3s.json`, written by `K3sInstall`);
//! - bounded: 64 connections at once and 8 per source address (pods can
//!   reach the relay directly, so one pod cannot hold every slot), 4 KiB
//!   request heads read within 2 s, 5 s for the upstream steps.
//!
//! What a pod can learn through it is what any ACME CA can: the key
//! authorization of a pending challenge, public by design (RFC 8555 §8.3).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// The path prefix of HTTP-01 challenges.
pub const PREFIX: &str = "/.well-known/acme-challenge/";
/// Longest token accepted.
const MAX_TOKEN: usize = 256;
/// Largest request head read.
const MAX_HEAD: usize = 4096;
/// Largest upstream answer read.
const MAX_ANSWER: usize = 8192;
/// Per-step timeout (connecting upstream, its answer, writing back).
const TIMEOUT: Duration = Duration::from_secs(5);
/// Time a client has to send its request head (slow clients hold a slot).
const HEAD_TIMEOUT: Duration = Duration::from_secs(2);
/// Connections served at once.
const MAX_CONNECTIONS: usize = 64;
/// Connections served at once per source address.
const MAX_PER_SOURCE: usize = 6;
/// Connections served at once per source network (an IPv4 /24 — one
/// node's pod range under flannel — or an IPv6 /64): the pods of one node
/// cannot take every slot.
const MAX_PER_NETWORK: usize = 24;
/// Slots kept for sources with fewer than [`RESERVE_HOLDING`] connections
/// once the relay is this close to full: a new source (e.g. the Traefik pod
/// of another node) is still served while others hold many.
const RESERVE: usize = 16;
/// See [`RESERVE`].
const RESERVE_HOLDING: usize = 2;
/// How often the relay re-reads `k3s.json`.
const REFRESH: Duration = Duration::from_secs(15);

/// What the relay needs: where to listen and where to forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `<node mesh address>:8448`.
    pub listen: SocketAddr,
    /// The control plane's responders.
    pub upstreams: Vec<SocketAddr>,
}

/// The relay's settings from `<state>/k3s.json` (`None`: no k3s, no node
/// address or no upstream — the relay does not run).
#[must_use]
pub fn settings(state_dir: &std::path::Path) -> Option<Settings> {
    let st = crate::k3s::host_state(state_dir)?;
    let ip: IpAddr = st.node_ip?;
    let upstreams: Vec<SocketAddr> = st
        .acme_upstreams
        .iter()
        .filter_map(|u| u.parse().ok())
        .collect();
    if upstreams.is_empty() {
        return None;
    }
    Some(Settings {
        listen: SocketAddr::new(ip, kubeify_core::cluster::k3s::ACME_RELAY_PORT),
        upstreams,
    })
}

/// Whether `t` is a valid challenge token (base64url, RFC 8555 §8.1).
#[must_use]
pub fn valid_token(t: &str) -> bool {
    (1..=MAX_TOKEN).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `s` is a key authorization (`<token>.<thumbprint>`).
#[must_use]
pub fn valid_key_authorization(s: &str) -> bool {
    match s.split_once('.') {
        Some((t, p)) => valid_token(t) && valid_token(p),
        None => false,
    }
}

/// The token a request head asks for (`None`: not a challenge request).
/// Returns `(token, head_only)`.
#[must_use]
pub fn parse_request(head: &str) -> Option<(String, bool)> {
    let line = head.lines().next()?;
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => return None,
    };
    let token = target.strip_prefix(PREFIX)?;
    valid_token(token).then(|| (token.to_owned(), head_only))
}

/// Status and body of an upstream HTTP/1.x answer.
#[must_use]
pub fn parse_answer(raw: &[u8]) -> Option<(u16, String)> {
    let text = std::str::from_utf8(raw).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head
        .lines()
        .next()?
        .strip_prefix("HTTP/1.")?
        .get(2..5)?
        .parse()
        .ok()?;
    Some((status, body.trim().to_owned()))
}

fn response(status: u16, reason: &str, body: &str, head_only: bool) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

/// Asks one upstream for a token's key authorization.
async fn ask(upstream: SocketAddr, token: &str) -> Result<(u16, String), String> {
    let mut s = tokio::time::timeout(TIMEOUT, TcpStream::connect(upstream))
        .await
        .map_err(|_| "connect timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    // HTTP/1.0: no chunked answer, the server closes after it.
    let req = format!(
        "GET {PREFIX}{token} HTTP/1.0\r\nHost: {upstream}\r\nUser-Agent: kubeify-agent-acme-relay\r\nAccept: text/plain\r\n\r\n"
    );
    tokio::time::timeout(TIMEOUT, s.write_all(req.as_bytes()))
        .await
        .map_err(|_| "write timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    tokio::time::timeout(
        TIMEOUT,
        (&mut s)
            .take(u64::try_from(MAX_ANSWER).unwrap_or(8192))
            .read_to_end(&mut buf),
    )
    .await
    .map_err(|_| "answer timed out".to_owned())?
    .map_err(|e| e.to_string())?;
    parse_answer(&buf).ok_or_else(|| "not an HTTP answer".to_owned())
}

/// Serves one connection.
async fn serve(mut client: TcpStream, upstreams: Arc<Vec<SocketAddr>>) {
    let mut head = Vec::with_capacity(512);
    let read = tokio::time::timeout(HEAD_TIMEOUT, async {
        let mut buf = [0u8; 1024];
        loop {
            let n = client.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() >= MAX_HEAD {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    if !matches!(read, Ok(Ok(()))) {
        return;
    }
    let text = String::from_utf8_lossy(&head);
    let answer = match parse_request(&text) {
        None => response(404, "Not Found", "not found\n", false),
        Some((token, head_only)) => {
            let mut out = response(502, "Bad Gateway", "no responder\n", head_only);
            for u in upstreams.iter() {
                match ask(*u, &token).await {
                    Ok((200, body)) if valid_key_authorization(&body) => {
                        out = response(200, "OK", &body, head_only);
                        break;
                    }
                    Ok((404, _)) => {
                        out = response(404, "Not Found", "not found\n", head_only);
                        break;
                    }
                    Ok((status, _)) => {
                        tracing::debug!(upstream = %u, status, "HTTP-01 responder answered");
                    }
                    Err(e) => tracing::debug!(upstream = %u, error = %e, "HTTP-01 responder"),
                }
            }
            out
        }
    };
    let _ = tokio::time::timeout(TIMEOUT, client.write_all(&answer)).await;
    let _ = client.shutdown().await;
}

/// Connections in flight: in total, per source address and per source
/// network, with a reserve for sources that hold few (fair share: one
/// tenant's pods cannot hold every slot and stall other tenants'
/// certificate renewals).
#[derive(Debug, Default)]
struct Slots(std::sync::Mutex<SlotState>);

#[derive(Debug, Default)]
struct SlotState {
    total: usize,
    per_source: std::collections::HashMap<IpAddr, usize>,
    per_network: std::collections::HashMap<IpAddr, usize>,
}

/// The network a source counts against (IPv4 /24, IPv6 /64).
fn network_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::from([a, b, c, 0])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
    }
}

impl Slots {
    /// Takes a slot for `ip` (`false`: the relay is full, `ip` or its
    /// network holds its share, or only the reserve is left and `ip`
    /// already holds [`RESERVE_HOLDING`]).
    fn take(&self, ip: IpAddr) -> bool {
        let Ok(mut st) = self.0.lock() else {
            return false;
        };
        let net = network_of(ip);
        let mine = st.per_source.get(&ip).copied().unwrap_or(0);
        let ours = st.per_network.get(&net).copied().unwrap_or(0);
        if st.total >= MAX_CONNECTIONS
            || mine >= MAX_PER_SOURCE
            || ours >= MAX_PER_NETWORK
            || (st.total >= MAX_CONNECTIONS - RESERVE && mine >= RESERVE_HOLDING)
        {
            return false;
        }
        st.total += 1;
        *st.per_source.entry(ip).or_insert(0) += 1;
        *st.per_network.entry(net).or_insert(0) += 1;
        true
    }

    fn give_back(&self, ip: IpAddr) {
        let Ok(mut guard) = self.0.lock() else {
            return;
        };
        let st = &mut *guard;
        st.total = st.total.saturating_sub(1);
        for (map, key) in [
            (&mut st.per_source, ip),
            (&mut st.per_network, network_of(ip)),
        ] {
            if let Some(n) = map.get_mut(&key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(&key);
                }
            }
        }
    }
}

/// Serves `settings` until `stop`.
async fn listen(listener: TcpListener, settings: Settings, stop: CancellationToken) {
    let slots = Arc::new(Slots::default());
    let upstreams = Arc::new(settings.upstreams);
    loop {
        let (conn, peer) = tokio::select! {
            () = stop.cancelled() => return,
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(error = %e, "ACME relay accept");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let ip = peer.ip();
        if !slots.take(ip) {
            continue;
        }
        let up = upstreams.clone();
        let held = slots.clone();
        tokio::spawn(async move {
            serve(conn, up).await;
            held.give_back(ip);
        });
    }
}

/// Runs the relay whenever `<state>/k3s.json` asks for one (re-read every
/// 15 s: installs, reconfiguration, uninstall).
pub async fn run(state_dir: PathBuf, stop: CancellationToken) {
    let mut current: Option<(Settings, CancellationToken)> = None;
    loop {
        let want = settings(&state_dir);
        if current.as_ref().map(|c| &c.0) != want.as_ref() {
            if let Some((_, t)) = current.take() {
                t.cancel();
            }
            if let Some(s) = want {
                match TcpListener::bind(s.listen).await {
                    Ok(l) => {
                        tracing::info!(listen = %s.listen, "HTTP-01 relay listening");
                        let t = stop.child_token();
                        tokio::spawn(listen(l, s.clone(), t.clone()));
                        current = Some((s, t));
                    }
                    // The mesh address may not be up yet: retried.
                    Err(e) => tracing::warn!(listen = %s.listen, error = %e, "HTTP-01 relay"),
                }
            }
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(REFRESH) => {}
        }
    }
}

/// Serves on an already bound listener (tests).
pub async fn serve_on(listener: TcpListener, upstreams: Vec<SocketAddr>, stop: CancellationToken) {
    let listen_addr = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    listen(
        listener,
        Settings {
            listen: listen_addr,
            upstreams,
        },
        stop,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        assert_eq!(
            parse_request("GET /.well-known/acme-challenge/abc_D-9 HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some(("abc_D-9".into(), false))
        );
        assert_eq!(
            parse_request("HEAD /.well-known/acme-challenge/t HTTP/1.0\r\n\r\n"),
            Some(("t".into(), true))
        );
        for bad in [
            "POST /.well-known/acme-challenge/t HTTP/1.1",
            "GET /.well-known/acme-challenge/ HTTP/1.1",
            "GET /.well-known/acme-challenge/../x HTTP/1.1",
            "GET /.well-known/acme-challenge/a?b HTTP/1.1",
            "GET /.well-known/acme-challenge/a%2F HTTP/1.1",
            "GET /registry/token HTTP/1.1",
            "GET /.well-known/acme-challenge/t HTTP/2",
            "GET /.well-known/acme-challenge/t HTTP/1.1 extra",
            "",
        ] {
            assert_eq!(parse_request(bad), None, "{bad}");
        }
        assert!(valid_key_authorization("tok.thumb-_1"));
        assert!(!valid_key_authorization("tok"));
        assert!(!valid_key_authorization("tok.thumb.x"));
        assert!(!valid_key_authorization("<html>"));
        assert_eq!(
            parse_answer(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\ntok.th\n"),
            Some((200, "tok.th".into()))
        );
        assert_eq!(parse_answer(b"garbage"), None);
    }

    async fn upstream(answer: &'static str) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 2048];
                let n = c.read(&mut buf).await.unwrap();
                s.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                c.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        (addr, seen)
    }

    async fn get(addr: SocketAddr, req: &str) -> String {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn forwards_only_challenges() {
        let (down, _) = upstream("HTTP/1.1 503 Unavailable\r\n\r\n").await;
        let (good, seen) = upstream("HTTP/1.1 200 OK\r\n\r\ntok123.thumbprint\n").await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve_on(l, vec![down, good], stop.clone()));
        // A challenge: the first upstream fails, the second answers.
        let r = get(
            addr,
            "GET /.well-known/acme-challenge/tok123 HTTP/1.1\r\nHost: app.example\r\nCookie: x\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        assert!(r.ends_with("tok123.thumbprint"), "{r}");
        // The upstream request is rebuilt: no client header crossed.
        let sent = seen.lock().unwrap().join("\n");
        assert!(sent.starts_with("GET /.well-known/acme-challenge/tok123 HTTP/1.0\r\n"));
        assert!(!sent.contains("Cookie") && !sent.contains("app.example"));
        // Anything else stays on the node.
        let before = seen.lock().unwrap().len();
        for req in [
            "GET /registry/token HTTP/1.1\r\n\r\n",
            "GET /.well-known/acme-challenge/../../api HTTP/1.1\r\n\r\n",
            "POST /.well-known/acme-challenge/tok123 HTTP/1.1\r\n\r\n",
        ] {
            assert!(get(addr, req).await.starts_with("HTTP/1.1 404"), "{req}");
        }
        assert_eq!(seen.lock().unwrap().len(), before);
        stop.cancel();
    }

    #[tokio::test]
    async fn refuses_answers_that_are_not_key_authorizations() {
        let (bad, _) = upstream("HTTP/1.1 200 OK\r\n\r\n<html>secret page</html>").await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve_on(l, vec![bad], stop.clone()));
        let r = get(addr, "GET /.well-known/acme-challenge/t HTTP/1.1\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 502"), "{r}");
        assert!(!r.contains("secret"));
        stop.cancel();
    }

    /// One source cannot hold every slot: idle connections past the
    /// per-source limit are closed at once, and slow heads time out.
    #[tokio::test]
    async fn one_source_cannot_starve_the_relay() {
        let (good, _) = upstream("HTTP/1.1 200 OK\r\n\r\ntok.thumb\n").await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve_on(l, vec![good], stop.clone()));
        // Idle connections that never send a head.
        let mut idle = Vec::new();
        for _ in 0..MAX_PER_SOURCE {
            idle.push(TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The next one from the same address is closed without an answer.
        let mut extra = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(1), extra.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "closed: {:?}", String::from_utf8_lossy(&buf));
        // The idle ones are dropped after the head timeout and the source
        // can be served again.
        tokio::time::sleep(HEAD_TIMEOUT + Duration::from_millis(500)).await;
        let r = get(addr, "GET /.well-known/acme-challenge/tok HTTP/1.1\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        drop(idle);
        stop.cancel();
        let ps = Slots::default();
        let ip: IpAddr = "10.42.0.9".parse().unwrap();
        for _ in 0..MAX_PER_SOURCE {
            assert!(ps.take(ip));
        }
        assert!(!ps.take(ip));
        assert!(ps.take("10.42.0.10".parse().unwrap()));
        ps.give_back(ip);
        assert!(ps.take(ip));
    }

    /// DS F10: many pods (of one tenant, on one or several nodes) cannot
    /// take every slot: a node's network holds at most its share, and once
    /// only the reserve is left a new source (another node's Traefik pod)
    /// still gets in while busy sources are refused.
    #[test]
    fn slots_are_shared_fairly() {
        let s = Slots::default();
        // One node's pods: the network share runs out first.
        let mut taken = 0;
        for i in 1..=50u8 {
            if s.take(IpAddr::from([10, 42, 0, i])) {
                taken += 1;
            }
        }
        assert_eq!(taken, MAX_PER_NETWORK);
        // Pods on other nodes, each taking as many as it can.
        let mut nodes = 1u8;
        while s.0.lock().unwrap().total < MAX_CONNECTIONS - RESERVE {
            let ip = IpAddr::from([10, 42, nodes, 7]);
            for _ in 0..MAX_PER_SOURCE {
                s.take(ip);
            }
            nodes += 1;
        }
        // In the reserve: a busy source is refused, a fresh one is served.
        let busy = IpAddr::from([10, 42, 1, 7]);
        assert!(!s.take(busy));
        let traefik = IpAddr::from([10, 42, 200, 3]);
        assert!(s.take(traefik));
        assert!(s.take(traefik));
        assert!(!s.take(traefik), "only the reserve's share");
        assert_eq!(
            network_of("fd00:1:2:3:4::9".parse().unwrap()),
            "fd00:1:2:3::".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn settings_from_state() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(settings(dir.path()), None);
        let st = crate::k3s::HostState {
            role: "agent".into(),
            version: "v1".into(),
            interfaces: vec![],
            mesh_ports: vec![],
            node_ip: Some("10.213.128.7".parse().unwrap()),
            acme_upstreams: vec!["10.213.128.1:8445".into(), "bad".into()],
            public_ports: vec![],
            service_cidr: None,
        };
        std::fs::write(
            dir.path().join(crate::k3s::STATE_FILE),
            serde_json::to_vec(&st).unwrap(),
        )
        .unwrap();
        let s = settings(dir.path()).unwrap();
        assert_eq!(s.listen, "10.213.128.7:8448".parse().unwrap());
        assert_eq!(s.upstreams, ["10.213.128.1:8445".parse().unwrap()]);
    }
}
