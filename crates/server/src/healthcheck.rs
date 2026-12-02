//! `kubeify-server healthcheck`: a tiny, dependency-free readiness probe.
//!
//! Meant for container `HEALTHCHECK`s (the runtime image is distroless: no
//! shell, no curl). It sends one `GET /readyz` over plain HTTP/1.1 to the
//! address `serve` listens on and succeeds only on `200`. Everything is
//! synchronous with a hard overall deadline, so a hung server makes the probe
//! fail fast instead of piling up probe processes.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Default overall probe timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
/// Path probed (readiness: database reachable, migrations applied, not draining).
pub const READY_PATH: &str = "/readyz";
/// Upper bound on response bytes read while looking for the status line.
const MAX_STATUS_LINE: usize = 1024;

/// Why a probe failed.
#[derive(Debug, thiserror::Error)]
pub enum HealthError {
    /// Could not connect, send or receive.
    #[error("{addr}: {source}")]
    Io {
        /// Probed address.
        addr: SocketAddr,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The overall deadline elapsed.
    #[error("{addr}: no response within {timeout:?}")]
    Timeout {
        /// Probed address.
        addr: SocketAddr,
        /// The deadline.
        timeout: Duration,
    },
    /// The response was not HTTP.
    #[error("{addr}: malformed HTTP response")]
    Malformed {
        /// Probed address.
        addr: SocketAddr,
    },
    /// The server answered, but is not ready.
    #[error("{addr}: {READY_PATH} returned HTTP {status}")]
    NotReady {
        /// Probed address.
        addr: SocketAddr,
        /// HTTP status code.
        status: u16,
    },
}

/// The address to probe for a server listening on `listen`: wildcard binds
/// (`0.0.0.0`, `::`) are probed on the matching loopback address.
#[must_use]
pub fn probe_addr(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// Probes `GET /readyz` on `addr`; `Ok` only for HTTP 200 within `timeout`.
pub fn check(addr: SocketAddr, timeout: Duration) -> Result<(), HealthError> {
    let deadline = Instant::now() + timeout;
    let io = |source| HealthError::Io { addr, source };
    let timed_out = || HealthError::Timeout { addr, timeout };
    // Socket timeouts must be non-zero; an expired deadline is reported as a
    // timeout before the next blocking call.
    let remaining = || {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { None } else { Some(left) }
    };

    let mut stream =
        TcpStream::connect_timeout(&addr, remaining().ok_or_else(timed_out)?).map_err(io)?;
    stream
        .set_write_timeout(Some(remaining().ok_or_else(timed_out)?))
        .map_err(io)?;
    let request = format!(
        "GET {READY_PATH} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: kubeify-healthcheck\r\n\
         Accept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| classify(e, addr, timeout))?;

    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0_u8; 256];
    while !buf.windows(2).any(|w| w == b"\r\n") && buf.len() < MAX_STATUS_LINE {
        stream
            .set_read_timeout(Some(remaining().ok_or_else(timed_out)?))
            .map_err(io)?;
        let n = stream
            .read(&mut chunk)
            .map_err(|e| classify(e, addr, timeout))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    match parse_status(&buf) {
        Some(200) => Ok(()),
        Some(status) => Err(HealthError::NotReady { addr, status }),
        None => Err(HealthError::Malformed { addr }),
    }
}

fn classify(e: std::io::Error, addr: SocketAddr, timeout: Duration) -> HealthError {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            HealthError::Timeout { addr, timeout }
        }
        _ => HealthError::Io { addr, source: e },
    }
}

/// Status code from an `HTTP/1.x NNN ...` status line.
fn parse_status(buf: &[u8]) -> Option<u16> {
    let end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&buf[..end]).ok()?;
    let mut parts = line.splitn(3, ' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 {
        return None;
    }
    code.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    /// Serves one connection with `response` (after reading the request).
    fn one_shot(response: &'static [u8], delay: Duration) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0_u8; 1024];
                let n = s.read(&mut req).unwrap_or(0);
                let req = String::from_utf8_lossy(&req[..n]).into_owned();
                assert!(req.starts_with("GET /readyz HTTP/1.1\r\n"), "{req}");
                thread::sleep(delay);
                let _ = s.write_all(response);
            }
        });
        addr
    }

    #[test]
    fn wildcard_listen_is_probed_on_loopback() {
        let p = |s: &str| probe_addr(s.parse().unwrap()).to_string();
        assert_eq!(p("0.0.0.0:8080"), "127.0.0.1:8080");
        assert_eq!(p("[::]:9000"), "[::1]:9000");
        assert_eq!(p("10.0.0.5:8080"), "10.0.0.5:8080");
        assert_eq!(p("127.0.0.1:1"), "127.0.0.1:1");
    }

    #[test]
    fn ok_only_on_200() {
        let addr = one_shot(
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}",
            Duration::ZERO,
        );
        check(addr, DEFAULT_TIMEOUT).unwrap();

        let addr = one_shot(b"HTTP/1.1 503 Service Unavailable\r\n\r\n", Duration::ZERO);
        assert!(matches!(
            check(addr, DEFAULT_TIMEOUT),
            Err(HealthError::NotReady { status: 503, .. })
        ));

        let addr = one_shot(b"garbage\r\n", Duration::ZERO);
        assert!(matches!(
            check(addr, DEFAULT_TIMEOUT),
            Err(HealthError::Malformed { .. })
        ));
    }

    #[test]
    fn fails_fast_when_nothing_listens_or_server_hangs() {
        // Grab a free port, then close it.
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(matches!(
            check(addr, DEFAULT_TIMEOUT),
            Err(HealthError::Io { .. })
        ));

        let addr = one_shot(b"HTTP/1.1 200 OK\r\n\r\n", Duration::from_secs(5));
        let started = Instant::now();
        assert!(matches!(
            check(addr, Duration::from_millis(300)),
            Err(HealthError::Timeout { .. })
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn parses_status_lines() {
        assert_eq!(parse_status(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(parse_status(b"HTTP/1.0 204\r\n"), Some(204));
        assert_eq!(parse_status(b"HTTP/1.1 200 OK"), None);
        assert_eq!(parse_status(b"HTTP/2 200\r\n"), None);
        assert_eq!(parse_status(b"HTTP/1.1 20 OK\r\n"), None);
    }
}
