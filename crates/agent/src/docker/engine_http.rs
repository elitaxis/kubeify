//! Docker Engine API requests the client library does not expose with the
//! parameters Kubeify needs (image inspection with `manifests=1`, image
//! export with `platform`): one HTTP/1.1 request per connection on the
//! Engine's socket (`unix://…` or, for tests, `tcp://…`). Every answer is
//! read with bounds (size, idle time) and stops on cancellation: a stalled
//! or runaway Engine never holds a scan forever or fills memory or disk.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio_util::sync::CancellationToken;

use super::RuntimeError;

/// How long connecting and the response headers may take.
const HEAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Percent-encodes a query parameter value.
#[must_use]
pub fn encode(v: &str) -> String {
    let mut out = String::with_capacity(v.len() * 3);
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-encodes an image reference for a request path, as the Engine's
/// router expects it (`/images/<name>/json`): the reference's own
/// characters (`/`, `:`, `@`) stay, anything else is encoded.
#[must_use]
pub fn encode_name(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'/' | b':' | b'@') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The code of an error answer `404 Not Found`.
pub const NOT_FOUND: &str = "not_found";

/// Bounds on reading an Engine answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Read {
    /// Most bytes read.
    pub max_bytes: u64,
    /// Longest wait for the next part of the answer.
    pub idle: Duration,
}

impl Read {
    /// JSON answers (an image inspection with every platform image of an
    /// index is a few hundred KiB at most).
    pub const JSON: Self = Self {
        max_bytes: 8 << 20,
        idle: IDLE_TIMEOUT,
    };
}

/// Most bytes of an error answer kept (the rest is not read).
const MAX_ERROR_BODY: u64 = 64 << 10;
/// Longest wait for the next part of an answer.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

fn cancelled() -> RuntimeError {
    RuntimeError::new("cancelled", "cancelled")
}

/// `GET path_and_query` (unversioned: the Engine's own API version) on
/// `socket`. Non-2xx answers are errors with the Engine's message (its
/// first 64 KiB).
///
/// # Errors
///
/// `docker_unavailable` when the Engine cannot be reached or stops
/// answering; [`NOT_FOUND`] for a 404, else `code`, with the Engine's
/// message for an error answer; `cancelled`.
pub async fn get(
    socket: &str,
    path_and_query: &str,
    code: &'static str,
    cancel: &CancellationToken,
) -> Result<http::Response<Incoming>, RuntimeError> {
    let unreachable = |e: &dyn std::fmt::Display| {
        RuntimeError::new("docker_unavailable", format!("cannot reach Docker: {e}"))
    };
    let req = http::Request::get(path_and_query)
        .header(http::header::HOST, "docker")
        .body(Empty::<Bytes>::new())
        .map_err(|e| RuntimeError::new(code, format!("invalid request: {e}")))?;
    let send = async {
        if let Some(addr) = socket.strip_prefix("tcp://") {
            let s = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| unreachable(&e))?;
            send(TokioIo::new(s), req).await
        } else {
            let path = match super::docker_endpoint(socket) {
                super::DockerEndpoint::Unix(p) | super::DockerEndpoint::Tcp(p) => p,
            };
            let s = tokio::net::UnixStream::connect(path)
                .await
                .map_err(|e| unreachable(&e))?;
            send(TokioIo::new(s), req).await
        }
    };
    let res = tokio::select! {
        r = tokio::time::timeout(HEAD_TIMEOUT, send) => r
            .map_err(|_| RuntimeError::new("docker_unavailable", "Docker did not answer"))??,
        () = cancel.cancelled() => return Err(cancelled()),
    };
    if res.status().is_success() {
        return Ok(res);
    }
    let status = res.status();
    let mut body = Vec::new();
    // What arrived of the message is enough (a stalled or endless error
    // answer is cut off).
    let _ = copy(
        res.into_body(),
        &mut body,
        Read {
            max_bytes: MAX_ERROR_BODY,
            idle: IDLE_TIMEOUT,
        },
        true,
        code,
        cancel,
    )
    .await;
    let message = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["message"].as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(&body).trim().to_owned());
    Err(RuntimeError::new(
        if status == http::StatusCode::NOT_FOUND {
            NOT_FOUND
        } else {
            code
        },
        format!("Docker answered {}: {message}", status.as_u16()),
    ))
}

async fn send<T>(
    io: TokioIo<T>,
    req: http::Request<Empty<Bytes>>,
) -> Result<http::Response<Incoming>, RuntimeError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| {
            RuntimeError::new("docker_unavailable", format!("cannot reach Docker: {e}"))
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| RuntimeError::new("docker_unavailable", format!("cannot reach Docker: {e}")))
}

/// Copies `body` into `out`: at most `read.max_bytes` (`truncate`: the
/// rest is dropped; else more is a `code` error), each part within
/// `read.idle`, until `cancel`. Returns the bytes copied.
///
/// # Errors
///
/// `code` for an answer over the limit (or a write error);
/// `docker_unavailable` when Docker stops sending it or breaks off;
/// `cancelled`.
pub async fn copy(
    mut body: Incoming,
    out: &mut (impl tokio::io::AsyncWrite + Unpin),
    read: Read,
    truncate: bool,
    code: &'static str,
    cancel: &CancellationToken,
) -> Result<u64, RuntimeError> {
    use tokio::io::AsyncWriteExt as _;
    let mut total: u64 = 0;
    loop {
        let frame = tokio::select! {
            f = tokio::time::timeout(read.idle, body.frame()) => f.map_err(|_| {
                RuntimeError::new(
                    "docker_unavailable",
                    format!(
                        "Docker stopped sending its answer (nothing for {} s)",
                        read.idle.as_secs()
                    ),
                )
            })?,
            () = cancel.cancelled() => return Err(cancelled()),
        };
        let bytes = match frame {
            None => return Ok(total),
            Some(Err(e)) => {
                return Err(RuntimeError::new(
                    "docker_unavailable",
                    format!("Docker broke off its answer: {e}"),
                ));
            }
            Some(Ok(f)) => match f.into_data() {
                Ok(b) => b,
                // Trailers.
                Err(_) => continue,
            },
        };
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if total.saturating_add(len) > read.max_bytes {
            if truncate {
                let room = usize::try_from(read.max_bytes - total).unwrap_or(0);
                out.write_all(&bytes[..room.min(bytes.len())])
                    .await
                    .map_err(|e| RuntimeError::new(code, e.to_string()))?;
                return Ok(read.max_bytes);
            }
            return Err(RuntimeError::new(
                code,
                format!(
                    "Docker's answer is larger than {} MiB; not read",
                    read.max_bytes.div_ceil(1 << 20)
                ),
            ));
        }
        out.write_all(&bytes)
            .await
            .map_err(|e| RuntimeError::new(code, e.to_string()))?;
        total += len;
    }
}

/// A JSON answer (at most [`Read::JSON`]).
///
/// # Errors
///
/// As [`get`] and [`copy`]; an unreadable answer is a `code` error.
pub async fn get_json<T: serde::de::DeserializeOwned>(
    socket: &str,
    path_and_query: &str,
    code: &'static str,
    cancel: &CancellationToken,
) -> Result<T, RuntimeError> {
    get_json_with(socket, path_and_query, code, Read::JSON, cancel).await
}

/// [`get_json`] with other bounds.
///
/// # Errors
///
/// As [`get_json`].
pub async fn get_json_with<T: serde::de::DeserializeOwned>(
    socket: &str,
    path_and_query: &str,
    code: &'static str,
    read: Read,
    cancel: &CancellationToken,
) -> Result<T, RuntimeError> {
    let res = get(socket, path_and_query, code, cancel).await?;
    let mut body = Vec::new();
    copy(res.into_body(), &mut body, read, false, code, cancel).await?;
    serde_json::from_slice(&body)
        .map_err(|e| RuntimeError::new(code, format!("unreadable Docker answer: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake Engine on a Unix socket: answers every request with
    /// `head`, then the `body` parts (pausing `pause` after each).
    async fn engine(
        dir: &std::path::Path,
        head: &'static str,
        body: Vec<Vec<u8>>,
        pause: Duration,
    ) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let path = dir.join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0_u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    if s.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for part in body {
                        if s.write_all(&part).await.is_err() {
                            return;
                        }
                        let _ = s.flush().await;
                        tokio::time::sleep(pause).await;
                    }
                });
            }
        });
        format!("unix://{}", path.display())
    }

    fn chunk(data: &[u8]) -> Vec<u8> {
        let mut c = format!("{:x}\r\n", data.len()).into_bytes();
        c.extend_from_slice(data);
        c.extend_from_slice(b"\r\n");
        c
    }

    const CHUNKED: &str =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";

    #[tokio::test]
    async fn json_answers_are_read_within_their_limit() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let socket = engine(
            dir.path(),
            CHUNKED,
            vec![
                chunk(br#"{"ApiVersion":"#),
                chunk(br#""1.48"}"#),
                b"0\r\n\r\n".to_vec(),
            ],
            Duration::ZERO,
        )
        .await;
        let v: serde_json::Value = get_json(&socket, "/version", "x", &cancel).await.unwrap();
        assert_eq!(v["ApiVersion"], "1.48");
    }

    #[tokio::test]
    async fn an_oversized_answer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        // An endless answer: chunks of 512 bytes, never a last chunk.
        let socket = engine(
            dir.path(),
            CHUNKED,
            (0..64).map(|_| chunk(&[b' '; 512])).collect(),
            Duration::ZERO,
        )
        .await;
        let read = Read {
            max_bytes: 4096,
            idle: Duration::from_secs(5),
        };
        let e = get_json_with::<serde_json::Value>(
            &socket,
            "/images/x/json",
            "scan_failed",
            read,
            &cancel,
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, "scan_failed");
        assert!(e.message.contains("larger than"), "{}", e.message);
        // A file export over its budget stops the same way.
        let res = get(&socket, "/images/x/get", "scan_failed", &cancel)
            .await
            .unwrap();
        let mut out = Vec::new();
        let e = copy(
            res.into_body(),
            &mut out,
            read,
            false,
            "scan_failed",
            &cancel,
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, "scan_failed");
        assert!(out.len() <= 4096, "{}", out.len());
    }

    #[tokio::test]
    async fn a_stalled_answer_times_out_and_cancellation_stops_it() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        // Headers and a first part, then nothing.
        let socket = engine(
            dir.path(),
            CHUNKED,
            vec![chunk(b"{"), Vec::new()],
            Duration::from_secs(3600),
        )
        .await;
        let read = Read {
            max_bytes: 1 << 20,
            idle: Duration::from_millis(200),
        };
        let started = std::time::Instant::now();
        let e = get_json_with::<serde_json::Value>(&socket, "/version", "x", read, &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, "docker_unavailable", "{}", e.message);
        assert!(e.message.contains("stopped sending"), "{}", e.message);
        assert!(started.elapsed() < Duration::from_secs(5));

        let slow = Read {
            max_bytes: 1 << 20,
            idle: Duration::from_secs(3600),
        };
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            c.cancel();
        });
        let e = get_json_with::<serde_json::Value>(&socket, "/version", "x", slow, &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, "cancelled");
    }

    #[tokio::test]
    async fn an_error_answer_keeps_only_its_start() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        // A 500 whose body never ends.
        let socket = engine(
            dir.path(),
            "HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n",
            (0..400).map(|_| chunk(&[b'e'; 1024])).collect(),
            Duration::ZERO,
        )
        .await;
        let e = get(&socket, "/images/x/json", "scan_failed", &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, "scan_failed");
        assert!(e.message.starts_with("Docker answered 500: eee"));
        assert!(e.message.len() <= 64 * 1024 + 64, "{}", e.message.len());
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(
            encode(r#"{"os":"linux","architecture":"arm","variant":"v7"}"#),
            "%7B%22os%22%3A%22linux%22%2C%22architecture%22%3A%22arm%22%2C%22variant%22%3A%22v7%22%7D"
        );
        assert_eq!(encode("a-b_c.d~e"), "a-b_c.d~e");
        assert_eq!(
            encode_name("ghcr.io/o/app:1.2@sha256:abc"),
            "ghcr.io/o/app:1.2@sha256:abc"
        );
        assert_eq!(encode_name("a b?c#d"), "a%20b%3Fc%23d");
    }

    /// Sol R4 F3: a missing image is told apart from Docker not
    /// answering (the scan reports `failed` for the first, `unavailable`
    /// for the second).
    #[tokio::test]
    async fn not_found_and_unreachable_are_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let socket = engine(
            dir.path(),
            "HTTP/1.1 404 Not Found\r\nContent-Length: 30\r\n\r\n",
            vec![br#"{"message":"No such image: x"}"#.to_vec()],
            Duration::ZERO,
        )
        .await;
        let e = get_json::<serde_json::Value>(&socket, "/images/x/json", "scan_failed", &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, NOT_FOUND);
        assert!(e.message.contains("No such image"), "{}", e.message);
        // Headers, then the connection drops mid-body.
        let dir2 = tempfile::tempdir().unwrap();
        let socket = engine(
            dir2.path(),
            "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n",
            vec![b"{".to_vec()],
            Duration::ZERO,
        )
        .await;
        let e = get_json::<serde_json::Value>(&socket, "/version", "scan_failed", &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, "docker_unavailable", "{}", e.message);
        let gone = format!("unix://{}", dir2.path().join("none.sock").display());
        let e = get_json::<serde_json::Value>(&gone, "/info", "scan_failed", &cancel)
            .await
            .unwrap_err();
        assert_eq!(e.code, "docker_unavailable");
    }
}
