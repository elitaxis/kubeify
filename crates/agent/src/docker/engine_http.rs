//! Docker Engine API requests the client library does not expose with the
//! parameters Kubeify needs (image inspection with `manifests=1`, image
//! export with `platform`): one HTTP/1.1 request per connection on the
//! Engine's socket (`unix://…` or, for tests, `tcp://…`).

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;

use super::RuntimeError;

/// How long connecting and the response headers may take.
const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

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

/// `GET path_and_query` (unversioned: the Engine's own API version) on
/// `socket`. Non-2xx answers are errors with the Engine's message.
///
/// # Errors
///
/// `docker_unavailable` when the Engine cannot be reached; `code` with
/// the Engine's message for an error answer.
pub async fn get(
    socket: &str,
    path_and_query: &str,
    code: &'static str,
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
            let path = socket.strip_prefix("unix://").unwrap_or(socket);
            let s = tokio::net::UnixStream::connect(path)
                .await
                .map_err(|e| unreachable(&e))?;
            send(TokioIo::new(s), req).await
        }
    };
    let res = tokio::time::timeout(HEAD_TIMEOUT, send)
        .await
        .map_err(|_| RuntimeError::new("docker_unavailable", "Docker did not answer"))??;
    if res.status().is_success() {
        return Ok(res);
    }
    let status = res.status();
    let body = res
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let message = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["message"].as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(&body).trim().to_owned());
    Err(RuntimeError::new(
        code,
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

/// A JSON answer.
///
/// # Errors
///
/// As [`get`]; an unreadable answer is a `code` error.
pub async fn get_json<T: serde::de::DeserializeOwned>(
    socket: &str,
    path_and_query: &str,
    code: &'static str,
) -> Result<T, RuntimeError> {
    let res = get(socket, path_and_query, code).await?;
    let body = res
        .into_body()
        .collect()
        .await
        .map_err(|e| RuntimeError::new(code, format!("reading Docker's answer: {e}")))?
        .to_bytes();
    serde_json::from_slice(&body)
        .map_err(|e| RuntimeError::new(code, format!("unreadable Docker answer: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(
            encode(r#"{"os":"linux","architecture":"arm","variant":"v7"}"#),
            "%7B%22os%22%3A%22linux%22%2C%22architecture%22%3A%22arm%22%2C%22variant%22%3A%22v7%22%7D"
        );
        assert_eq!(encode("a-b_c.d~e"), "a-b_c.d~e");
    }
}
