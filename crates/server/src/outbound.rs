//! Bounded reads of answers from servers Kubeify calls (webhook receivers,
//! DNS providers, mail providers): a misbehaving or hostile server cannot
//! make the control plane buffer an unbounded body.

/// Reads at most `cap` bytes of an answer and drops the rest (for error
/// summaries; a read error ends the prefix early).
pub async fn read_prefix(mut resp: reqwest::Response, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < cap {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(cap - out.len());
                out.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    out
}

/// A body larger than allowed.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// More than the cap.
    #[error("the answer is larger than {0} bytes")]
    TooLarge(usize),
    /// Network failure while reading.
    #[error("{0}")]
    Network(reqwest::Error),
}

/// Reads a whole answer, refusing it as soon as it grows past `cap`.
///
/// # Errors
///
/// [`ReadError::TooLarge`] past `cap`; [`ReadError::Network`] (without
/// the URL) when reading fails.
pub async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, ReadError> {
    if resp
        .content_length()
        .is_some_and(|n| n > u64::try_from(cap).unwrap_or(u64::MAX))
    {
        return Err(ReadError::TooLarge(cap));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ReadError::Network(e.without_url()))?
    {
        if out.len() + chunk.len() > cap {
            return Err(ReadError::TooLarge(cap));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    /// Serves one answer with a `size`-byte body (chunked when `chunked`).
    fn serve(size: usize, chunked: bool) -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let Ok((mut s, _)) = l.accept() else { return };
            let mut buf = [0_u8; 4096];
            let _ = s.read(&mut buf);
            let block = vec![b'x'; 64 * 1024];
            if chunked {
                let _ = s.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\ntransfer-encoding: chunked\r\n\r\n",
                );
                let mut left = size;
                while left > 0 {
                    let n = left.min(block.len());
                    if s.write_all(format!("{n:x}\r\n").as_bytes()).is_err()
                        || s.write_all(&block[..n]).is_err()
                        || s.write_all(b"\r\n").is_err()
                    {
                        return;
                    }
                    left -= n;
                }
                let _ = s.write_all(b"0\r\n\r\n");
            } else {
                let _ = s.write_all(
                    format!("HTTP/1.1 500 Internal Server Error\r\ncontent-length: {size}\r\n\r\n")
                        .as_bytes(),
                );
                let mut left = size;
                while left > 0 {
                    let n = left.min(block.len());
                    if s.write_all(&block[..n]).is_err() {
                        return;
                    }
                    left -= n;
                }
            }
        });
        port
    }

    async fn get(port: u16) -> reqwest::Response {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap()
    }

    /// Phase 9 review: a huge (chunked) error body is not buffered.
    #[tokio::test]
    async fn large_bodies_are_bounded() {
        // 256 MiB, chunked: only the prefix is read.
        let r = get(serve(256 * 1024 * 1024, true)).await;
        assert_eq!(read_prefix(r, 16 * 1024).await.len(), 16 * 1024);
        let r = get(serve(256 * 1024 * 1024, true)).await;
        assert!(matches!(
            read_capped(r, 1024 * 1024).await,
            Err(ReadError::TooLarge(_))
        ));
        // Declared length over the cap: refused before reading.
        let r = get(serve(2 * 1024 * 1024, false)).await;
        assert!(matches!(
            read_capped(r, 1024 * 1024).await,
            Err(ReadError::TooLarge(_))
        ));
        let r = get(serve(100, false)).await;
        assert_eq!(read_capped(r, 1024).await.unwrap().len(), 100);
    }
}
