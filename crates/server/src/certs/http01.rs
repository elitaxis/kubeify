//! The HTTP-01 responder: `GET /.well-known/acme-challenge/{token}` on
//! `kubeify-server`, outside `/api`, unauthenticated (the CA calls it).
//! Tokens live in Postgres, so every control-plane instance answers every
//! token; Traefik routes the path to the control plane from port 80 of
//! every server (see the routing contract in `docs/architecture.md`).
//! Only the key authorization of a live token is ever returned — it is
//! public by design (RFC 8555 §8.3) and reveals nothing secret.

use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use kubeify_db::certs as db;

use crate::state::AppState;

/// Longest token accepted.
pub const MAX_TOKEN: usize = 256;

/// Tokens are base64url (RFC 8555 §8.1).
#[must_use]
pub fn valid_token(t: &str) -> bool {
    (1..=MAX_TOKEN).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn plain(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// Answers a challenge token.
pub async fn respond(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    if !valid_token(&token) {
        return plain(StatusCode::NOT_FOUND, "not found\n".into());
    }
    match db::http_challenge(&state.pool, &token).await {
        Ok(Some(key_auth)) => plain(StatusCode::OK, key_auth),
        Ok(None) => plain(StatusCode::NOT_FOUND, "not found\n".into()),
        Err(e) => {
            tracing::warn!(error = %e, "HTTP-01 lookup failed");
            plain(StatusCode::SERVICE_UNAVAILABLE, "unavailable\n".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        assert!(valid_token("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"));
        assert!(!valid_token(""));
        assert!(!valid_token("../etc/passwd"));
        assert!(!valid_token("a.b"));
        assert!(!valid_token(&"a".repeat(MAX_TOKEN + 1)));
    }
}
