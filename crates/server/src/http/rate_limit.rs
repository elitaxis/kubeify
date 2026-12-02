//! Per-client rate limiting (GCRA via `governor`).
//!
//! The client is the TCP peer, unless the peer is a trusted proxy (Traefik
//! in front of the server), in which case it is the right-most address in
//! `X-Forwarded-For` that is not itself a trusted proxy. Rejections are
//! `429` problem+json `rate_limited` with `Retry-After`.
//!
//! [`RateLimiter`] is reusable: Phase 1 instantiates stricter ones for auth
//! routes.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use governor::clock::{Clock, DefaultClock};
use governor::{DefaultKeyedRateLimiter, Quota};
use http::HeaderMap;
use ipnet::IpNet;
use kubeify_core::Error as CoreError;

use crate::error::ApiError;
use crate::metrics::Metrics;

/// Forget idle clients every this many checks (bounds memory).
const RETAIN_EVERY: u64 = 4096;

/// A keyed rate limiter shared by the routes it is layered on.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Inner>,
}

struct Inner {
    limiter: DefaultKeyedRateLimiter<IpAddr>,
    clock: DefaultClock,
    trusted: Vec<IpNet>,
    checks: AtomicU64,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("trusted", &self.inner.trusted)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// `per_second` sustained, `burst` maximum, per client IP.
    #[must_use]
    pub fn new(
        per_second: NonZeroU32,
        burst: NonZeroU32,
        trusted: Vec<IpNet>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let quota = Quota::per_second(per_second).allow_burst(burst);
        Self {
            inner: Arc::new(Inner {
                limiter: DefaultKeyedRateLimiter::keyed(quota),
                clock: DefaultClock::default(),
                trusted,
                checks: AtomicU64::new(0),
                metrics,
            }),
        }
    }

    /// Checks one request from `client`. `Err(seconds)` = retry after.
    pub fn check(&self, client: IpAddr) -> Result<(), u64> {
        let inner = &self.inner;
        if inner.checks.fetch_add(1, Ordering::Relaxed) % RETAIN_EVERY == RETAIN_EVERY - 1 {
            inner.limiter.retain_recent();
        }
        inner.limiter.check_key(&client).map_err(|not_until| {
            let wait = not_until.wait_time_from(inner.clock.now());
            wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
        })
    }
}

/// Middleware applying a [`RateLimiter`].
pub async fn layer(State(limiter): State<RateLimiter>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    let client = client_ip(peer, req.headers(), &limiter.inner.trusted);
    match limiter.check(client) {
        Ok(()) => next.run(req).await,
        Err(retry_after) => {
            limiter.inner.metrics.rate_limited();
            tracing::debug!(%client, retry_after, "rate limited");
            ApiError::from(CoreError::RateLimited {
                retry_after_secs: Some(retry_after.max(1)),
            })
            .into_response()
        }
    }
}

/// Determines the client address (see module docs).
#[must_use]
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    if !is_trusted(&peer) {
        return peer;
    }
    let mut chain: Vec<IpAddr> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(s) = value.to_str() else {
            return peer;
        };
        for part in s.split(',') {
            match part.trim().parse::<IpAddr>() {
                Ok(ip) => chain.push(ip),
                // A malformed entry: don't trust anything left of it.
                Err(_) => chain.clear(),
            }
        }
    }
    let mut client = peer;
    for ip in chain.iter().rev() {
        client = *ip;
        if !is_trusted(ip) {
            break;
        }
    }
    client
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(xff: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    #[test]
    fn client_ip_resolution() {
        let trusted: Vec<IpNet> = vec![
            "127.0.0.1/32".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Untrusted peer: header ignored.
        assert_eq!(
            client_ip(ip("1.2.3.4"), &headers(&["9.9.9.9"]), &trusted),
            ip("1.2.3.4")
        );
        // Trusted peer: right-most untrusted entry.
        assert_eq!(
            client_ip(
                ip("127.0.0.1"),
                &headers(&["6.6.6.6, 5.5.5.5, 10.1.1.1"]),
                &trusted
            ),
            ip("5.5.5.5")
        );
        // Multiple headers are concatenated.
        assert_eq!(
            client_ip(ip("10.0.0.2"), &headers(&["6.6.6.6", "7.7.7.7"]), &trusted),
            ip("7.7.7.7")
        );
        // No header: the proxy itself.
        assert_eq!(
            client_ip(ip("127.0.0.1"), &headers(&[]), &trusted),
            ip("127.0.0.1")
        );
        // Garbage resets the chain.
        assert_eq!(
            client_ip(ip("127.0.0.1"), &headers(&["6.6.6.6, nope"]), &trusted),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn limits_per_client() {
        let one = NonZeroU32::MIN;
        let two = NonZeroU32::new(2).unwrap();
        let rl = RateLimiter::new(one, two, vec![], Metrics::new());
        let a: IpAddr = "1.1.1.1".parse().unwrap();
        let b: IpAddr = "2.2.2.2".parse().unwrap();
        assert!(rl.check(a).is_ok());
        assert!(rl.check(a).is_ok());
        let retry = rl.check(a).unwrap_err();
        assert!(retry >= 1);
        assert!(rl.check(b).is_ok());
    }
}
