//! Per-client rate limiting (GCRA via `governor`).
//!
//! The client is the TCP peer, unless the peer is a trusted proxy (Traefik
//! in front of the server), in which case it is the right-most address in
//! `X-Forwarded-For` that is not itself a trusted proxy. IPv6 clients are
//! limited per /64 (one end-user allocation), so rotating addresses inside
//! a prefix doesn't escape the limit; IPv4-mapped IPv6 addresses count as
//! IPv4. Rejections are `429` problem+json `rate_limited` with
//! `Retry-After`.
//!
//! Behind Cloudflare (decision n77, [`CloudflareTrust`]): when that address
//! is one of Cloudflare's, the client is the visitor Cloudflare names in
//! `CF-Connecting-IP`. The installer's Traefik never trusts a client's own
//! `X-Forwarded-For`, so only a connection that really came from
//! Cloudflare's ranges gets there; anyone else's `CF-Connecting-IP` is
//! ignored.
//!
//! [`RateLimiter`] is reusable: Phase 1 instantiates stricter ones for auth
//! routes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
    cloudflare: CloudflareTrust,
    checks: AtomicU64,
    metrics: Arc<Metrics>,
}

/// Cloudflare's ranges while the instance is behind Cloudflare (empty
/// otherwise), shared by this instance's request paths and refreshed by
/// `crate::routing::origin` (decision n77).
#[derive(Debug, Clone, Default)]
pub struct CloudflareTrust {
    ranges: Arc<std::sync::RwLock<Arc<Vec<IpNet>>>>,
    /// Held by a refresh from its read to its write.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl CloudflareTrust {
    /// The current ranges (empty: not behind Cloudflare).
    #[must_use]
    pub fn ranges(&self) -> Arc<Vec<IpNet>> {
        self.ranges
            .read()
            .map_or_else(|p| p.into_inner().clone(), |g| g.clone())
    }

    /// Replaces the ranges with what `read` finds. Refreshes take turns, and
    /// each reads in its own turn: one that read before a change can't put
    /// the old ranges back after a later one.
    ///
    /// # Errors
    /// `read`'s; the ranges then stay as they are.
    pub async fn refresh<E>(
        &self,
        read: impl Future<Output = Result<Vec<IpNet>, E>>,
    ) -> Result<(), E> {
        let _turn = self.turn.lock().await;
        self.set(read.await?);
        Ok(())
    }

    /// Replaces the ranges.
    fn set(&self, ranges: Vec<IpNet>) {
        let next = Arc::new(ranges);
        match self.ranges.write() {
            Ok(mut g) => *g = next,
            Err(p) => *p.into_inner() = next,
        }
    }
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
        Self::with_quota(
            Quota::per_second(per_second).allow_burst(burst),
            trusted,
            metrics,
        )
    }

    /// `per_minute` sustained, `burst` maximum, per client IP (the
    /// stricter limit on authentication routes).
    #[must_use]
    pub fn per_minute(
        per_minute: NonZeroU32,
        burst: NonZeroU32,
        trusted: Vec<IpNet>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::with_quota(
            Quota::per_minute(per_minute).allow_burst(burst),
            trusted,
            metrics,
        )
    }

    fn with_quota(quota: Quota, trusted: Vec<IpNet>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner: Arc::new(Inner {
                limiter: DefaultKeyedRateLimiter::keyed(quota),
                clock: DefaultClock::default(),
                trusted,
                cloudflare: CloudflareTrust::default(),
                checks: AtomicU64::new(0),
                metrics,
            }),
        }
    }

    /// Reads the visitor from `CF-Connecting-IP` behind Cloudflare (see the
    /// module docs). Call while building, before the limiter is shared.
    #[must_use]
    pub fn with_cloudflare(mut self, trust: CloudflareTrust) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.cloudflare = trust;
        }
        self
    }

    /// Checks one request from `client`. `Err(seconds)` = retry after.
    pub fn check(&self, client: IpAddr) -> Result<(), u64> {
        let inner = &self.inner;
        if inner.checks.fetch_add(1, Ordering::Relaxed) % RETAIN_EVERY == RETAIN_EVERY - 1 {
            inner.limiter.retain_recent();
        }
        inner
            .limiter
            .check_key(&bucket(client))
            .map_err(|not_until| {
                let wait = not_until.wait_time_from(inner.clock.now());
                wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
            })
    }
}

/// A rate limiter keyed by something other than the client address (a
/// server, a user): GCRA with a sustained rate and a burst.
pub struct KeyedLimiter<K: std::hash::Hash + Eq + Clone> {
    limiter: DefaultKeyedRateLimiter<K>,
    clock: DefaultClock,
    checks: AtomicU64,
}

impl<K: std::hash::Hash + Eq + Clone> std::fmt::Debug for KeyedLimiter<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyedLimiter").finish_non_exhaustive()
    }
}

impl<K: std::hash::Hash + Eq + Clone> KeyedLimiter<K> {
    /// `per_minute` sustained, `burst` maximum, per key.
    #[must_use]
    pub fn per_minute(per_minute: NonZeroU32, burst: NonZeroU32) -> Self {
        Self::with_quota(Quota::per_minute(per_minute).allow_burst(burst))
    }

    /// `per_hour` sustained, `burst` maximum, per key.
    #[must_use]
    pub fn per_hour(per_hour: NonZeroU32, burst: NonZeroU32) -> Self {
        Self::with_quota(Quota::per_hour(per_hour).allow_burst(burst))
    }

    fn with_quota(quota: Quota) -> Self {
        Self {
            limiter: DefaultKeyedRateLimiter::keyed(quota),
            clock: DefaultClock::default(),
            checks: AtomicU64::new(0),
        }
    }

    /// Checks one request for `key`. `Err(seconds)` = retry after.
    pub fn check(&self, key: &K) -> Result<(), u64> {
        if self.checks.fetch_add(1, Ordering::Relaxed) % RETAIN_EVERY == RETAIN_EVERY - 1 {
            self.limiter.retain_recent();
        }
        self.limiter.check_key(key).map_err(|not_until| {
            let wait = not_until.wait_time_from(self.clock.now());
            (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).max(1)
        })
    }
}

/// The rate-limit bucket of a client address: IPv4 as is, IPv6 by /64.
#[must_use]
pub fn bucket(client: IpAddr) -> IpAddr {
    match client.to_canonical() {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !((1_u128 << 64) - 1);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
        v4 => v4,
    }
}

/// Paths never rate limited: liveness/readiness probes.
const EXEMPT: &[&str] = &["/api/v1/health", "/api/v1/ready"];

/// Whether `path` is API traffic subject to the router-wide limit.
#[must_use]
pub fn is_limited_path(path: &str) -> bool {
    (path == "/api" || path.starts_with("/api/")) && !EXEMPT.contains(&path)
}

/// Router-wide middleware: applies the limiter (if enabled) to every
/// request under `/api` except [`EXEMPT`], whether or not a route matched.
pub async fn api_layer(
    State(limiter): State<Option<RateLimiter>>,
    req: Request,
    next: Next,
) -> Response {
    let limited = is_limited_path(req.uri().path());
    match limiter {
        Some(limiter) if limited => layer(State(limiter), req, next).await,
        _ => next.run(req).await,
    }
}

/// Middleware applying a [`RateLimiter`].
pub async fn layer(State(limiter): State<RateLimiter>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |c| c.0.ip());
    let client = client_ip_behind(
        peer,
        req.headers(),
        &limiter.inner.trusted,
        &limiter.inner.cloudflare,
    );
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

/// [`client_ip`], then behind Cloudflare the visitor in
/// `CF-Connecting-IP` when that address is Cloudflare's (decision n77).
#[must_use]
pub fn client_ip_behind(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted: &[IpNet],
    cloudflare: &CloudflareTrust,
) -> IpAddr {
    let client = client_ip(peer, headers, trusted);
    let ranges = cloudflare.ranges();
    if ranges.is_empty() || !kubeify_core::routing::origin::contains(&ranges, client) {
        return client;
    }
    cloudflare_visitor(headers).unwrap_or(client)
}

/// The single address of `CF-Connecting-IP` (none for a missing, repeated
/// or malformed header).
fn cloudflare_visitor(headers: &HeaderMap) -> Option<IpAddr> {
    let mut values = headers.get_all("cf-connecting-ip").iter();
    let v = values.next()?;
    if values.next().is_some() {
        return None;
    }
    v.to_str().ok()?.trim().parse::<IpAddr>().ok()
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

    /// A refresh that read before a change and finishes after the one made
    /// for that change (at start-up, or on the 30 s timer).
    #[tokio::test]
    async fn an_older_refresh_cannot_undo_a_newer_one() {
        let trust = CloudflareTrust::default();
        // What the database says: not behind Cloudflare yet.
        let stored = Arc::new(std::sync::Mutex::new(Vec::<IpNet>::new()));
        let (has_read, read) = tokio::sync::oneshot::channel();
        let (go_on, wait) = tokio::sync::oneshot::channel::<()>();
        let older = tokio::spawn({
            let (trust, stored) = (trust.clone(), stored.clone());
            async move {
                trust
                    .refresh(async {
                        let found = stored.lock().unwrap().clone();
                        has_read.send(()).unwrap();
                        wait.await.unwrap();
                        Ok::<_, ()>(found)
                    })
                    .await
            }
        });
        read.await.unwrap();
        // The setting is saved, and its own refresh starts.
        let range: IpNet = "104.16.0.0/13".parse().unwrap();
        *stored.lock().unwrap() = vec![range];
        let newer = tokio::spawn({
            let (trust, stored) = (trust.clone(), stored.clone());
            async move {
                trust
                    .refresh(async { Ok::<_, ()>(stored.lock().unwrap().clone()) })
                    .await
            }
        });
        // As far as it gets while the older one is still at it.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        go_on.send(()).unwrap();
        older.await.unwrap().unwrap();
        newer.await.unwrap().unwrap();
        assert_eq!(*trust.ranges(), vec![range]);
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

    /// Behind Cloudflare (n77): the visitor in `CF-Connecting-IP` counts
    /// only when the address the proxy saw is Cloudflare's; a direct
    /// client's header (or a repeated or malformed one) is ignored.
    #[test]
    fn cloudflare_names_the_visitor_only_for_its_own_connections() {
        let trusted: Vec<IpNet> = vec!["10.99.0.0/24".parse().unwrap()];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let cf = CloudflareTrust::default();
        let h = |xff: &str, cf_ip: &[&str]| {
            let mut h = headers(&[xff]);
            for v in cf_ip {
                h.append("cf-connecting-ip", v.parse().unwrap());
            }
            h
        };
        let traefik = ip("10.99.0.2");
        // Not behind Cloudflare: the header means nothing.
        assert_eq!(
            client_ip_behind(traefik, &h("104.16.0.9", &["198.51.100.7"]), &trusted, &cf),
            ip("104.16.0.9")
        );
        cf.set(kubeify_core::routing::cloudflare_ips::builtin_ranges());
        // From Cloudflare: the visitor.
        assert_eq!(
            client_ip_behind(traefik, &h("104.16.0.9", &["198.51.100.7"]), &trusted, &cf),
            ip("198.51.100.7")
        );
        assert_eq!(
            client_ip_behind(
                traefik,
                &h("2400:cb00::9", &[" 2001:db8::7 "]),
                &trusted,
                &cf
            ),
            ip("2001:db8::7")
        );
        // A direct client claiming a visitor: its own address.
        assert_eq!(
            client_ip_behind(traefik, &h("203.0.113.9", &["198.51.100.7"]), &trusted, &cf),
            ip("203.0.113.9")
        );
        // Untrusted peer sending everything: the peer.
        assert_eq!(
            client_ip_behind(
                ip("104.16.0.9"),
                &h("1.1.1.1", &["198.51.100.7"]),
                &trusted,
                &cf
            ),
            ip("198.51.100.7"),
            "a connection straight from Cloudflare (no proxy in between)"
        );
        // Missing, repeated or malformed: Cloudflare's address stays.
        for bad in [
            &[][..],
            &["198.51.100.7", "198.51.100.8"][..],
            &["nope"][..],
        ] {
            assert_eq!(
                client_ip_behind(traefik, &h("104.16.0.9", bad), &trusted, &cf),
                ip("104.16.0.9"),
                "{bad:?}"
            );
        }
        cf.set(Vec::new());
        assert_eq!(
            client_ip_behind(traefik, &h("104.16.0.9", &["198.51.100.7"]), &trusted, &cf),
            ip("104.16.0.9")
        );
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(bucket(ip("2001:db8:1:2:aaaa::1")), ip("2001:db8:1:2::"));
        assert_eq!(
            bucket(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")),
            bucket(ip("2001:db8:1:2::7"))
        );
        assert_ne!(bucket(ip("2001:db8:1:2::1")), bucket(ip("2001:db8:1:3::1")));
        assert_eq!(bucket(ip("::ffff:192.0.2.7")), ip("192.0.2.7"));
        assert_eq!(bucket(ip("192.0.2.7")), ip("192.0.2.7"));

        let one = NonZeroU32::MIN;
        let rl = RateLimiter::new(one, one, vec![], Metrics::new());
        assert!(rl.check(ip("2001:db8::1")).is_ok());
        assert!(
            rl.check(ip("2001:db8::2")).is_err(),
            "a new address in the same /64 is the same client"
        );
        assert!(rl.check(ip("2001:db8:0:1::1")).is_ok());
    }

    #[test]
    fn limited_paths() {
        assert!(is_limited_path("/api/v1/version"));
        assert!(is_limited_path("/api/v1/does-not-exist"));
        assert!(is_limited_path("/api"));
        assert!(!is_limited_path("/api/v1/health"));
        assert!(!is_limited_path("/api/v1/ready"));
        assert!(!is_limited_path("/healthz"));
        assert!(!is_limited_path("/apix"));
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
