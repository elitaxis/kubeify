//! A temporary registry outage can reuse an official image this agent
//! successfully pulled in the last day. Never trust a local tag alone.

use kubeify_core::validate::ImageRef;
use time::OffsetDateTime;

use super::{Docker, IMAGE, Report, Runtime, RuntimeError, pb};

const RECEIPT: &str = "github-runner-image";
const MAX_AGE: i64 = 24 * 3600;

fn recent_pin(receipt: &str, now: i64) -> Option<&str> {
    let (timestamp, reference) = receipt.split_once(' ')?;
    let age = now.checked_sub(timestamp.parse::<i64>().ok()?)?;
    let pin = ImageRef::parse(reference).ok()?;
    let official = ImageRef::parse(IMAGE).ok()?;
    ((0..MAX_AGE).contains(&age)
        && pin.is_pinned()
        && pin.name() == official.name()
        && pin.tag() == official.tag())
    .then_some(reference)
}

fn transient(error: &RuntimeError) -> bool {
    if error.code != "image_pull_failed" {
        return false;
    }
    let message = error.message.to_ascii_lowercase();
    if [
        "unauthorized",
        "forbidden",
        "access denied",
        "digest mismatch",
        "certificate",
        "no space left",
    ]
    .iter()
    .any(|s| message.contains(s))
    {
        return false;
    }
    message
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == "429")
        || [
            "too many requests",
            "toomanyrequests",
            "500 internal server error",
            "502 bad gateway",
            "503 service unavailable",
            "504 gateway timeout",
            "connection refused",
            "connection reset",
            "no such host",
            "timeout",
            "timed out",
            "network is unreachable",
            "temporary failure",
        ]
        .iter()
        .any(|s| message.contains(s))
}

pub(super) async fn resolve(
    rt: &Runtime,
    docker: &Docker,
    report: &dyn Report,
) -> Result<String, RuntimeError> {
    let path = rt.state_dir().join(RECEIPT);
    let pulled = crate::docker::pull(docker, IMAGE, None, report).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let error = match pulled {
        Ok(image) => {
            // write_private uses one temporary filename per process.
            // Keep simultaneous launches from racing this small write.
            static WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());
            if let Ok(_guard) = WRITE.lock() {
                let receipt = format!("{now} {}", image.pinned);
                if let Err(error) = crate::config::write_private(&path, receipt.as_bytes()) {
                    tracing::warn!(%error, "could not record the runner image for offline use");
                }
            }
            return Ok(image.pinned);
        }
        Err(e) if transient(&e) => e,
        Err(e) => return Err(e),
    };
    if let Ok(receipt) = std::fs::read_to_string(path)
        && let Some(pin) = recent_pin(&receipt, now)
        && docker.inspect_image(pin).await.is_ok()
    {
        report.log(pb::log_chunk::Stream::System,
            "GitHub Container Registry temporarily unavailable. Using the last verified local runner image.");
        return Ok(pin.to_owned());
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_requires_an_unexpired_official_digest() {
        let digest = "a".repeat(64);
        let pin = format!("{IMAGE}@sha256:{digest}");
        let receipt = format!("100 {pin}");
        assert_eq!(recent_pin(&receipt, 101), Some(pin.as_str()));
        assert!(recent_pin(&receipt, 99).is_none());
        assert!(recent_pin(&receipt, 100 + MAX_AGE).is_none());
        assert!(recent_pin(&format!("100 {IMAGE}"), 101).is_none());
        assert!(recent_pin(&receipt.replace("ghcr.io", "localhost"), 101).is_none());
        assert!(recent_pin(&receipt.replace("latest", "old"), 101).is_none());
        assert!(recent_pin("100 broken", 101).is_none());
    }

    #[test]
    fn only_retryable_registry_errors_can_fall_back() {
        for message in [
            "429 Too Many Requests",
            "i/o timeout",
            "503 Service Unavailable",
        ] {
            assert!(transient(&RuntimeError::new("image_pull_failed", message)));
        }
        for message in [
            "unauthorized",
            "digest mismatch for sha256:a429b",
            "no space left on device",
            "unexpected certificate timeout",
            "manifest unknown sha256:a429b",
        ] {
            assert!(!transient(&RuntimeError::new("image_pull_failed", message)));
        }
        assert!(!transient(&RuntimeError::new(
            "image_digest_unknown",
            "timeout"
        )));
    }
}
