//! Build information embedded by `build.rs`.

/// Crate version (`CARGO_PKG_VERSION`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Full git commit hash, or `"unknown"`.
pub const GIT_COMMIT: &str = env!("KUBEIFY_GIT_COMMIT");
/// Build date (commit date or `SOURCE_DATE_EPOCH`, RFC 3339), or `"unknown"`.
pub const BUILD_DATE: &str = env!("KUBEIFY_BUILD_DATE");
