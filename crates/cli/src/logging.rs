//! Logging: a detailed log file for host-changing commands (always debug
//! level, with timestamps) and, with `-v`, debug output on stderr. Normal
//! terminal output goes through [`crate::ui`].

use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, fmt};

use crate::error::{Error, Result};

/// Initializes logging. `log_file` is created (0600, parent 0700) and
/// appended to.
pub fn init(log_file: Option<&Path>, verbose: bool) -> Result<()> {
    let file_layer = match log_file {
        Some(path) => {
            if let Some(parent) = path.parent() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| Error::io(parent, e))?;
            }
            let file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| Error::io(path, e))?;
            Some(
                fmt::layer()
                    .with_ansi(false)
                    .with_target(true)
                    .with_writer(Mutex::new(file))
                    .with_filter(EnvFilter::new(
                        "debug,hyper=info,hyper_util=info,rustls=info,ureq=info,bollard=info",
                    )),
            )
        }
        None => None,
    };
    let stderr_layer = verbose.then(|| {
        fmt::layer()
            .with_writer(std::io::stderr)
            .with_target(true)
            .with_filter(EnvFilter::new(
                "debug,hyper=info,hyper_util=info,rustls=info",
            ))
    });
    // A second init (tests) is harmless; ignore it.
    let _ = tracing_subscriber::registry()
        .with(file_layer)
        .with(stderr_layer)
        .try_init();
    Ok(())
}
