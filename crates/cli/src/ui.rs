//! Terminal output. Everything shown to the user is also written to the
//! install log through `tracing` (target `kubeify::ui`).

#![allow(clippy::print_stderr, clippy::print_stdout)]

/// `[n/total] title`.
pub fn step(n: usize, total: usize, title: &str) {
    eprintln!("[{n}/{total}] {title}");
    tracing::info!(target: "kubeify::ui", "step {n}/{total}: {title}");
}

/// An indented progress line under the current step.
pub fn detail(msg: &str) {
    eprintln!("      {msg}");
    tracing::info!(target: "kubeify::ui", "{msg}");
}

/// A warning.
pub fn warn(msg: &str) {
    eprintln!("warning: {msg}");
    tracing::warn!(target: "kubeify::ui", "{msg}");
}

/// A block of text for stdout (plans, summaries, status).
pub fn out(msg: &str) {
    println!("{msg}");
    tracing::info!(target: "kubeify::ui", "{msg}");
}

/// A fatal error, with the log location when one is being written.
pub fn error(msg: &str, log: Option<&std::path::Path>) {
    eprintln!("\nerror: {msg}");
    if let Some(log) = log {
        eprintln!("The full log is in {}.", log.display());
    }
    tracing::error!(target: "kubeify::ui", "{msg}");
}
