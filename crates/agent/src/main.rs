//! Kubeify host agent
//!
//! Phase 0 stub: prints its name and version. Built out in later phases.

#![allow(clippy::print_stdout)]

fn main() {
    println!("{} {}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION"));
}
