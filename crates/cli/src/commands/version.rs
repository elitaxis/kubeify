//! `kubeify version`.

use std::process::ExitCode;

use crate::trust::{self, BuildKind};
use crate::ui;

/// Prints version, commit, target and which release key is trusted.
pub fn run() -> ExitCode {
    let e = trust::embedded();
    let key = match (e.kind, e.key_b64) {
        (BuildKind::Release, Some(k)) => format!("release key {k}"),
        _ => "none: DEVELOPMENT BUILD (cannot install official releases)".to_owned(),
    };
    ui::out(&format!(
        "kubeify {}\ncommit:  {}\ntarget:  {}\nmanifest signing key: {key}",
        crate::VERSION,
        crate::BUILD_COMMIT,
        crate::BUILD_TARGET,
    ));
    ExitCode::SUCCESS
}
