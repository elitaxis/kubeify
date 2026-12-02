//! Commands that are part of the documented interface but not built yet.
//! They parse their arguments (so copied command lines fail clearly) and
//! exit with status 2.

use std::process::ExitCode;

use crate::ui;

/// `kubeify join` (Phase 2: agent enrollment, internal CA, mesh).
pub fn join() -> ExitCode {
    ui::error(
        "`kubeify join` is not available in this release. Adding servers (agent enrollment \
         with join tokens, mTLS and the private mesh) arrives in the next release.",
        None,
    );
    ExitCode::from(2)
}
