//! Commands that are part of the documented interface but not built yet.
//! They parse their arguments (so copied command lines fail clearly) and
//! exit with status 2.

use std::process::ExitCode;

use crate::cli::{AdminArgs, AdminCommand};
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

/// `kubeify admin ...`.
pub fn admin(args: &AdminArgs) -> ExitCode {
    match args.command {
        AdminCommand::Reset => ui::error(
            "`kubeify admin reset` is not available in this release yet: it needs the account \
             database, which arrives with sign-in. Until the owner account exists, \
             `kubeify install --new-setup-token` issues a new setup token.",
            None,
        ),
    }
    ExitCode::from(2)
}
