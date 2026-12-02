//! `kubeify preflight`: the read-only server check (also the first step of
//! `kubeify install`), and the shared ask-before-install flow used by
//! `install` and `preflight --fix`.
//!
//! Exit codes: 0 ready; 1 something blocks the install (manual steps are
//! printed); 2 prerequisites are missing that `kubeify install` (or
//! `kubeify preflight --fix`) installs after asking.

use std::cell::Cell;
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;

use super::install::Target;
use crate::cli::{Cli, PreflightArgs};
use crate::error::{Error, Result};
use crate::preflight::facts::{self, EngineState, Facts, Probe, SystemProbe};
use crate::preflight::{self, Fixable, Report, Status};
use crate::prereq::{self, Executor, Remedy};
use crate::prompt::{self, Answer};
use crate::stack::{DATABASE_URL_FILE, DEFAULT_PREFIX, Layout};
use crate::state::{self, InstallState};
use crate::ui;

/// Gathers facts and evaluates them.
pub async fn check(probe: &dyn Probe, target: &Target, prefix: &str) -> (Facts, Report) {
    let facts = facts::gather(probe, &target.gather_options(prefix)).await;
    let report = preflight::evaluate(&facts, &target.preflight_options());
    (facts, report)
}

/// Terminal width (`COLUMNS`, default 100).
fn width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse().ok())
        .filter(|w: &usize| *w >= 60)
        .unwrap_or(100)
}

/// Whether the locale is UTF-8.
fn unicode() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|v| !v.is_empty())
        .is_some_and(|v| v.to_ascii_lowercase().replace('-', "").contains("utf8"))
}

/// Prints the table and a one-line summary.
pub fn print_report(report: &Report) {
    ui::out(&report.render(width(), unicode()));
    let blocking = report.blocking().count();
    let fixable = report.fixable().count();
    let warn = report
        .checks
        .iter()
        .filter(|c| c.status == Status::Warn)
        .count();
    ui::out(&match (blocking, fixable) {
        (0, 0) if warn == 0 => "All checks passed.".to_owned(),
        (0, 0) => format!("Ready to install ({warn} warning(s) above)."),
        (0, n) => {
            format!("{n} prerequisite(s) can be installed for you (you will be asked first).")
        }
        (b, _) => format!("{b} problem(s) block the install; see the steps below."),
    });
}

/// A fix that cannot be skipped: without it nothing can be installed.
fn blocks_when_declined(fix: Fixable) -> bool {
    matches!(fix, Fixable::InstallDocker | Fixable::StartDocker)
}

/// What [`ask_and_fix`] did.
#[derive(Debug, Default)]
pub struct FixOutcome {
    /// Titles of the remedies applied.
    pub installed: Vec<String>,
    /// Fixes the user declined.
    pub declined: Vec<Fixable>,
}

/// How [`ask_and_fix`] proceeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixMode {
    /// Print the plan only.
    DryRun,
    /// Ask (or assume yes) and apply.
    Apply(Answer),
}

/// Explains every remedy, asks, applies. Stops at the first failure (the
/// error names the step and the command's output).
pub fn ask_and_fix(remedies: &[Remedy], mode: FixMode, exec: &dyn Executor) -> Result<FixOutcome> {
    let mut out = FixOutcome::default();
    if remedies.is_empty() {
        return Ok(out);
    }
    let apt_updated = Cell::new(false);
    for r in remedies {
        ui::out(&format!("\n{}", r.explain().trim_end()));
        match mode {
            FixMode::DryRun => {
                ui::out("  Dry run: install would ask before doing this; nothing was changed.");
            }
            FixMode::Apply(answer) => {
                let q = format!("{}?", r.title);
                if !prompt::confirm(answer, &q)? {
                    ui::out("  Skipped.");
                    out.declined.push(r.fix);
                    continue;
                }
                prereq::apply(r, exec, &apt_updated, &|step| {
                    ui::detail(&format!("-> {step}"))
                })?;
                ui::detail(&format!("done: {}", r.title));
                out.installed.push(r.title.clone());
            }
        }
    }
    Ok(out)
}

/// Waits (up to `timeout`) for the Docker Engine API after installing or
/// starting Docker.
pub async fn wait_for_docker(probe: &dyn Probe, prefix: &str, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if matches!(probe.engine(prefix).await.0, EngineState::Running { .. }) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Prints manual steps; returns whether anything still blocks.
pub fn print_manual_steps(report: &Report, remedies: &[Remedy], declined: &[Fixable]) -> bool {
    let steps = prereq::manual_steps(report, remedies, declined);
    if !steps.is_empty() {
        let mut s = String::from("\nManual steps:\n");
        for step in &steps {
            s.push_str(&format!("  - {step}\n"));
        }
        ui::out(s.trim_end());
    }
    report.blocking().count() > 0
        || report.fixable().any(|c| {
            c.fix
                .is_some_and(|f| blocks_when_declined(f) && declined.contains(&f))
        })
}

/// Reads install state and the stored external database URL, tolerating
/// non-root (then without them).
pub fn load_previous(layout: &Layout) -> (Option<InstallState>, bool) {
    match state::load(layout) {
        Ok(p) => (p, true),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::PermissionDenied => {
            (None, false)
        }
        Err(e) => {
            ui::warn(&e.to_string());
            (None, false)
        }
    }
}

/// Reads the stored external database URL.
pub fn stored_database_url(layout: &Layout) -> Result<Option<String>> {
    let path = layout.server_secrets().join(DATABASE_URL_FILE);
    Ok(crate::host::read_optional(&path)?
        .map(|b| String::from_utf8_lossy(&b).trim().to_owned())
        .filter(|s| !s.is_empty()))
}

#[derive(Serialize)]
struct JsonOut<'a> {
    ready: bool,
    #[serde(flatten)]
    report: &'a Report,
    install_plan: &'a [Remedy],
    manual_steps: Vec<String>,
}

/// Runs `kubeify preflight`.
pub async fn run(cli: &Cli, args: &PreflightArgs) -> Result<ExitCode> {
    let root = crate::host::is_root();
    if args.fix && !root {
        return Err(Error::NotRoot("preflight --fix"));
    }
    if args.fix {
        crate::logging::init(Some(&cli.log_file), cli.verbose)?;
    } else {
        crate::logging::init(None, cli.verbose)?;
    }
    let layout = Layout::new(&cli.state_dir);
    let (previous, _) = load_previous(&layout);
    let target = Target::resolve(&args.target, previous.as_ref(), &|| {
        stored_database_url(&layout)
    })?;
    let prefix = previous
        .as_ref()
        .map_or_else(|| DEFAULT_PREFIX.to_owned(), |p| p.prefix.clone());
    let probe = SystemProbe;
    let (mut facts, mut report) = check(&probe, &target, &prefix).await;
    let mut remedies = prereq::plan(&report, &facts);

    if args.json && !args.fix {
        let out = JsonOut {
            ready: report.ready(),
            report: &report,
            install_plan: &remedies,
            manual_steps: prereq::manual_steps(&report, &remedies, &[]),
        };
        let json = serde_json::to_string_pretty(&out).map_err(|e| Error::Invalid(e.to_string()))?;
        ui::out(&json);
        return Ok(exit_code(&report));
    }

    print_report(&report);
    let mut declined = Vec::new();
    if args.fix && !remedies.is_empty() {
        let answer = if args.yes {
            Answer::AssumeYes
        } else {
            Answer::Interactive
        };
        let outcome = ask_and_fix(&remedies, FixMode::Apply(answer), &prereq::SystemExecutor)?;
        declined = outcome.declined;
        if !outcome.installed.is_empty() {
            if outcome.installed.iter().any(|t| t.contains("Docker")) {
                wait_for_docker(&probe, &prefix, Duration::from_secs(60)).await;
            }
            ui::out("\nChecking again:");
            (facts, report) = check(&probe, &target, &prefix).await;
            remedies = prereq::plan(&report, &facts);
            print_report(&report);
        }
    } else if !remedies.is_empty() {
        ui::out("\n`kubeify install` would install (asking first):");
        ask_and_fix(&remedies, FixMode::DryRun, &prereq::SystemExecutor)?;
    }
    let _ = facts;
    print_manual_steps(&report, &remedies, &declined);
    Ok(exit_code(&report))
}

fn exit_code(report: &Report) -> ExitCode {
    if report.blocking().count() > 0 {
        ExitCode::FAILURE
    } else if report.fixable().count() > 0 {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::TargetArgs;
    use crate::preflight::facts::tests::fresh_debian;

    struct NoExec;
    impl Executor for NoExec {
        fn run(&self, _argv: &[String]) -> Result<()> {
            Err(Error::Invalid("must not run".into()))
        }
        fn fetch(&self, _url: &str) -> Result<Vec<u8>> {
            Err(Error::Invalid("must not fetch".into()))
        }
        fn write(&self, _p: &std::path::Path, _c: &[u8]) -> Result<()> {
            Err(Error::Invalid("must not write".into()))
        }
    }

    #[tokio::test]
    async fn dry_run_changes_nothing() {
        let target = Target::resolve(&TargetArgs::default(), None, &|| Ok(None)).unwrap();
        let (facts, report) = check(&fresh_debian(), &target, "kubeify").await;
        let remedies = prereq::plan(&report, &facts);
        assert_eq!(remedies.len(), 2);
        let out = ask_and_fix(&remedies, FixMode::DryRun, &NoExec).unwrap();
        assert!(out.installed.is_empty() && out.declined.is_empty());
        assert!(!print_manual_steps(&report, &remedies, &[]));
        assert!(
            print_manual_steps(&report, &remedies, &[Fixable::InstallDocker]),
            "declining Docker blocks"
        );
        assert!(!print_manual_steps(
            &report,
            &remedies,
            &[Fixable::InstallWireguardTools]
        ));
        assert_eq!(exit_code(&report), ExitCode::from(2));
    }
}
