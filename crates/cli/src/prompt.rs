//! Yes/no questions on the controlling terminal.
//!
//! The installer usually runs as `curl ... | sh`, so stdin is the script, not
//! the keyboard. Questions therefore go to `/dev/tty`; without a terminal the
//! caller must pass `--yes`.

use std::io::{BufRead, BufReader, Write};

use crate::error::{Error, Result};

/// How questions are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Ask on `/dev/tty`.
    Interactive,
    /// `--yes`: accept the default-safe "yes" for routine confirmations.
    AssumeYes,
}

/// Asks `question` (default: no). With [`Answer::AssumeYes`] returns `true`
/// without asking.
pub fn confirm(answer: Answer, question: &str) -> Result<bool> {
    if answer == Answer::AssumeYes {
        tracing::info!("{question} [--yes]");
        return Ok(true);
    }
    ask(question)
}

/// Asks a question even under `--yes` (for destructive choices, which `--yes`
/// never answers on the user's behalf). Without a terminal the answer is no.
pub fn confirm_destructive(question: &str) -> Result<bool> {
    match ask(question) {
        Err(Error::Aborted(_)) => Ok(false),
        other => other,
    }
}

/// Asks `question` (default: no); `None` without a terminal (the caller
/// decides what that means).
pub fn ask_if_terminal(question: &str) -> Result<Option<bool>> {
    match ask(question) {
        Err(Error::Aborted(_)) => Ok(None),
        other => other.map(Some),
    }
}

fn ask(question: &str) -> Result<bool> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            Error::Aborted(format!(
                "no terminal is available to ask: \"{question}\". Re-run with --yes to proceed \
                 non-interactively"
            ))
        })?;
    let mut writer = tty.try_clone().map_err(|e| Error::io("/dev/tty", e))?;
    write!(writer, "{question} [y/N] ").map_err(|e| Error::io("/dev/tty", e))?;
    writer.flush().map_err(|e| Error::io("/dev/tty", e))?;
    let mut line = String::new();
    BufReader::new(tty)
        .read_line(&mut line)
        .map_err(|e| Error::io("/dev/tty", e))?;
    let yes = matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    tracing::info!("{question} -> {}", if yes { "yes" } else { "no" });
    Ok(yes)
}
