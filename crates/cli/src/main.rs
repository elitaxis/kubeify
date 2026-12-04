//! `kubeify`: installs and manages a Kubeify control plane. See the
//! `kubeify_cli` library for the implementation.

use std::process::ExitCode;

use clap::Parser;
use kubeify_cli::cli::{Cli, Command};
use kubeify_cli::{commands, ui};

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Version = cli.command {
        return commands::version::run();
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            ui::error(&format!("could not start the async runtime: {e}"), None);
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match &cli.command {
            Command::Install(args) => commands::install::run(&cli, args).await,
            Command::Preflight(args) => commands::preflight::run(&cli, args).await,
            Command::Join(args) => commands::join::run(&cli, args).await,
            Command::Admin(args) => commands::admin::run(&cli, args).await,
            Command::Backup(args) => commands::backup::run(&cli, args).await,
            Command::Restore(args) => commands::restore::run(&cli, args).await,
            Command::Update(args) => commands::update::run(&cli, args).await,
            Command::Rollback(args) => commands::update::rollback(&cli, args).await,
            Command::UpdateStage(args) => commands::update::stage(&cli, args).await,
            Command::Uninstall(args) => commands::uninstall::run(&cli, args).await,
            Command::Status(args) => commands::status::run(&cli, args).await,
            Command::Version => Ok(commands::version::run()),
        }
    });
    match result {
        Ok(code) => code,
        Err(e) => {
            ui::error(&e.to_string(), None);
            ExitCode::FAILURE
        }
    }
}
