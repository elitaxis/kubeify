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
    // The remote commands (n88) need neither root nor Docker.
    let remote = matches!(
        cli.command,
        Command::Build(_) | Command::Login(_) | Command::Logout(_) | Command::Whoami(_)
    );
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
    if remote {
        return runtime.block_on(async {
            match cli.command {
                Command::Build(args) => commands::build::run(&args).await,
                Command::Login(args) => {
                    commands::build::run_remote(move || commands::login::login(&args)).await
                }
                Command::Logout(args) => {
                    commands::build::run_remote(move || commands::login::logout(&args)).await
                }
                Command::Whoami(args) => {
                    commands::build::run_remote(move || commands::login::whoami(&args)).await
                }
                _ => ExitCode::FAILURE,
            }
        });
    }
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
            Command::Build(_) | Command::Login(_) | Command::Logout(_) | Command::Whoami(_) => {
                Ok(ExitCode::FAILURE)
            }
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
