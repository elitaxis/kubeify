//! Subcommands. Each module exposes `run`.

pub mod admin;
pub mod install;
pub mod preflight;
pub mod status;
pub mod stubs;
pub mod uninstall;
pub mod version;

use crate::docker::{DockerApi, Engine, EngineInfo};
use crate::error::{Error, Result};

/// Connects to Docker and checks that the Engine answers.
pub async fn connect_docker() -> Result<(Engine, EngineInfo)> {
    let engine = Engine::connect().map_err(|e| Error::DockerUnavailable(e.to_string()))?;
    let info = engine
        .version()
        .await
        .map_err(|e| Error::DockerUnavailable(e.to_string()))?;
    Ok((engine, info))
}
