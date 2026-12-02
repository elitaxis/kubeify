//! Input validators.
//!
//! Every user-supplied field kind has a parser here that returns either a
//! normalized, typed value or a typed error with a human-readable message and
//! a stable machine code (see [`crate::error::ValidationFailure`]). The API
//! layer validates at the boundary; the rest of the system only ever handles
//! the typed values.

pub mod cron;
pub mod domain;
pub mod env;
pub mod image;
pub mod name;
pub mod net;
pub mod port;

pub use cron::{CronError, CronSchedule};
pub use domain::{DomainError, DomainName, DomainPolicy};
pub use env::{EnvVarName, EnvVarNameError};
pub use image::{Digest, ImageRef, ImageRefError};
pub use name::{DisplayName, NameError, Slug};
pub use port::{Port, PortError, PortRange, PortSpec, Protocol};
