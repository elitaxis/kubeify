//! Operations (Phase 3): pure logic shared by the control plane and the
//! agent — log scrubbing and level heuristics, volume path normalization,
//! the one-click database catalogue and connection strings, cron next-run
//! computation and the missed-run / concurrency policies.

pub mod backup;
pub mod cron;
pub mod database;
pub mod files;
pub mod logs;
