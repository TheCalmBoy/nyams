//! Typed configuration for the nyams Rust rewrite.
//!
//! Zero dependencies, std only. Strict `.env` parser: every malformed line
//! and every failed cast is reported with `path:line:key`, all at once —
//! never the Python version's silent fall-back-to-defaults.

mod config;
mod envfile;

pub use config::{detect_timezone, Config, ConfigError, DefaultsCtx, Mode};
pub use envfile::{atomic_write, parse_env, Entry, ParseOutcome};
