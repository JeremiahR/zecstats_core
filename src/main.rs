//! Binary entry point for `zecstats_core`.
//!
//! Initializes `tracing_subscriber` to write structured logs strictly to
//! `stderr` (defaulting to `info` for `serve` and `warn` for all other CLI
//! subcommands, overridable via `RUST_LOG`) so `stdout` stays 100% pure for
//! `--json` and `metrics tx-by-pool-csv`.

use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use zecstats_core::cli::{Cli, Commands, run};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let default_level = if matches!(cli.command, Commands::Serve { .. }) {
        "info"
    } else {
        "warn"
    };
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();

    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
