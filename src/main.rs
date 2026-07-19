//! verdict CLI. MVP implements `scan`; the rest are fail-closed placeholders
//! on the P1/P2 roadmap (they must not silently succeed — see U-29).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use verdict::scan::scan_skill;

#[derive(Parser)]
#[command(name = "verdict", version, about = "Declared-vs-actual verdict layer for AI agent skills and trajectories")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a skill and emit its Capability Contract (declared vs actual) as JSON.
    Scan {
        /// Path to a skill directory (containing SKILL.md) or a SKILL.md file.
        path: PathBuf,
    },
    /// Record a skill's hash + contract for drift monitoring. (P1, not yet implemented)
    Pin { path: PathBuf },
    /// Periodically rescan + hash-compare to detect post-install drift. (P1, not yet implemented)
    Watch,
    /// Produce a provenance attestation for a skill. (P1, not yet implemented)
    Attest { path: PathBuf },
    /// Audit an agent trajectory (events.jsonl) against contracts. (P2, not yet implemented)
    Audit { source: PathBuf },
}

fn not_yet_implemented(what: &str) -> ExitCode {
    // Fail closed: an unimplemented subcommand must not look like success.
    eprintln!("verdict: `{what}` is not yet implemented (see SPEC.md roadmap).");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path } => match scan_skill(&path) {
            Ok(contract) => match serde_json::to_string_pretty(&contract) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("verdict: failed to serialize contract: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(e) => {
                eprintln!("verdict: scan failed: {e:#}");
                ExitCode::FAILURE
            }
        },
        Command::Pin { .. } => not_yet_implemented("pin"),
        Command::Watch => not_yet_implemented("watch"),
        Command::Attest { .. } => not_yet_implemented("attest"),
        Command::Audit { .. } => not_yet_implemented("audit"),
    }
}
