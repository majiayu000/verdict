//! verdict CLI. MVP implements `scan`; the rest are fail-closed placeholders
//! on the P1/P2 roadmap (they must not silently succeed — see U-29).

use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use verdict::contract::CapabilityContract;
use verdict::scan::scan_skill;

#[derive(Parser)]
#[command(
    name = "verdict",
    version,
    about = "Declared-vs-actual verdict layer for AI agent skills and trajectories"
)]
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

// Stream the same pretty JSON and final newline without allocating a
// second, output-sized copy of all the findings. Buffer small serde writes.
fn write_contract(output: impl Write, contract: &CapabilityContract) -> anyhow::Result<()> {
    let mut output = BufWriter::with_capacity(8 * 1024, output);
    serde_json::to_writer_pretty(&mut output, contract)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path } => match scan_skill(&path) {
            Ok(contract) => match write_contract(io::stdout().lock(), &contract) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("verdict: failed to write contract: {e}");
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

#[cfg(test)]
mod output_tests;
