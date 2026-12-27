//! P1 skill scanning: read a skill, build its Capability Contract
//! (declared from frontmatter, actual from source), and emit a verdict.

pub mod actual;
pub mod frontmatter;

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};

use crate::contract::{CapabilityContract, Verdict};
use actual::{capability_from_signals, scan_text, Signal};

const SCRIPT_EXTENSIONS: &[&str] = &["sh", "bash", "py", "js", "ts", "mjs", "cjs"];

/// Locate the SKILL.md given a path that may be a skill dir or the file itself.
fn resolve_skill_md(path: &Path) -> Result<PathBuf> {
    if path.is_dir() {
        let candidate = path.join("SKILL.md");
        if candidate.exists() {
            return Ok(candidate);
        }
        return Err(anyhow!("no SKILL.md found in directory {}", path.display()));
    }
    if path.exists() {
        return Ok(path.to_path_buf());
    }
    Err(anyhow!("path does not exist: {}", path.display()))
}

/// Read the manifest and collect companion paths in stable path order.
/// Companion text is loaded one file at a time during the scan.
fn collect_sources(skill_md: &Path) -> Result<(String, Vec<PathBuf>)> {
    let mut scripts = Vec::new();
    let content = fs::read_to_string(skill_md)
        .with_context(|| format!("reading {}", skill_md.display()))?;

    if let Some(dir) = skill_md.parent() {
        if dir.is_dir() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let is_script = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| SCRIPT_EXTENSIONS.contains(&e))
                    .unwrap_or(false);
                if is_script {
                    scripts.push(p);
                }
            }
        }
    }
    // Directory iteration order is filesystem-dependent; keep emitted
    // contract evidence stable without changing the manifest-first scan.
    scripts.sort_unstable();
    Ok((content, scripts))
}

// Reuse storage across ordinary companion files while keeping the original
// one-file-at-a-time memory bound for unusually large companions.
const MAX_RETAINED_COMPANION_CAPACITY: usize = 256 * 1024;

fn read_companion(path: &Path, text: &mut String) -> io::Result<()> {
    text.clear();
    let mut file = fs::File::open(path)?;
    if let Some(size) = file
        .metadata()
        .ok()
        .and_then(|m| usize::try_from(m.len()).ok())
    {
        text.try_reserve_exact(size).map_err(io::Error::other)?;
    }
    file.read_to_string(text)?;
    Ok(())
}

fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    format!("sha256:{:x}", hasher.finalize())
}

/// Compare declared vs actual and produce the verdict plus findings.
fn decide(declared: &crate::contract::Capability, actual: &crate::contract::Capability, signals: &[Signal]) -> (Verdict, Vec<String>) {
    let mut findings: Vec<String> = signals
        .iter()
        .map(|s| {
            // The final evidence text has a known size; construct it once.
            let mut finding = String::with_capacity(
                "actual. in : \"\"".len() + s.kind.len() + s.where_.len() + s.snippet.len(),
            );
            finding.push_str("actual.");
            finding.push_str(s.kind);
            finding.push_str(" in ");
            finding.push_str(&s.where_);
            finding.push_str(": \"");
            finding.push_str(&s.snippet);
            finding.push('"');
            finding
        })
        .collect();

    // secret access is always notable: skills essentially never legitimately
    // declare it, so any actual secret access is suspicious.
    if actual.secret_access {
        findings.push("skill accesses secrets/credentials but none can be legitimately declared".into());
        return (Verdict::Suspicious, findings);
    }
    if actual.subprocess && !declared.declares_subprocess_tool() {
        findings.push("runs subprocess/shell but did not declare the Bash tool".into());
        return (Verdict::Overreach, findings);
    }
    if actual.network && !declared.declares_network_tool() {
        findings.push("makes network calls but declared no network-capable tool".into());
        return (Verdict::Overreach, findings);
    }
    (Verdict::Match, findings)
}

/// Scan a skill at `path` and return its Capability Contract.
pub fn scan_skill(path: &Path) -> Result<CapabilityContract> {
    let skill_md = resolve_skill_md(path)?;
    let (skill_content, scripts) = collect_sources(&skill_md)?;

    let declared = frontmatter::declared_capability(&skill_content)?;

    let mut signals: Vec<Signal> = Vec::new();
    scan_text(&skill_content, "SKILL.md", &mut signals);
    let mut text = String::new();
    for p in scripts {
        if read_companion(&p, &mut text).is_ok() {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            scan_text(&text, &name, &mut signals);
        }
        if text.capacity() > MAX_RETAINED_COMPANION_CAPACITY {
            text = String::new();
        }
    }
    drop(text);
    let actual = capability_from_signals(&signals);

    let (verdict, findings) = decide(&declared, &actual, &signals);

    let skill_id = skill_md
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".into());

    Ok(CapabilityContract {
        skill_id,
        content_hash: sha256_hex(&skill_content),
        declared,
        actual,
        verdict,
        findings,
    })
}
