//! P1 skill scanning: read a skill, build its Capability Contract
//! (declared from frontmatter, actual from source), and emit a verdict.

pub mod actual;
pub mod frontmatter;

use std::fs;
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

/// Collect the text blobs to analyze: SKILL.md body plus scripts in the skill dir.
///
/// Symlinked script files are rejected fail-closed: detected via `DirEntry::file_type()`
/// (does not follow links) before any `read_to_string`, so host file contents never enter
/// findings. Returns `(sources, rejection_findings)`.
fn collect_sources(skill_md: &Path) -> Result<(Vec<(String, String)>, Vec<String>)> {
    let mut sources = Vec::new();
    let mut rejections = Vec::new();
    let content = fs::read_to_string(skill_md)
        .with_context(|| format!("reading {}", skill_md.display()))?;
    sources.push(("SKILL.md".to_string(), content));

    if let Some(dir) = skill_md.parent() {
        if dir.is_dir() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let p = entry.path();
                let is_script = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| SCRIPT_EXTENSIONS.contains(&e))
                    .unwrap_or(false);
                if !is_script {
                    continue;
                }

                let name = p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();

                // Check symlink/metadata before Path::is_file()/read — those follow links.
                let file_type = entry.file_type().with_context(|| {
                    format!("inspecting file type of {}", p.display())
                })?;
                if file_type.is_symlink() {
                    rejections.push(format!(
                        "rejected symlink script {}: scan will not follow link targets",
                        name
                    ));
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }

                if let Ok(text) = fs::read_to_string(&p) {
                    sources.push((name, text));
                }
            }
        }
    }
    Ok((sources, rejections))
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
        .map(|s| format!("actual.{} in {}: \"{}\"", s.kind, s.where_, s.snippet))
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
    let (sources, rejections) = collect_sources(&skill_md)?;

    let skill_content = &sources
        .iter()
        .find(|(name, _)| name == "SKILL.md")
        .map(|(_, c)| c.clone())
        .ok_or_else(|| anyhow!("SKILL.md missing from sources"))?;

    let declared = frontmatter::declared_capability(skill_content)?;

    let mut signals: Vec<Signal> = Vec::new();
    for (name, text) in &sources {
        scan_text(text, name, &mut signals);
    }
    let actual = capability_from_signals(&signals);

    let (mut verdict, mut findings) = decide(&declared, &actual, &signals);
    if !rejections.is_empty() {
        findings.extend(rejections);
        // Symlinked scripts are a host-escape vector; treat as suspicious.
        verdict = Verdict::Suspicious;
    }

    let skill_id = skill_md
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".into());

    Ok(CapabilityContract {
        skill_id,
        content_hash: sha256_hex(skill_content),
        declared,
        actual,
        verdict,
        findings,
    })
}
