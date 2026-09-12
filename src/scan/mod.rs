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
/// Bound recursive walks so nested `scripts/` / `bin/` are covered without
/// unbounded traversal of huge trees or symlink escapes.
const MAX_WALK_DEPTH: usize = 8;
const MAX_SCRIPT_SOURCES: usize = 200;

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

fn is_script_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| SCRIPT_EXTENSIONS.contains(&e))
        .unwrap_or(false)
}

fn script_source_count(sources: &[(String, String)]) -> usize {
    sources.iter().filter(|(name, _)| name != "SKILL.md").count()
}

/// Recursively collect script files under `dir`, staying inside `root_canon`.
fn walk_scripts(
    dir: &Path,
    skill_root: &Path,
    root_canon: &Path,
    depth: usize,
    sources: &mut Vec<(String, String)>,
) -> Result<()> {
    if depth > MAX_WALK_DEPTH || script_source_count(sources) >= MAX_SCRIPT_SOURCES {
        return Ok(());
    }

    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(()),
    };

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Skip hidden files/dirs (e.g. .git) and SKILL.md (already collected).
        if name_str.starts_with('.') || name_str == "SKILL.md" {
            continue;
        }

        let Ok(canon) = fs::canonicalize(&path) else {
            continue;
        };
        if !canon.starts_with(root_canon) {
            continue;
        }

        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            walk_scripts(&path, skill_root, root_canon, depth + 1, sources)?;
            continue;
        }
        if !file_type.is_file() || !is_script_path(&path) {
            continue;
        }
        if script_source_count(sources) >= MAX_SCRIPT_SOURCES {
            break;
        }
        if let Ok(text) = fs::read_to_string(&path) {
            let relative = path
                .strip_prefix(skill_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            sources.push((relative, text));
        }
    }
    Ok(())
}

/// Collect the text blobs to analyze: SKILL.md body plus scripts under the skill dir.
fn collect_sources(skill_md: &Path) -> Result<Vec<(String, String)>> {
    let mut sources = Vec::new();
    let content = fs::read_to_string(skill_md)
        .with_context(|| format!("reading {}", skill_md.display()))?;
    sources.push(("SKILL.md".to_string(), content));

    if let Some(dir) = skill_md.parent() {
        if dir.is_dir() {
            let root_canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            walk_scripts(dir, dir, &root_canon, 0, &mut sources)?;
        }
    }
    Ok(sources)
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
    let sources = collect_sources(&skill_md)?;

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

    let (verdict, findings) = decide(&declared, &actual, &signals);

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
