//! Parse SKILL.md frontmatter into the `declared` capability profile.
//!
//! Fail-closed: a skill without parseable frontmatter cannot be trusted, so we
//! return an error rather than silently assuming a benign declaration.

use anyhow::{anyhow, Result};
use serde::Deserialize;

use crate::contract::Capability;

#[derive(Debug, Deserialize)]
struct RawFrontmatter {
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
    #[serde(default, rename = "allowed-tools")]
    allowed_tools: Vec<String>,
}

/// Extract the YAML frontmatter block (between the leading `---` fences).
fn extract_frontmatter(content: &str) -> Result<&str> {
    let trimmed = content.trim_start();
    let rest = trimmed
        .strip_prefix("---")
        .ok_or_else(|| anyhow!("no frontmatter: SKILL.md must start with '---'"))?;
    let end = rest
        .find("\n---")
        .ok_or_else(|| anyhow!("unterminated frontmatter: missing closing '---'"))?;
    Ok(&rest[..end])
}

/// Parse SKILL.md content into the declared capability profile.
pub fn declared_capability(content: &str) -> Result<Capability> {
    let yaml = extract_frontmatter(content)?;
    let raw: RawFrontmatter = serde_yaml::from_str(yaml)
        .map_err(|e| anyhow!("invalid frontmatter YAML: {e}"))?;
    Ok(Capability {
        allowed_tools: raw.allowed_tools,
        // Frontmatter has no standard field for network/subprocess/secret intent;
        // those are derived from declared tools at verdict time, so default false.
        network: false,
        subprocess: false,
        secret_access: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_allowed_tools() {
        let md = "---\nname: demo\nallowed-tools: [Bash, Read]\n---\n# body\n";
        let cap = declared_capability(md).unwrap();
        assert_eq!(cap.allowed_tools, vec!["Bash", "Read"]);
    }

    #[test]
    fn empty_allowed_tools_defaults_empty() {
        let md = "---\nname: demo\n---\nbody\n";
        let cap = declared_capability(md).unwrap();
        assert!(cap.allowed_tools.is_empty());
    }

    #[test]
    fn missing_frontmatter_is_error() {
        assert!(declared_capability("# no frontmatter\n").is_err());
    }

    #[test]
    fn unterminated_frontmatter_is_error() {
        assert!(declared_capability("---\nname: x\nno close").is_err());
    }
}
