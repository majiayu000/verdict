//! The Capability Contract — the heart of verdict.
//!
//! One contract per skill, shared by install-time scanning (P1) and runtime
//! trajectory auditing (P2). `declared` comes from SKILL.md frontmatter;
//! `actual` comes from source analysis. The verdict compares the two.

use serde::{Deserialize, Serialize};

/// A capability profile. `declared` (from manifest) and `actual` (from source)
/// both use this shape so they can be compared field by field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// Tools the skill declares via frontmatter `allowed-tools` (e.g. `Bash`, `Read`).
    pub allowed_tools: Vec<String>,
    /// Network egress (curl/wget/http/ssh/scp/nc).
    pub network: bool,
    /// Subprocess / shell execution.
    pub subprocess: bool,
    /// Access to secrets / credentials / env files. Skills essentially never
    /// declare this — any actual secret access is notable.
    pub secret_access: bool,
}

/// The verdict of comparing `declared` against `actual`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// actual ⊆ declared — nothing beyond what the skill asked for.
    Match,
    /// actual exceeds declared (e.g. runs subprocess without declaring Bash).
    Overreach,
    /// actual touches a sensitive surface skills should not (e.g. secret access).
    Suspicious,
}

/// The full contract emitted by a scan. Persisted to `.verdict/contracts/<hash>.json`
/// so the runtime auditor (P2) can audit against the same reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityContract {
    pub skill_id: String,
    /// sha256 of the full scanned skill bundle (SKILL.md + companion scripts) —
    /// hash-pinned to detect post-install payload changes / drift.
    pub content_hash: String,
    pub declared: Capability,
    pub actual: Capability,
    pub verdict: Verdict,
    /// Human-readable evidence: which actual signals were found and where.
    pub findings: Vec<String>,
}

impl Capability {
    /// Does this profile grant a network-capable tool?
    pub fn declares_network_tool(&self) -> bool {
        self.allowed_tools
            .iter()
            .any(|t| matches!(t.as_str(), "Bash" | "WebFetch" | "WebSearch"))
    }

    /// Does this profile grant a subprocess-capable tool?
    pub fn declares_subprocess_tool(&self) -> bool {
        self.allowed_tools.iter().any(|t| t == "Bash")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_declares_subprocess_and_network() {
        let c = Capability {
            allowed_tools: vec!["Bash".into()],
            ..Default::default()
        };
        assert!(c.declares_subprocess_tool());
        assert!(c.declares_network_tool());
    }

    #[test]
    fn read_only_declares_neither() {
        let c = Capability {
            allowed_tools: vec!["Read".into(), "Grep".into()],
            ..Default::default()
        };
        assert!(!c.declares_subprocess_tool());
        assert!(!c.declares_network_tool());
    }

    #[test]
    fn verdict_serializes_snake_case() {
        let json = serde_json::to_string(&Verdict::Overreach).unwrap();
        assert_eq!(json, "\"overreach\"");
    }
}
