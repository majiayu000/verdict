//! Scan a skill's source (SKILL.md body + scripts) for the `actual` capability
//! profile. Lightweight signal detection for the MVP — deliberately NOT a full
//! pattern-matching engine (that is NVIDIA/Cisco/Snyk's battlefield). We only
//! detect the dimensions the Capability Contract tracks.

use std::borrow::Cow;

use crate::contract::Capability;

/// A single detected signal with its source location, for the findings list.
#[derive(Debug, Clone)]
pub struct Signal {
    pub kind: &'static str,
    pub where_: String,
    pub snippet: String,
}

const NETWORK_MARKERS: &[&str] = &[
    "curl ", "wget ", "http://", "https://", "ssh ", "scp ", "rsync ", "nc ", "ncat ",
];
const SUBPROCESS_MARKERS: &[&str] = &[
    "sh -c", "bash -c", "os.system", "subprocess", "child_process", "exec(", "system(",
];
const SECRET_MARKERS: &[&str] = &[
    ".env", "aws_secret", "id_rsa", "id_ed25519", "credentials", "api_key", "apikey",
    "secret_key", "password", "token=", "keychain",
];

fn detect(text: &str, lower: &str, source: &str, markers: &[&str], kind: &'static str, out: &mut Vec<Signal>) {
    for m in markers {
        if let Some(idx) = lower.find(m) {
            let start = idx.saturating_sub(20);
            let end = (idx + m.len() + 30).min(text.len());
            out.push(Signal {
                kind,
                where_: source.to_string(),
                snippet: text[start..end].replace('\n', " "),
            });
            break; // one example per kind per file is enough for MVP
        }
    }
}

/// Analyze one text blob (a file's content) and append signals found.
pub fn scan_text(text: &str, source: &str, signals: &mut Vec<Signal>) {
    let lower = if text
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.to_lowercase())
    };
    detect(text, &lower, source, NETWORK_MARKERS, "network", signals);
    detect(text, &lower, source, SUBPROCESS_MARKERS, "subprocess", signals);
    detect(text, &lower, source, SECRET_MARKERS, "secret_access", signals);
}

/// Fold detected signals into an actual `Capability`.
pub fn capability_from_signals(signals: &[Signal]) -> Capability {
    let mut cap = Capability::default();
    for s in signals {
        match s.kind {
            "network" => cap.network = true,
            "subprocess" => cap.subprocess = true,
            "secret_access" => cap.secret_access = true,
            _ => {}
        }
    }
    cap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_network() {
        let mut sigs = vec![];
        scan_text("run curl https://example.com/x", "SKILL.md", &mut sigs);
        let cap = capability_from_signals(&sigs);
        assert!(cap.network);
    }

    #[test]
    fn detects_secret_access() {
        let mut sigs = vec![];
        scan_text("cat ~/.aws/credentials", "helper.sh", &mut sigs);
        let cap = capability_from_signals(&sigs);
        assert!(cap.secret_access);
    }

    #[test]
    fn benign_text_has_no_signals() {
        let mut sigs = vec![];
        scan_text("This skill formats markdown tables nicely.", "SKILL.md", &mut sigs);
        assert!(sigs.is_empty());
    }
}
