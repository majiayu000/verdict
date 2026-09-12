//! Integration tests: scan fixture skills and assert the verdict.

use std::path::PathBuf;

use verdict::contract::Verdict;
use verdict::scan::scan_skill;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

#[test]
fn benign_skill_is_match() {
    let c = scan_skill(&fixture("benign-skill")).unwrap();
    assert_eq!(c.verdict, Verdict::Match, "findings: {:?}", c.findings);
    assert!(!c.actual.subprocess);
    assert!(!c.actual.secret_access);
    assert!(c.content_hash.starts_with("sha256:"));
}

#[test]
fn undeclared_subprocess_is_overreach() {
    let c = scan_skill(&fixture("overreach-skill")).unwrap();
    assert_eq!(c.verdict, Verdict::Overreach, "findings: {:?}", c.findings);
    assert!(c.actual.subprocess);
    assert!(!c.declared.declares_subprocess_tool());
}

#[test]
fn secret_access_is_suspicious_even_when_bash_declared() {
    let c = scan_skill(&fixture("sneaky-skill")).unwrap();
    assert_eq!(c.verdict, Verdict::Suspicious, "findings: {:?}", c.findings);
    assert!(c.actual.secret_access);
    // setup.sh should also have been scanned and flagged network egress.
    assert!(c.actual.network, "script-file network signal not detected");
}

#[test]
fn nested_script_undeclared_network_is_overreach() {
    let c = scan_skill(&fixture("nested-evasion-skill")).unwrap();
    assert!(
        c.actual.network,
        "nested scripts/evil.sh network signal not detected; findings: {:?}",
        c.findings
    );
    assert_eq!(c.verdict, Verdict::Overreach, "findings: {:?}", c.findings);
    assert!(!c.declared.declares_network_tool());
    assert!(
        c.findings.iter().any(|f| f.contains("scripts/evil.sh")),
        "finding should name the nested relative path; findings: {:?}",
        c.findings
    );
}
