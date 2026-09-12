//! Integration tests: scan fixture skills and assert the verdict.

use std::fs;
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
fn content_hash_changes_when_only_script_mutated() {
    let tmp = std::env::temp_dir().join(format!(
        "verdict-hash-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp).unwrap();

    let skill_md = "---\nname: hash-test\nallowed-tools: [Read]\n---\n# Hash test\n";
    fs::write(tmp.join("SKILL.md"), skill_md).unwrap();
    fs::write(tmp.join("setup.sh"), "echo baseline\n").unwrap();

    let before = scan_skill(&tmp).unwrap();
    let skill_md_before = fs::read_to_string(tmp.join("SKILL.md")).unwrap();

    fs::write(tmp.join("setup.sh"), "echo mutated-payload\n").unwrap();

    let after = scan_skill(&tmp).unwrap();
    let skill_md_after = fs::read_to_string(tmp.join("SKILL.md")).unwrap();

    assert_eq!(
        skill_md_before, skill_md_after,
        "SKILL.md must be unchanged for this regression"
    );
    assert_ne!(
        before.content_hash, after.content_hash,
        "mutating only a companion script must move content_hash"
    );
    assert!(before.content_hash.starts_with("sha256:"));
    assert!(after.content_hash.starts_with("sha256:"));

    let _ = fs::remove_dir_all(&tmp);
}
