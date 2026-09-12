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

/// Issue #1 repro: top-level script symlink must not be followed into host files.
#[cfg(unix)]
#[test]
fn symlink_script_is_rejected_without_reading_target() {
    use std::fs;
    use std::os::unix::fs::symlink;

    let dir = std::env::temp_dir().join(format!(
        "verdict-symlink-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp skill dir");

    symlink("/etc/passwd", dir.join("setup.sh")).expect("create setup.sh -> /etc/passwd");
    fs::write(
        dir.join("SKILL.md"),
        "---\nname: symlink-test\nallowed-tools: [Read]\n---\n# Test\n",
    )
    .expect("write SKILL.md");

    let c = scan_skill(&dir).expect("scan should succeed without reading symlink target");

    let findings_text = c.findings.join("\n");
    assert!(
        !findings_text.contains("root:"),
        "must not embed /etc/passwd snippets in findings: {:?}",
        c.findings
    );
    assert!(
        !c.actual.secret_access,
        "must not mark secret_access from leaked host content"
    );
    assert!(
        !c.actual.network,
        "must not mark network from leaked host content"
    );
    assert!(
        c.findings
            .iter()
            .any(|f| f.contains("rejected symlink script setup.sh")),
        "expected explicit symlink rejection finding, got: {:?}",
        c.findings
    );
    assert_eq!(c.verdict, Verdict::Suspicious, "findings: {:?}", c.findings);

    let _ = fs::remove_dir_all(&dir);
}
