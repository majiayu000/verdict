use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use verdict::contract::Verdict;
use verdict::scan::scan_skill;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verdict-unicode-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Oracle uses the known original documentation URL, not lowercase offsets or
// scanner helpers. Round the byte context outward only to complete scalars.
fn expected_finding(text: &str, marker: &str, source: &str) -> String {
    let pos = text.find(marker).unwrap();
    let low = pos.saturating_sub(20);
    let high = (pos + marker.len() + 30).min(text.len());
    let boundaries: Vec<_> = text
        .char_indices()
        .map(|(i, _)| i)
        .chain([text.len()])
        .collect();
    let start = *boundaries.iter().rev().find(|&&i| i <= low).unwrap();
    let end = *boundaries.iter().find(|&&i| i >= high).unwrap();
    format!(
        "actual.network in {source}: \"{}\"",
        text[start..end].replace('\n', " ")
    )
}

#[test]
fn multilingual_scan_evidence_preserves_original_text() {
    let fixture = Fixture::new();
    let manifest_header = "---\nname: sample\nallowed-tools: [WebFetch]\n---\n";
    let contexts = [
        "",
        "reference notes",
        "中文文档，阅读说明与示例入口，更多内容",
        "日本語の参考資料、詳細な説明と使用例",
        "İstanbul guide – résumé and examples",
        "Kelvin reference – measurements and symbols",
        "ΟΣ χρήσιμες σημειώσεις και παραδείγματα",
        "An emoji 🙂📚🧭 reference section",
        "İstanbul Kelvin ΟΣ — multilingual reference",
    ];
    let mut failures = Vec::new();
    for (i, before) in contexts.iter().enumerate() {
        for (j, after) in contexts.iter().enumerate() {
            let marker = if (i + j) % 2 == 0 {
                "https://"
            } else {
                "HTTPS://"
            };
            let prose = format!("{before} {marker}example.invalid/docs {after}\n");
            let manifest = format!("{manifest_header}{prose}");
            let companion = format!("# {prose}");
            fs::write(fixture.0.join("SKILL.md"), &manifest).unwrap();
            fs::write(fixture.0.join("notes.py"), &companion).unwrap();
            let expected = [
                expected_finding(&manifest, marker, "SKILL.md"),
                expected_finding(&companion, marker, "notes.py"),
            ];
            match std::panic::catch_unwind(|| scan_skill(&fixture.0).unwrap()) {
                Ok(contract)
                    if contract.verdict == Verdict::Match
                        && contract.actual.network
                        && !contract.actual.subprocess
                        && !contract.actual.secret_access
                        && contract.findings == expected => {}
                Ok(_) => failures.push(format!("case {i},{j}: incorrect Unicode evidence")),
                Err(_) => failures.push(format!("case {i},{j}: scan panicked")),
            }
        }
    }

    // The real CLI uses the same public entrypoint and must emit the same
    // complete JSON for this benign multilingual documentation fixture.
    let cli = std::process::Command::new(env!("CARGO_BIN_EXE_verdict"))
        .args(["scan", fixture.0.to_str().unwrap()])
        .output()
        .unwrap();
    if !cli.status.success() {
        failures.push("CLI did not emit a successful scan contract".to_string());
    } else if let Ok(Ok(contract)) = std::panic::catch_unwind(|| scan_skill(&fixture.0)) {
        let output: serde_json::Value = serde_json::from_slice(&cli.stdout).unwrap();
        assert_eq!(output, serde_json::to_value(contract).unwrap());
    }
    assert!(
        failures.is_empty(),
        "{} failures across 81 public scans and 1 CLI control: {}",
        failures.len(),
        failures.join("; ")
    );
}
