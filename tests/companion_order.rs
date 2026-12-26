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
            "verdict-order-{}-{}",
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

#[test]
fn companion_findings_follow_path_order_after_manifest() {
    let fixture = Fixture::new();
    let manifest =
        "---\nname: sample\nallowed-tools: [WebFetch]\n---\nhttps://example.invalid/manifest\n";
    fs::write(fixture.0.join("SKILL.md"), manifest).unwrap();
    let names = [
        "zeta.py", "beta.py", "omega.py", "alpha.py", "gamma.py", "theta.py",
    ];
    let script = "# reference https://example.invalid/sample\n";
    for name in names {
        fs::write(fixture.0.join(name), script).unwrap();
    }
    fs::write(fixture.0.join("ignored.txt"), script).unwrap();
    fs::write(fixture.0.join("neutral.py"), "# format tables\n").unwrap();
    let contract = scan_skill(&fixture.0).unwrap();
    assert_eq!(contract.verdict, Verdict::Match);
    assert!(contract.actual.network);
    assert!(!contract.actual.subprocess);
    assert!(!contract.actual.secret_access);
    let expected = [
        "SKILL.md", "alpha.py", "beta.py", "gamma.py", "omega.py", "theta.py", "zeta.py",
    ];
    let locations: Vec<_> = contract
        .findings
        .iter()
        .map(|finding| {
            finding
                .strip_prefix("actual.network in ")
                .unwrap()
                .split_once(": ")
                .unwrap()
                .0
        })
        .collect();
    assert_eq!(locations, expected);
    // Re-create the same companion files in reverse insertion order. The full
    // serialized contract, including snippets and pinned hash, must agree.
    for name in names {
        fs::remove_file(fixture.0.join(name)).unwrap();
    }
    for name in names.into_iter().rev() {
        fs::write(fixture.0.join(name), script).unwrap();
    }
    let rescanned = scan_skill(&fixture.0).unwrap();
    assert_eq!(
        serde_json::to_vec(&contract).unwrap(),
        serde_json::to_vec(&rescanned).unwrap()
    );
}
