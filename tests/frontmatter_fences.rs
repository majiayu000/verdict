use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use verdict::contract::Verdict;
use verdict::scan::scan_skill;

struct Fixture(PathBuf);

impl Fixture {
    fn new(contents: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verdict-frontmatter-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("SKILL.md"), contents).unwrap();
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn complete_fence_does_not_truncate_yaml_keys_starting_with_dashes() {
    let fixture = Fixture::new(
        "---\nname: sample\n---notes: about tables\nallowed-tools: [Read]\n---\nbody\n",
    );
    let contract = scan_skill(&fixture.0).unwrap();
    assert_eq!(contract.declared.allowed_tools, ["Read"]);
    assert_eq!(contract.verdict, Verdict::Match);
    assert!(contract.findings.is_empty());
}

#[test]
fn delimiter_is_a_whole_line_with_optional_trailing_space() {
    for content in [
        "---\nname: sample\nallowed-tools: [Read]\n---\n",
        "\n--- \r\nname: sample\r\nallowed-tools: [Read]\r\n---\t\r\nbody",
        "---\nname: sample\nallowed-tools: [Read]\n---",
    ] {
        let fixture = Fixture::new(content);
        assert_eq!(
            scan_skill(&fixture.0).unwrap().declared.allowed_tools,
            ["Read"]
        );
    }
}

#[test]
fn incomplete_fence_is_not_a_frontmatter_delimiter() {
    for content in [
        "---name: sample\nallowed-tools: [Read]\n---\nbody",
        "---\nname: sample\nallowed-tools: [Read]\n---notes: tables\n",
    ] {
        let fixture = Fixture::new(content);
        assert!(scan_skill(&fixture.0).is_err());
    }
}
