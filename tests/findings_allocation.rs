use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fs;
use verdict::contract::Verdict;
use verdict::scan::scan_skill;

struct MeasuringAllocator;
#[global_allocator]
static ALLOCATOR: MeasuringAllocator = MeasuringAllocator;

thread_local! {
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

fn account() {
    let _ = COUNT.try_with(|state| {
        if let Some(count) = state.get() {
            state.set(Some(count + 1));
        }
    });
}

unsafe impl GlobalAlloc for MeasuringAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        account();
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        account();
        System.alloc_zeroed(layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        account();
        System.realloc(ptr, layout, size)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[test]
fn whole_scan_formats_findings_with_bounded_allocations() {
    let dir = std::env::temp_dir().join(format!("verdict-findings-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let manifest = "---\nname: sample\nallowed-tools: [WebFetch]\n---\nFormatting examples.\n";
    fs::write(dir.join("SKILL.md"), manifest).unwrap();
    // Plain text only. No script is executed and no URL is fetched.
    let source = "# Example reference: https://example.invalid/path\n";
    for i in 0..512 {
        fs::write(dir.join(format!("reference_{i:04}.py")), source).unwrap();
    }
    COUNT.with(|state| state.set(Some(0)));
    let contract = scan_skill(&dir).unwrap();
    let requested = COUNT.with(|state| state.replace(None)).unwrap();
    // Same file names, lengths and body sizes with no reference markers. This
    // cancels filesystem/path allocation differences across operating systems.
    let neutral = source.replace("https://", "example/");
    for i in 0..512 {
        fs::write(dir.join(format!("reference_{i:04}.py")), &neutral).unwrap();
    }
    COUNT.with(|state| state.set(Some(0)));
    let control = scan_skill(&dir).unwrap();
    let control_requested = COUNT.with(|state| state.replace(None)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(control.verdict, Verdict::Match);
    assert!(control.findings.is_empty());
    assert_eq!(contract.verdict, Verdict::Match);
    assert!(contract.actual.network);
    assert!(!contract.actual.subprocess);
    assert!(!contract.actual.secret_access);
    let index = source.find("https://").unwrap();
    let snippet =
        source[index.saturating_sub(20)..(index + 8 + 30).min(source.len())].replace('\n', " ");
    let mut findings = contract.findings;
    findings.sort_unstable();
    assert_eq!(
        findings,
        (0..512)
            .map(|i| format!("actual.network in reference_{i:04}.py: \"{snippet}\""))
            .collect::<Vec<_>>()
    );
    let extra = requested - control_requested;
    eprintln!(
        "finding count=512 allocation/reallocation requests={requested} control={control_requested} extra={extra}"
    );
    assert!(
        extra < 512 * 4,
        "finding allocation budget exceeded: {extra}"
    );
}
