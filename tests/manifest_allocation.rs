use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use verdict::contract::Verdict;
use verdict::scan::scan_skill;

struct MeasuringAllocator;
thread_local! {
    static LARGE: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}
#[global_allocator]
static ALLOCATOR: MeasuringAllocator = MeasuringAllocator;

fn account(size: usize) {
    let _ = LARGE.try_with(|s| {
        if let Some((threshold, bytes)) = s.get() {
            if size >= threshold {
                s.set(Some((threshold, bytes + size)));
            }
        }
    });
}
unsafe impl GlobalAlloc for MeasuringAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        account(layout.size());
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        account(layout.size());
        System.alloc_zeroed(layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        account(size);
        System.realloc(ptr, layout, size)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

#[test]
fn large_manifest_scan_does_not_clone_manifest_for_metadata() {
    static SERIAL: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "verdict-alloc-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let content = format!(
        "---\nname: sample\nallowed-tools: [Read]\n---\n{}",
        "format tables nicely.\n".repeat(49_152)
    );
    fs::write(dir.join("SKILL.md"), &content).unwrap();
    LARGE.with(|s| s.set(Some((content.len(), 0))));
    let report = scan_skill(&dir).unwrap();
    let (_, requested) = LARGE.with(|s| s.replace(None)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(report.verdict, Verdict::Match);
    assert_eq!(report.declared.allowed_tools, vec!["Read"]);
    assert!(report.findings.is_empty());
    assert!(report.content_hash.starts_with("sha256:"));
    eprintln!(
        "manifest bytes={}, large allocation requests={requested}",
        content.len()
    );
    assert!(
        requested < content.len() * 9 / 2,
        "manifest-sized allocation budget exceeded: {requested}"
    );
}
