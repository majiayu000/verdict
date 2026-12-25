use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fs;
use verdict::contract::Verdict;
use verdict::scan::scan_skill;

struct MeasuringAllocator;
#[global_allocator]
static ALLOCATOR: MeasuringAllocator = MeasuringAllocator;

thread_local! {
    // threshold, live bytes, peak bytes
    static LARGE: Cell<Option<(usize, usize, usize)>> = const { Cell::new(None) };
}

fn account(old: usize, new: usize) {
    let _ = LARGE.try_with(|state| {
        if let Some((threshold, live, peak)) = state.get() {
            let live = live.saturating_sub(if old >= threshold { old } else { 0 })
                + if new >= threshold { new } else { 0 };
            state.set(Some((threshold, live, peak.max(live))));
        }
    });
}

unsafe impl GlobalAlloc for MeasuringAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            account(0, layout.size());
        }
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc_zeroed(layout);
        if !ptr.is_null() {
            account(0, layout.size());
        }
        ptr
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let ptr = System.realloc(ptr, layout, size);
        if !ptr.is_null() {
            account(layout.size(), size);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        account(layout.size(), 0);
        System.dealloc(ptr, layout);
    }
}

#[test]
fn many_companion_files_do_not_need_to_reside_in_memory_together() {
    let dir = std::env::temp_dir().join(format!("verdict-companion-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("SKILL.md"),
        "---\nname: sample\nallowed-tools: [Read]\n---\nformat tables.\n",
    )
    .unwrap();
    let body = "format tables nicely.\n".repeat(32_768);
    for i in 0..16 {
        fs::write(dir.join(format!("companion_{i}.py")), &body).unwrap();
    }
    LARGE.with(|s| s.set(Some((body.len(), 0, 0))));
    let report = scan_skill(&dir).unwrap();
    let (_, _, peak) = LARGE.with(|s| s.replace(None)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(report.verdict, Verdict::Match);
    assert_eq!(report.declared.allowed_tools, vec!["Read"]);
    assert!(report.findings.is_empty());
    eprintln!(
        "companion bytes={}, large allocation peak={peak}",
        body.len()
    );
    assert!(
        peak < body.len() * 4,
        "companion memory budget exceeded: {peak}"
    );
}
