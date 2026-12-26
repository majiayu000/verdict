use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fs;

use verdict::contract::Verdict;
use verdict::scan::scan_skill;

struct MeasuringAllocator;
#[global_allocator]
static ALLOCATOR: MeasuringAllocator = MeasuringAllocator;

thread_local! {
    static LARGE: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

fn account(size: usize) {
    let _ = LARGE.try_with(|state| {
        if let Some((threshold, bytes)) = state.get() {
            if size >= threshold {
                state.set(Some((threshold, bytes + size)));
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
        System.dealloc(ptr, layout)
    }
}

#[test]
fn lowercase_ascii_companions_need_no_normalized_copy() {
    let dir = std::env::temp_dir().join(format!("verdict-companion-case-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("SKILL.md"),
        "---\nname: sample\nallowed-tools: [WebFetch]\n---\nFormatting examples.\n",
    )
    .unwrap();
    // Comment text is scanned, not executed; the example URL is never fetched.
    let body = format!(
        "# reference https://example.invalid/path\n{}",
        "# formatting example only\n".repeat(8192)
    );
    let uppercase = body.to_ascii_uppercase();
    const FILES: usize = 16;
    let mut requests = Vec::new();
    for content in [&body, &uppercase] {
        for i in 0..FILES {
            fs::write(dir.join(format!("reference_{i:02}.py")), content).unwrap();
        }
        LARGE.with(|state| state.set(Some((content.len(), 0))));
        let contract = scan_skill(&dir).unwrap();
        let (_, requested) = LARGE.with(|state| state.replace(None)).unwrap();
        requests.push(requested);
        assert_eq!(contract.verdict, Verdict::Match);
        assert!(contract.actual.network);
        assert!(!contract.actual.subprocess);
        assert!(!contract.actual.secret_access);
        let marker = body.find("https://").unwrap();
        let snippet = content[marker.saturating_sub(20)..(marker + 8 + 30).min(content.len())]
            .replace('\n', " ");
        assert_eq!(
            contract.findings,
            (0..FILES)
                .map(|i| format!("actual.network in reference_{i:02}.py: \"{snippet}\""))
                .collect::<Vec<_>>()
        );
    }
    fs::remove_dir_all(&dir).unwrap();
    let (lower, upper) = (requests[0], requests[1]);
    eprintln!(
        "lowercase requested bytes={lower}, uppercase requested bytes={upper}, companion payload bytes={}",
        body.len() * FILES
    );
    assert!(
        lower + body.len() * FILES <= upper,
        "lowercase companions allocated redundant normalized copies"
    );
}
