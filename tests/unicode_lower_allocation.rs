use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use verdict::scan::actual::scan_text;

struct Tracker;
thread_local! {
    static LARGE: Cell<Option<usize>> = const { Cell::new(None) };
}
#[global_allocator]
static ALLOC: Tracker = Tracker;
unsafe impl GlobalAlloc for Tracker {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= 64 * 1024 {
            let _ = LARGE.try_with(|c| {
                if let Some(n) = c.get() {
                    c.set(Some(n + layout.size()));
                }
            });
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[test]
fn lowercase_multilingual_text_needs_no_normalized_copy() {
    let text = format!(
        "{}https://example.invalid/docs{}",
        "日語é😀".repeat(16384),
        "中文é".repeat(10)
    );
    let pos = text.find("https://").unwrap();
    let mut start = pos - 20;
    let mut end = pos + 8 + 30;
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    while !text.is_char_boundary(end) {
        end += 1;
    }
    let mut signals = Vec::new();
    LARGE.with(|c| c.set(Some(0)));
    scan_text(&text, "sample.md", &mut signals);
    let allocated = LARGE.with(|c| c.replace(None)).unwrap();
    assert_eq!(signals.len(), 1);
    assert_eq!(signals[0].kind, "network");
    assert_eq!(signals[0].where_, "sample.md");
    assert_eq!(signals[0].snippet, text[start..end]);
    eprintln!("payload={} large allocation bytes={allocated}", text.len());
    assert_eq!(allocated, 0);
}
