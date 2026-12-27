use super::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use verdict::contract::{Capability, Verdict};

struct MeasuringAllocator;
#[global_allocator]
static ALLOCATOR: MeasuringAllocator = MeasuringAllocator;

thread_local! {
    static LARGE_REQUESTS: Cell<Option<usize>> = const { Cell::new(None) };
}
fn account(size: usize) {
    if size >= 64 * 1024 {
        let _ = LARGE_REQUESTS.try_with(|state| {
            if let Some(count) = state.get() {
                state.set(Some(count + 1));
            }
        });
    }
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

fn contract(count: usize) -> CapabilityContract {
    CapabilityContract {
        skill_id: "sample-é/日本語".into(),
        content_hash: "sha256:synthetic".into(),
        declared: Capability::default(),
        actual: Capability::default(),
        verdict: Verdict::Match,
        findings: (0..count)
            .map(|i| format!("note in source_{i:05}.py: \\\"quoted\\\\ 雪🙂\\n\""))
            .collect(),
    }
}

#[test]
fn pretty_output_matches_existing_json_without_large_buffer() {
    let contract = contract(16_384);
    let expected = serde_json::to_string_pretty(&contract).unwrap() + "\n";
    let mut output = Vec::with_capacity(expected.len());
    LARGE_REQUESTS.with(|state| state.set(Some(0)));
    let result = write_contract(&mut output, &contract);
    let large = LARGE_REQUESTS.with(|state| state.replace(None)).unwrap();
    result.unwrap();
    assert_eq!(output, expected.as_bytes());
    eprintln!(
        "output bytes={} large allocation requests={large}",
        output.len()
    );
    assert_eq!(large, 0, "unexpected output-sized allocation");
}

#[test]
fn output_errors_are_reported_instead_of_silently_lost() {
    struct Broken(bool);
    impl Write for Broken {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.0 {
                Err(io::Error::other("synthetic write failure"))
            } else {
                Ok(data.len())
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("synthetic flush failure"))
        }
    }
    for fail_write in [true, false] {
        let err = write_contract(Broken(fail_write), &contract(1)).unwrap_err();
        assert!(err.to_string().contains(if fail_write {
            "write failure"
        } else {
            "flush failure"
        }));
    }
}
