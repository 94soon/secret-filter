//! The memory of a search with rules and texts that could need far too much. It is
//! counted for the whole process, so this file has only one test.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use secret_filter::{Filter, FindError, FindOptions};

struct Counting;

static USED: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to the system allocator as it is.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let used = USED.fetch_add(layout.size(), Relaxed) + layout.size();
        MOST.fetch_max(used, Relaxed);
        // SAFETY: the caller keeps the rules of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        USED.fetch_sub(layout.size(), Relaxed);
        // SAFETY: the caller keeps the rules of `dealloc`.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn the_memory_does_not_grow_with_rules_times_text() {
    let rules = |count: usize, regex: &str| {
        let rule = |i| format!("[[rules]]\nid = '{i}'\nregex = '{regex}'\n");
        (0..count).map(rule).collect::<String>()
    };
    let config = |toml: &str| Filter::with_configs(&[toml]).unwrap();
    let file = |toml: &str| Filter::from_rule_file(&format!("version = 1\n{toml}")).unwrap();
    let whole = rules(3_000, "(?s)^.+");
    let long_name = format!("{}description = '{}'", rules(1, "a"), "d".repeat(100_000));
    let groups = rules(1, &format!("(?:{}a?b?{}){{1000}}", "(".repeat(100), ")".repeat(100)));
    let too_many = Err(FindError::TooManyFindings);
    for (name, filter, text, expected) in [
        ("file, long findings", file(&whole), "ab".repeat(50_000), Ok(3_000)),
        ("config, long findings", config(&whole), "ab".repeat(50_000), Ok(3_000)),
        ("file, long description", file(&long_name), "a ".repeat(5_000), too_many.clone()),
        ("config, long description", config(&long_name), "a ".repeat(5_000), too_many),
        ("config, groups", config(&groups), "ab".into(), Ok(1)),
    ] {
        let before = USED.load(Relaxed);
        MOST.store(before, Relaxed);
        let found = filter.find(&text, &FindOptions::default()).map(|found| found.len());
        let needed = (MOST.load(Relaxed) - before) >> 20;
        println!("{needed:>5} MB  {name}: {found:?}");
        assert_eq!(found, expected, "{name}");
        assert!(needed < 100, "{name}: {needed} MB");
    }
}
