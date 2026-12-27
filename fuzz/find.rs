//! Any input can be searched, and every finding can be masked.
#![no_main]

use std::sync::LazyLock;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use secret_filter::{Filter, FindOptions};

static FILTER: LazyLock<Filter> = LazyLock::new(Filter::builtin);

fuzz_target!(|input: &[u8]| {
    let options = FindOptions {
        literals: &["token"],
        time_limit: Duration::from_secs(60),
        ..Default::default()
    };
    for item in FILTER.find(input, &options).unwrap() {
        assert!(item.start < item.end && item.end <= input.len());
    }

    let text = String::from_utf8_lossy(input);
    let found = FILTER.find(&*text, &options).unwrap();
    let masked = FILTER.mask(&text, &found, |_| "");
    assert!(found.is_empty() || masked.len() < text.len());
});
