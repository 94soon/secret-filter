//! Any configuration is either refused or usable.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_filter::{Filter, FindOptions};

fuzz_target!(|toml: &str| {
    if let Ok(filter) = Filter::with_config(toml) {
        let _ = filter.find(toml, &FindOptions::default());
    }
});
