//! Any configuration is either refused or usable.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_filter::{Filter, FindError, FindOptions};

fuzz_target!(|toml: &str| {
    let layers: Vec<&str> = toml.split("\n---\n").collect();
    for filter in [Filter::with_config(toml), Filter::with_configs(&layers)].into_iter().flatten() {
        let _ = filter.find(toml, &FindOptions::default());
        let _ = filter.excludes_path("src");
    }
    if let Ok(filter) = Filter::from_rule_file(&format!("version = 1\n{toml}")) {
        let result = filter.find(toml, &FindOptions::default());
        assert!(!matches!(result, Err(FindError::RuleTooLarge(_))), "{result:?}");
    }
});
