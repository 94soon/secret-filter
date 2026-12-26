use std::time::{Duration, Instant};

use secret_filter::{Filter, FindError, FindOptions};

/// Texts of 1 MB that give the search a lot to do.
#[test]
fn a_megabyte_takes_seconds_at_most() {
    let filter = Filter::builtin();
    let every_keyword = include_str!("../rules/gitleaks.toml");
    for piece in [
        "a",
        "=",
        "token ",
        "token=",
        "password: \"",
        "secret_key_id_",
        "://a:b",
        "YWFhYWFhYWFhYWFhYWFhYWFhYWFh",
        "%25",
        "eyJhbGciOiJIUzI1NiJ9.",
        "-----BEGIN PRIVATE KEY-----\n",
        "값",
        every_keyword,
    ] {
        let text = piece.repeat(1_000_000 / piece.len() + 1);
        let start = Instant::now();
        let result = filter.find(&text, &FindOptions::default());
        let took = start.elapsed();
        let name: String = piece.chars().take(30).collect();
        println!("{took:>12.1?}  {name:?} {:?}", result.as_ref().map(Vec::len));
        assert!(matches!(result, Ok(_) | Err(FindError::TooManyFindings)), "{name:?}: {result:?}");
        // Far above what a release build needs, so that a debug build passes.
        assert!(took < Duration::from_secs(10), "{name:?} took {took:?}");
    }
}
