use std::time::{Duration, Instant};

use secret_filter::{Filter, FindError, FindOptions};

#[test]
fn a_rule_that_needs_another_one_keeps_the_time_limit() {
    let filter = Filter::with_config(
        r"
        [[rules]]
        id = 'pair'
        regex = 'left'
        keywords = ['left']
        [[rules.required]]
        id = 'right'
        withinLines = 1

        [[rules]]
        id = 'right'
        regex = 'right'
        keywords = ['right']
        ",
    )
    .unwrap();
    let text = "left\n".repeat(80_000) + &"\n".repeat(4_000_000) + &"right\n".repeat(80_000);
    let options = FindOptions { time_limit: Duration::from_millis(500), ..Default::default() };
    let start = Instant::now();
    let result = filter.find(&text, &options);
    let took = start.elapsed();
    assert!(result == Err(FindError::TimeLimit) || took < options.time_limit, "{took:?}");
    assert!(took < Duration::from_millis(1500), "{took:?}");
}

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
