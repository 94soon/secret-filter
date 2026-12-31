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

#[test]
fn long_words_that_repeat_themselves_are_prepared_fast() {
    let long = "a".repeat(100_000);
    let find = |config: &str, text: &str, literals: &[&str]| {
        let start = Instant::now();
        let filter = Filter::with_configs(&[config]).unwrap();
        let found = filter.find(text, &FindOptions { literals, ..Default::default() }).unwrap();
        let took = start.elapsed();
        assert!(took < Duration::from_millis(1500), "{took:?}");
        found.iter().map(|item| (item.start, item.end)).collect::<Vec<_>>()
    };
    let rule = "[[rules]]\nid = 'ticket'\nregex = 'ticket-[0-9]{4}'\n";
    assert_eq!(find(rule, &format!("b{long}b"), &[&long]), [(1, 100_001)]);
    let keyword = format!("{rule}keywords = ['ticket', '{long}']");
    assert_eq!(find(&keyword, "ticket-1234", &[]), [(0, 11)]);
    let stopword = format!("{rule}[[rules.allowlists]]\nstopwords = ['1234', '{long}']");
    assert_eq!(find(&stopword, "ticket-1234 ticket-5678", &[]), [(12, 23)]);
}

#[test]
fn the_slow_rules_of_a_rule_file_are_named() {
    let filter = Filter::from_rule_file(
        r"
        version = 1
        rules = [
          { id = 'quick', regex = 'CUST-[0-9]{6}', keywords = ['cust-'] },
          { id = 'slow', regex = '.{0,400}#', keywords = ['cust-'] },
          { id = 'wide', regex = '[a-z]' },
        ]
        ",
    )
    .unwrap();
    // No keyword is in it, so that `find` would skip the first two rules.
    let text = "the quick brown fox ".repeat(8_000);
    let options = FindOptions { literals: &["fox"], ..Default::default() };
    let times = filter.time_rules(&text, &options);
    let errors: Vec<_> = times.iter().map(|item| (&*item.rule, item.error.clone())).collect();
    let too_many = Some(FindError::TooManyFindings);
    assert_eq!(errors, [("quick", None), ("slow", None), ("wide", too_many)]);
    assert!(times[1].time > 5 * times[0].time, "{times:?}");
}

/// A release build has a second. A debug build is many times slower.
const A_SECOND: Duration = Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 1 });

#[test]
fn no_rule_that_a_rule_file_can_have_takes_a_second_for_40_kb() {
    // Letters without a pattern, by a linear congruential generator.
    let mut state = 1_u32;
    let mut letter = || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if state >> 31 == 0 { 'a' } else { 'b' }
    };
    let text: String = (0..40_000).map(|_| letter()).collect();
    let mut accepted = 0;
    for times in [490, 1_000, 3_000, 9_359] {
        for regex in [
            format!("[ab]{{0,{times}}}c"),
            format!(".{{0,{times}}}c"),
            format!("a.{{0,{times}}}c"),
            format!("a.{{{times}}}c"),
            format!("(?:a.{{0,48}}){{{}}}c", times / 49),
        ] {
            let file = format!("version = 1\n[[rules]]\nid = 'a'\nregex = '{regex}'");
            let Ok(filter) = Filter::from_rule_file(&file) else { continue };
            accepted += 1;
            for time_limit in [Duration::from_secs(60), Duration::from_millis(1)] {
                let options = FindOptions { time_limit, ..Default::default() };
                let [item] = &filter.time_rules(&text, &options)[..] else { unreachable!() };
                assert!(item.time < A_SECOND, "{regex}: {item:?}");
                assert!(matches!(item.error, None | Some(FindError::TimeLimit)), "{item:?}");
            }
        }
    }
    assert_eq!(accepted, 5, "those of the first size are within the limit");
}

#[test]
fn a_rule_file_is_read_within_two_seconds() {
    let fields = |count: usize| (0..count).map(|i| format!("a{i} = 1\n")).collect::<String>();
    let rules = |count: usize, regex: &str| {
        let rule = |i| format!("[[rules]]\nid = '{i}'\nregex = '{regex}'\n");
        (0..count).map(rule).collect::<String>()
    };
    let keywords =
        |words: &str| format!("rules = [{{ id = 'a', regex = 'a', keywords = [{words}] }}]");
    let long_words: String = (0..21_000).map(|i| format!("'{i:045}',")).collect();
    let letters: Vec<String> = ('a'..='t').map(|c| format!("'{c}'")).collect();
    let with_letters = format!("regex = 'a'\nkeywords = [{}]", letters.join(","));
    let same_keywords = rules(8_000, "a").replace("regex = 'a'", &with_letters);
    for (name, accepted, file) in [
        ("fields that are unknown", false, fields(80_000)),
        ("far too many of them", false, fields(300_000)),
        ("lines that are no TOML", false, "a\n".repeat(500_000)),
        ("ordinary rules", true, rules(9_000, "key_[0-9a-z]{36}")),
        ("as many rules as fit", true, rules(24_000, "a")),
        ("large classes", true, rules(4_900, r"(?i)\pL")),
        ("too many of them", false, rules(20_000, r"(?i)\pL")),
        (
            "one long regular expression",
            false,
            format!("rules = [{{ regex = '{}' }}]", r"(?i)\pL".repeat(145_000)),
        ),
        ("the same keywords in many rules", true, same_keywords),
        ("one keyword again and again", true, keywords(&"'a',".repeat(250_000))),
        ("many long keywords", true, keywords(&long_words)),
        ("one long keyword", true, keywords(&format!("'{}'", "ab".repeat(520_000)))),
    ] {
        let start = Instant::now();
        let result = Filter::from_rule_file(&format!("version = 1\n{file}"));
        let took = start.elapsed();
        println!("{took:>12.1?}  {name}");
        assert!(took < 2 * A_SECOND, "{name}: {took:?}");
        assert_eq!(result.is_ok(), accepted, "{name}: {:?}", result.err());
    }
}

#[test]
fn keywords_that_match_everywhere_keep_the_time_limit() {
    let same =
        format!("[[rules]]\nid = 'same'\nregex = 'b'\nkeywords = [{}]\n", "'a',".repeat(60_000));
    // Sixteen words match at each place, for every one of 4,000 rules.
    let words: Vec<String> = (1..=16).map(|len| format!("'{}'", "a".repeat(len))).collect();
    let words = words.join(",");
    let different: String = (0..4_000)
        .map(|i| format!("[[rules]]\nid = '{i}'\nregex = 'b'\nkeywords = [{words}]\n"))
        .collect();
    let text = "a".repeat(1_000_000);
    for (name, rules) in [("same", same), ("different", different)] {
        let filter = Filter::from_rule_file(&format!("version = 1\n{rules}")).unwrap();
        for text in [&text[..40_000], &text] {
            let time_limit = Duration::from_millis(50);
            let start = Instant::now();
            let result = filter.find(text, &FindOptions { time_limit, ..Default::default() });
            let took = start.elapsed();
            println!("{took:>12.1?}  {name}, {} bytes: {result:?}", text.len());
            assert!(result == Ok(Vec::new()) || result == Err(FindError::TimeLimit), "{result:?}");
            assert!(took < A_SECOND, "{name}, {} bytes: {took:?}", text.len());
        }
    }
}

/// Each configuration or rule file needs far longer than the limit for one search.
#[test]
fn the_search_of_a_single_rule_keeps_the_time_limit() {
    let config = |toml: &str| Filter::with_config(toml).unwrap();
    let file = |toml: &str| Filter::from_rule_file(&format!("version = 1\n{toml}")).unwrap();
    let rule = |regex: &str| format!("[[rules]]\nid = 'a'\nregex = '{regex}'\n");
    let letters = "[a-z]{1000}".repeat(10);
    // Nearly all the work is between the bytes.
    let nested = |open: &str, close: &str| {
        format!("(?:{}a?b?{}){{1000}}[0-9]", open.repeat(50), close.repeat(50))
    };
    let groups = nested("(", ")");
    let unicode = r"(?:\pL{0,100})+";
    // It finds the whole text, so that an allowlist and a group have it all.
    let whole = rule("(?s).+");
    let filters = [
        ("config, nested groups", config(&rule(&groups))),
        ("config, nested options", config(&rule(&nested("(?:", ")?")))),
        ("config, both", config(&rule(&nested("(", ")?")))),
        (
            "config, nested groups in an allowlist",
            config(&format!("{whole}[[allowlists]]\nregexes = ['{groups}']")),
        ),
        (
            "config, nested groups in the allowlist of a rule",
            config(&format!("{whole}[[rules.allowlists]]\nregexes = ['{groups}']")),
        ),
        ("config, limited", config(&rule(&format!("{letters}[0-9]")))),
        ("config, unlimited", config(&rule(&format!("{letters}.*[0-9]")))),
        ("config, every byte", config(&rule(r"(?s)a.{1000}b.*c.{1000}d"))),
        ("config, group", config(&rule(r"(?s)((?:.{0,900}a){1,1}.{0,900}a.{0,900}a)*.*"))),
        (
            "config, allowlist",
            config(&format!("{whole}[[allowlists]]\nregexes = ['{letters}[0-9]']")),
        ),
        ("file, limited", file(&rule(".{0,490}#"))),
        ("file, unlimited", file(&rule(r"(?s)a.{0,480}b.*#"))),
        (
            "file, allowlist",
            file(&format!("{whole}[[rules.allowlists]]\nregexes = ['.{{0,490}}#']")),
        ),
        ("config, Unicode class", config(&rule(unicode))),
        (
            "config, Unicode class in an allowlist",
            config(&format!("{whole}[[allowlists]]\nregexes = ['{unicode}']")),
        ),
        (
            "config, Unicode class in the allowlist of a rule",
            config(&format!("{whole}[[rules.allowlists]]\nregexes = ['{unicode}']")),
        ),
    ];
    // Letters without a pattern, by a linear congruential generator.
    let mut state = 1_u32;
    let mut letter = || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        if state >> 31 == 0 { 'a' } else { 'b' }
    };
    let text: String = (0..1_000_000).map(|_| letter()).collect();
    let time_limit = Duration::from_millis(100);
    for (name, filter) in &filters {
        for text in [&text[..100_000], &text] {
            let start = Instant::now();
            let result = filter.find(text, &FindOptions { time_limit, ..Default::default() });
            let took = start.elapsed();
            println!("{took:>12.1?}  {name}, {} bytes: {:?}", text.len(), result.as_ref().err());
            assert!(took < time_limit + A_SECOND / 2, "{name}, {} bytes: {took:?}", text.len());
        }
    }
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
        "&",
        "token:a&",
        "token%3A7%26",
        "password: must be changed, and so on. ",
        "token=&token ",
        "token=(token = a) a&1",
        "token:",
        "token: ",
        "://a:b",
        "YWFhYWFhYWFhYWFhYWFhYWFhYWFh",
        "%25",
        "eyJhbGciOiJIUzI1NiJ9.",
        "-----BEGIN PRIVATE KEY-----\n",
        "값",
        every_keyword,
    ] {
        let text = piece.repeat(1_000_000 / piece.len() + 1);
        let all = FindOptions {
            nearby: true,
            skip_non_secrets: Some("package-lock.json"),
            copies: true,
            ..Default::default()
        };
        for options in [FindOptions::default(), all] {
            let start = Instant::now();
            let result = filter.find(&text, &options);
            let took = start.elapsed();
            let name: String = piece.chars().take(30).collect();
            println!("{took:>12.1?}  {name:?} {:?}", result.as_ref().map(Vec::len));
            let is_done = matches!(result, Ok(_) | Err(FindError::TooManyFindings));
            assert!(is_done, "{name:?}: {result:?}");
            // Far above what is needed, which is 0.5 seconds in a release build.
            let limit = Duration::from_secs(if cfg!(debug_assertions) { 10 } else { 3 });
            assert!(took < limit, "{name:?} took {took:?}");
        }
    }
}
