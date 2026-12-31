//! What [`FindOptions::copies`] finds, and what it leaves.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use secret_filter::{Class, Filter, FindOptions, Origin};
use secret_filter_fake::{fake, seed};

static BUILTIN: LazyLock<Filter> = LazyLock::new(Filter::builtin);

/// Rules that take what they are given, to choose the values freely.
static ZONES: LazyLock<Filter> = LazyLock::new(|| {
    let rules = r#"
        version = 1
        rules = [
          { id = "zone", regex = 'zone=(\S+)' },
          { id = "area", regex = 'area="([a-z ]+)"' },
        ]
    "#;
    Filter::from_rule_file(rules).unwrap()
});

const COPIES: FindOptions = FindOptions {
    path: None,
    literals: &[],
    honor_allow_comments: false,
    nearby: false,
    skip_non_secrets: None,
    copies: true,
    time_limit: Duration::from_secs(10),
};

fn mask(filter: &Filter, text: &str) -> String {
    let found = filter.find(text, &COPIES).unwrap();
    filter.mask(text, &found, |_| "*")
}

/// Masks `zone=VALUE` for each value and, in the last line, `copies`. Gives that line.
#[track_caller]
fn mask_copies(values: &[&str], copies: &str) -> String {
    let text = format!("zone={}\n{copies}", values.join("\nzone="));
    let masked = mask(&ZONES, &text);
    let rest = masked.strip_prefix(&"zone=*\n".repeat(values.len()));
    rest.expect("each value with a name is masked").to_owned()
}

/// A value with a digit. Without one, only a copy that stands apart is found.
fn made(number: u32) -> String {
    fake("generic-api-key", seed() + number).value().to_owned()
}

#[test]
fn a_copy_has_the_most_certain_finding_of_its_value() {
    let key = fake("github-pat", seed()).value().to_owned();
    let text = format!("api_token: {key}\n\nused {key} again");
    let found = BUILTIN.find(&text, &COPIES).unwrap();
    let start = text.rfind(&key).unwrap();
    let copies: Vec<_> = found.iter().filter(|item| item.start == start).collect();
    assert!(copies.iter().any(|item| item.class == Class::Key), "{found:#?}");
    assert_eq!(copies[0].line, 3);

    let value = made(0);
    let text = format!("password: {value}\n\nused {value} again");
    let without = BUILTIN.find(&text, &FindOptions::default()).unwrap();
    let found = BUILTIN.find(&text, &COPIES).unwrap();
    let start = text.rfind(&value).unwrap();
    assert!(without.iter().all(|item| item.start < start));
    let [copy] = &found[without.len()..] else { panic!("{found:#?}") };
    assert_eq!((copy.start, copy.end, copy.line), (start, start + value.len(), 3));
    let best = without.iter().min_by_key(|item| item.class).unwrap();
    assert_eq!((copy.class, copy.origin), (best.class, Origin::SecretFilter));
}

#[test]
fn a_value_is_found_beside_any_text() {
    let [a, b] = [0, 1].map(made);
    let copies = format!("got {b}; {a}.\nx{a}x {b},");
    assert_eq!(mask_copies(&[&a, &b], &copies), "got *; *.\nx*x *,");
}

#[test]
fn a_value_of_words_is_found_only_where_it_is_no_part_of_a_name() {
    for (value, copies, expected) in [
        ("quiet-harbor", "(quiet-harbor)", "(*)"),
        ("quiet-harbor", r"a\nquiet-harbor", r"a\n*"),
        ("quiet-harbor", "quiet-harbor-east", "quiet-harbor-east"),
        ("quiet-harbor", "quiet-harbor_x", "quiet-harbor_x"),
        ("quiet-harbor", "the-quiet-harbor", "the-quiet-harbor"),
        ("quiet-harbor", "nquiet-harbor", "nquiet-harbor"),
        ("quiet-harbor", "a -pquiet-harbor", "a -p*"),
        ("quiet-harbor", "x-pquiet-harbor", "x-pquiet-harbor"),
        ("quiet-harbor", "${A:-quiet-harbor}", "${A:-*}"),
        ("quiet-harbor", "${A_1-quiet-harbor}", "${A_1-*}"),
        ("quietharbor", "got quietharbor.", "got *."),
        ("quietharbor", "quietharbors", "quietharbors"),
        // Too short and ordinary.
        ("quiet", "quiet", "quiet"),
        ("harbors", "harbors", "harbors"),
        ("harborer", "harborer", "*"),
        ("harbor!", "harbor!", "harbor!"),
        ("harbors!", "harbors!", "*"),
        ("ab7", "ab7", "ab7"),
        // With a digit it is no word.
        ("harbor7", "a xharbor7_", "a x*_"),
        ("oak7", "a oak7.", "a *."),
        ("oak7", "a -poak7", "a -p*"),
        ("oak7", "oak72 xoak7", "oak72 xoak7"),
        ("oaks7", "xoaks7", "xoaks7"),
        ("acorn7", "xacorn7", "x*"),
        ("quiet-harbor-7", "x-quiet-harbor-7x", "x-*x"),
    ] {
        assert_eq!(mask_copies(&[value], copies), expected);
    }
}

#[test]
fn a_short_word_is_found_with_the_two_words_behind_it() {
    for (copies, expected) in [
        ("(quiet harbor red)", "(*)"),
        ("a quiet harbor reds", "a quiet harbor reds"),
        ("a quiet harbor", "a quiet harbor"),
        ("b=\"quiet harbor red sun\"", "b=\"* sun\""),
    ] {
        let text = format!("zone=quiet harbor red sun\n{copies}");
        assert_eq!(mask(&ZONES, &text), format!("zone=* harbor red sun\n{expected}"));
    }
    // Another value begins with the same words.
    let text = "zone=quiet harbor red sun\narea=\"quiet harbor\"";
    assert_eq!(mask(&ZONES, text), "zone=* red sun\narea=\"*\"");
}

#[test]
fn values_in_each_other_are_found_as_a_whole() {
    let [a, b, c, d] = [0, 1, 2, 3].map(made);
    let whole = format!("{a}{b}{c}");
    let copies = format!("got {whole}; {b}.\n{a}{b} {b}{c} {b},");
    for values in [[&*whole, &*b], [&*b, &*whole]] {
        assert_eq!(mask_copies(&values, &copies), format!("got *; *.\n{a}* *{c} *,"));
    }
    // They start alike.
    let [ab, ac] = [&b, &c].map(|end| format!("{a}{end}"));
    let copies = format!("got {a}; {ab}; {ac}.\n{ac}{ab},");
    assert_eq!(mask_copies(&[&ab, &a, &ac], &copies), "got *; *; *.\n**,");
    // They overlap.
    let [bc, cd] = [[&b, &c], [&c, &d]].map(|[x, y]| format!("{x}{y}"));
    let copies = format!("got {whole}; {whole}{d}.\n{bc}{d} {ab}{ab},");
    assert_eq!(mask_copies(&[&ab, &bc, &cd], &copies), "got *; *.\n* **,");
}

/// The longer value is a part of a name here, and the shorter one is not.
#[test]
fn the_longest_value_that_is_no_part_of_a_name_is_found() {
    let values =
        ["quiet-harbor", "quiet-harbor/apple", "quiet-harbor/east", "quiet-harbor/east-side"];
    for (copies, expected) in [
        ("quiet-harbor/east-side", "*"),
        ("quiet-harbor/east-sides", "*/east-sides"),
        ("quiet-harbor/easts", "*/easts"),
        ("quiet-harbors/east", "quiet-harbors/east"),
        ("a-quiet-harbor/east", "a-quiet-harbor/east"),
    ] {
        assert_eq!(mask_copies(&values, copies), expected);
    }
}

#[test]
fn what_stands_before_an_ampersand_has_copies_too() {
    // Two kinds of signs at the end, whatever the seed gives.
    let value = format!("{}7x", made(0));
    let other = format!("?token={}&raw{}\n", made(1), "\nline".repeat(20));
    for line in [
        "GET /files/7?token=VALUE&download HTTP/1.1",
        "https://h.example/files/7?token=VALUE&inline&raw&download#top",
        r#"{"url":"https://h.example/f?access_token=VALUE\u0026raw","status":200}"#,
        "next=https%3A%2F%2Fh.example%2Fcb%3Ftoken%3DVALUE%26download",
        "next=https%253A%252F%252Fh.example%252Fcb%253Ftoken%253DVALUE%2526inline%2526raw",
        "https://h.example/files/7?token=VALUE%26inline&raw",
        r#"{"m":"{\"url\":\"/login?next=%2Fcb%3Ftoken%3DVALUE\\u0026embed\"}"}"#,
        "next=%2Flogin%3Fnext%3D%252Fcb%253Ftoken%253DVALUE%5c%5cu0026embed",
    ] {
        for before in ["", &other] {
            let line = line.replace("VALUE", &value);
            let text = format!("{before}{line}\n\nThe next part\n\n\nsession {value} opened");
            assert!(mask(&BUILTIN, &text).ends_with("\nsession * opened"), "{text}");
        }
    }
    // The whole value has copies too.
    let text = format!("?token={value}&download\n\nnext\n\n\nsession {value}&download opened");
    assert!(mask(&BUILTIN, &text).ends_with("\nsession * opened"), "{text}");
    // What is no value alone has no copies.
    let text = "password: required&optional7\n\nThe next part\n\n\nread required again";
    assert!(mask(&BUILTIN, text).ends_with("\nread required again"));
}

#[test]
fn a_literal_is_found_as_before() {
    let [value, other] = [0, 1].map(made);
    let text = format!("password: {value}\n\nused {value} and {other}");
    let found =
        BUILTIN.find(&text, &FindOptions { literals: &[&value, &other], ..COPIES }).unwrap();
    let place = text.rfind(&value).unwrap();
    let copies: Vec<_> = found.iter().filter(|item| item.start == place).collect();
    assert_eq!(copies.len(), 1, "{found:#?}");
    assert_eq!((copies[0].origin, &*copies[0].literals), (Origin::Literal, &[0][..]));
}

#[test]
fn nothing_else_changes() {
    let value = made(0);
    // A NUL leads to no value.
    for text in [format!("password: {value} \0\0\0\0 b"), "nothing here".to_owned()] {
        let without = BUILTIN.find(&text, &FindOptions::default()).unwrap();
        assert_eq!(BUILTIN.find(&text, &COPIES).unwrap(), without);
    }
}

/// The words behind the sentence and the copies of them count apart.
#[test]
fn copies_count_apart_from_the_findings() {
    let words: String = (0..60_000).map(|n| format!("item{n:05} ")).collect();
    let text = ["password: must be set, ", &words, "\n", &words].concat();
    let options = FindOptions { skip_non_secrets: Some(""), ..COPIES };
    let found = BUILTIN.find(&text, &options).unwrap();
    assert!(found.len() >= 2 * 60_000, "{}", found.len());
}

/// Values that begin with each other or contain each other are the slow case.
#[test]
fn many_values_in_each_other_take_no_longer() {
    let text = |count: usize, word: fn(usize) -> String| {
        (0..count).map(|n| format!("zone={} ", word(n))).collect::<String>()
    };
    let time = |text: &str| {
        let run = || {
            let start = Instant::now();
            ZONES.find(text, &COPIES).unwrap();
            start.elapsed()
        };
        (0..3).map(|_| run()).min().unwrap()
    };
    // About 1 MB each. No word of the first text contains another one.
    let apart = time(&text(60_000, |n| format!("item{n:07}")));
    for nested in [
        text(60_000, |n| format!("item{n}")),
        text(1_000, |n| "ab".repeat(8 + n)),
        text(1_000, |n| "a1".repeat(8 + n)),
        // At most places of the first word stand all the others, and none ends there.
        text(1_000, |n| "a+".repeat(if n == 0 { 300_000 } else { 8 + n })),
    ] {
        let took = time(&nested);
        assert!(took < apart * 8, "{took:?}, and {apart:?} for values apart");
    }
}
