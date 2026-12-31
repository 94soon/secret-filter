//! How short a value nearby can be, and which characters it can have. A line here fails when
//! a rule takes less, or when its finding gets less certain.

use std::sync::LazyLock;

use secret_filter::{Class, Filter, FindOptions};
use secret_filter_fake::{fake, seed};

static FILTER: LazyLock<Filter> = LazyLock::new(Filter::builtin);

/// A small letter, a digit and a capital in turns.
fn mixed(len: usize) -> String {
    let letters = fake("word", seed());
    let letters = letters.value().chars().cycle().take(len).enumerate();
    letters
        .map(|(i, letter)| match i % 3 {
            0 => letter,
            1 => char::from(b'0' + letter as u8 % 10),
            _ => letter.to_ascii_uppercase(),
        })
        .collect()
}

/// All marks of ASCII but these.
fn marks_without(others: &str) -> String {
    ('!'..='~').filter(|c| c.is_ascii_punctuation() && !others.contains(*c)).collect()
}

/// Checks that `value` is found in the place of `VALUE`, as `class` or more certain.
#[track_caller]
fn assert_found(text: &str, value: &str, class: Class) {
    let start = text.find("VALUE").unwrap();
    let text = text.replace("VALUE", value);
    let options = FindOptions { nearby: true, ..Default::default() };
    let found = FILTER.find(&text, &options).unwrap();
    let covers = found.iter().filter(|item| item.start <= start && start + value.len() <= item.end);
    let best = covers.map(|item| item.class).min();
    assert!(best.is_some_and(|best| best <= class), "{text}: {best:?}\n{found:#?}");
}

/// Each place with the length of its shortest value and the marks that no value there has.
#[track_caller]
fn assert_each_found(class: Class, places: &[(&str, usize, &str)]) {
    for (text, shortest, others) in places {
        assert_found(text, &mixed(*shortest), class);
        let marks = marks_without(others);
        assert_found(text, &format!("{}{marks}{}", mixed(3), mixed(*shortest)), class);
    }
}

/// What ends a word: a quote, an angle bracket, a backslash or a `^`.
const WORD: &str = "\"'`<>\\^";
/// What ends a value in a command, in code or in an object too.
const CODE: &str = "\"'`,;|&<>(){}[]\\";
/// What ends the user of an address.
const USER: &str = "/?#:@\"'`<>\\";

#[test]
fn keys_with_a_prefix_have_their_least_length_and_all_their_characters() {
    for (prefix, shortest, marks) in [
        ("ghp_", 16, "_"),
        ("gho_", 16, "_"),
        ("ghu_", 16, "_"),
        ("ghs_", 16, "_"),
        ("ghr_", 16, "_"),
        ("github_pat_", 20, "_"),
        ("xoxa-", 10, "-"),
        ("xoxb-", 10, "-"),
        ("xoxe-", 10, "-"),
        ("xoxo-", 10, "-"),
        ("xoxp-", 10, "-"),
        ("xoxr-", 10, "-"),
        ("xoxs-", 10, "-"),
        ("xapp-", 10, "-"),
        ("sk-", 16, "_-"),
        ("sk_live_", 10, ""),
        ("sk_test_", 10, ""),
        ("rk_live_", 10, ""),
        ("rk_test_", 10, ""),
        ("npm_", 36, ""),
    ] {
        let text = format!("a {prefix}VALUE");
        assert_found(&text, &mixed(shortest), Class::Key);
        let value = mixed(shortest - marks.len()) + marks;
        assert_found(&text, &value, Class::Key);
    }
    for prefix in ["AKIA", "ASIA", "ABIA", "ACCA", "A3TX"] {
        let value = mixed(16).to_ascii_uppercase();
        assert_found(&format!("a {prefix}VALUE"), &value, Class::Key);
    }
    assert_found("a AIzaVALUE", &format!("{}_-", mixed(33)), Class::Key);
    for value in [mixed(8), mixed(6) + "_-"] {
        assert_found("a eyJVALUE.VALUE.", &value, Class::Key);
    }
    for value in [mixed(17), mixed(14) + "/_-"] {
        let text = format!("a ey{}.eyVALUE.VALUE=", mixed(17));
        assert_found(&text, &value, Class::Key);
    }
    for kind in ["", "RSA ", "ENCRYPTED "] {
        let text = format!("-----BEGIN {kind}PRIVATE KEY-----\nVALUE");
        assert_found(&text, &format!("{}\n+/=", mixed(8)), Class::Key);
    }
}

#[test]
fn keys_that_their_place_gives_away_have_all_their_characters() {
    let short = mixed(5);
    assert_each_found(
        Class::Key,
        &[
            ("https://VALUE@example.com", 12, USER),
            (&format!("a+b.c-d://VALUE:{short}@example.com"), 12, USER),
            ("https://VALUE:x-oauth-basic@example.com", 12, USER),
            (&format!("https://VALUE:{short}{short}@example.com"), 20, USER),
            ("Bearer <VALUE>", 8, WORD),
            ("password: <VALUE>", 8, WORD),
            ("https://<VALUE>@example.com", 8, USER),
            ("https://user:<VALUE>@example.com", 8, USER),
            ("with Bearer VALUE", 6, WORD),
        ],
    );
}

#[test]
fn values_right_behind_a_name_have_their_least_length_and_all_their_characters() {
    assert_each_found(
        Class::Assigned,
        &[
            ("Authorization: VALUE\n", 2, ""),
            ("X-Cookie=VALUE", 4, "\"'\\$`&;|<>()"),
            ("\"Authorization\": \"VALUE\"", 2, "\"\\"),
            ("a_password: VALUE\n", 8, WORD),
            ("access key=VALUE", 6, "\"'`&;|<>()"),
            ("password: [new] VALUE\n", 6, ""),
            ("password==VALUE", 15, "!\"#$%&'()*,.:;<>?@[\\]^`{|}~"),
            ("password=$'VALUE'", 4, "'"),
            ("a: 1, password: VALUE b", 6, WORD),
            ("with cookie: VALUE b", 6, WORD),
            ("password: it is the VALUE b", 10, WORD),
            ("-H 'X-Token: VALUE'", 6, "'"),
            ("-H \"X-Token: VALUE\"", 6, "\"\\"),
            ("password:\nVALUE\n", 6, "\"'`"),
            ("password: |\n  VALUE\n", 6, ""),
            ("API keys: 말 VALUE", 10, "\"'`<>\\"),
            ("password, the one for all: 말 VALUE", 10, "\"'`<>\\"),
        ],
    );
}

#[test]
fn values_near_a_name_have_their_least_length_and_all_their_characters() {
    assert_each_found(
        Class::Guess,
        &[
            ("password (staging): VALUE", 6, WORD),
            ("`API_KEY=` VALUE\n", 4, CODE),
            ("API_KEY=\" VALUE\n", 4, CODE),
            ("API_KEY=\" VALUE\"", 8, "\""),
            ("API_KEY=<a>VALUE", 4, CODE),
            ("API_KEY=<<VALUE>>", 1, "<>"),
            ("API_KEY=<VALUE\n", 1, "<>"),
            ("API_KEY=/a/VALUE", 7, "\"'(),./:;<>?[\\]`{|}~"),
            ("API_KEY=\"VALUE\nVALUE\"", 1, "\""),
            ("API_KEY=${A}VALUE", 4, CODE),
            ("API_KEY=nullVALUE", 6, CODE),
        ],
    );
    assert_found("creds_id = \"VALUE\"", fake("uuid", seed()).value(), Class::Guess);
}

#[test]
fn letters_that_are_no_word_have_their_least_length() {
    let consonants = fake("passphrase-after-empty-name", seed());
    let consonants = consonants.value().split(' ').collect::<String>();
    let letters = |len: usize| consonants.chars().cycle().take(len).collect::<String>();
    let marks = marks_without("\"'()+,-./:;<=>?[\\]_`{|}~");
    for value in [
        letters(4) + "!",
        "!".to_owned() + &letters(4),
        marks[..4].to_owned(),
        marks[marks.len() - 4..].to_owned(),
        letters(9) + "-" + &letters(9),
    ] {
        assert_found("`API_KEY=` is now VALUE", &value, Class::Guess);
    }
    assert_found("`API_KEY=` is now (VALUE)", &letters(7), Class::Guess);
    for value in [letters(16), [3, 3, 3, 3].map(letters).join(" ")] {
        assert_found("PASSPHRASE=<말> VALUE", &value, Class::Guess);
    }
}
