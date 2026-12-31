//! What [`FindOptions::skip_non_secrets`] leaves out, and what it keeps.

use std::sync::LazyLock;

use secret_filter::{Class, Filter, FindOptions, Found};
use secret_filter_fake::{fake, seed};

static FILTER: LazyLock<Filter> = LazyLock::new(Filter::builtin);

fn find(text: &str, options: &FindOptions) -> Vec<Found> {
    FILTER.find(text, options).unwrap()
}

/// What is found with the option, for a text without a path.
fn find_secrets(text: &str) -> Vec<Found> {
    find(text, &FindOptions { skip_non_secrets: Some(""), ..Default::default() })
}

fn value(name: &str) -> String {
    fake(name, seed()).value().to_owned()
}

/// An id of 40 characters that `generic-api-key` finds in a sentence about a commit.
fn commit() -> String {
    let ids = (seed()..).map(|seed| fake("assigned-hex", seed).value().to_owned());
    // Also as the start of a longer one, which some tests make of it.
    let is_found = |id: &String| {
        [&id[..], &id.repeat(2)[..63], &id.repeat(2)[..64]].iter().all(|id| {
            !find(&format!("the token fix commit: {id}."), &FindOptions::default()).is_empty()
        })
    };
    ids.into_iter().find(is_found).unwrap()
}

/// Checks that the text has a finding, and none with the option.
#[track_caller]
fn assert_skips(text: &str) {
    assert_ne!(find(text, &FindOptions::default()), [], "there is nothing to leave out: {text}");
    assert_eq!(find_secrets(text), [], "{text}");
}

/// Checks that the option changes nothing.
#[track_caller]
fn assert_keeps(text: &str) {
    let found = find(text, &FindOptions::default());
    assert_ne!(found, [], "there is nothing to keep: {text}");
    assert_eq!(find_secrets(text), found, "{text}");
}

/// Checks that the text is left out, but not where a value is near it.
#[track_caller]
fn assert_skips_alone(text: &str) {
    assert_skips(text);
    let value = value("password");
    for near in [" VALUE", " and `VALUE`", "\nVALUE", "\n\nVALUE", "\nused by VALUE"] {
        let text = format!("{text}{}", near.replace("VALUE", &value));
        assert_ne!(find_secrets(&text), [], "{text}");
    }
    assert_skips(&format!("{text}\n\n\n{value}"));
    // The time of a line and the version of a program are no values.
    assert_skips(&format!("{text}\n2026-01-02T03:04:05.678Z v1.22.333 started"));
}

#[test]
fn a_sentence_behind_a_name_is_left_out() {
    for word in
        "must should shall might cannot will would needs when PROJ-42 12A-3456 PROJ-42의".split(' ')
    {
        assert_skips_alone(&format!("client secret: {word} be rotated monthly and never logged"));
    }
    assert_skips_alone("client secret: should pass 30 days without a change");
    assert_skips_alone("- setClientSecret: 12A-3456의인수조건을 따른다.");
    // Another word, one word less, or no colon.
    assert_keeps("client secret: correct horse battery staple");
    assert_keeps("client secret: should never");
    assert_keeps("client_secret=should be rotated monthly");
}

/// Each shape of a word that can be the value of a name before it.
#[test]
fn a_word_that_looks_like_a_value_keeps_the_sentence() {
    let sentence = "client secret: must be rotated";
    let letters = value("word").repeat(2);
    for word in [&letters[..16], "gHJ", "gHjK", "g7", "7g", "12345", "g!h"] {
        assert_ne!(find_secrets(&format!("{sentence} with {word}")), [], "{word}");
    }
    for word in [&letters[..15], "GHJ", "gHj", "1234", "g!"] {
        assert_skips(&format!("{sentence} with {word}"));
    }
}

/// The name of a sentence can belong to a word further on in its line.
#[test]
fn the_values_in_a_sentence_are_found() {
    let (first, second) = (value("password"), value("token"));
    let finds = |text: &str, value: &str| {
        let start = text.find(value).unwrap();
        let found = find_secrets(text);
        found.iter().any(|item| (item.start, item.end) == (start, start + value.len()))
    };
    let text = format!("client secret: should be set to `{first}` and not {second}, see above");
    assert!(finds(&text, &first) && finds(&text, &second), "{text}");
    // `cannot` and a name in quotes begin no such sentence.
    let text = format!("client secret: cannot be set to {first}");
    assert!(!finds(&text, &first), "{text}");
    let text = format!("\"client secret\": should be set to {first}");
    assert!(!finds(&text, &first), "{text}");
}

#[test]
fn a_path_behind_a_name_is_left_out() {
    for path in [
        "/run/secrets/api-token",
        "/Users/first/api-token",
        "/srv/keys/api-token",
        "/mnt/keys/api-token",
        "/secrets/api-token",
        "~/.config/app/token_2",
        "../keys/api-token.txt",
        "./keys/v1/token",
    ] {
        assert_skips_alone(&format!("API_TOKEN={path}"));
        assert_skips_alone(&format!("`API_TOKEN={path}`"));
        assert_skips(&format!("({path}, API_TOKEN={path})"));
    }
    assert_skips_alone("api_token: /first/second/third");
    assert_skips_alone("api_token: `POST /v1/{id}/:user/tokens`");
    assert_skips_alone("api_token: `POST /v1/api-tokens/user-names`");
    assert_skips("private_key: ~/.ssh/id_ed25519");
    assert_keeps("API_TOKEN=\"/first/second/third\"");
    assert_keeps("API_TOKEN=\\\"/first/second/third\\\"");
    // It begins with no folder of a system, so it can be a password with slashes.
    assert_keeps("API_TOKEN=/first/second/third");
    // Words behind it can belong to a password.
    assert_keeps("API_TOKEN=/run/secrets/token quiet harbor stone");
    // One folder, too many of them, and a long one.
    assert_keeps("api_token: /first");
    assert_keeps(&format!("api_token: {}", "/first".repeat(9)));
    assert_keeps(&format!("api_token: /run/{}", "secret".repeat(3)));
}

#[test]
fn a_path_with_a_number_can_be_a_value() {
    assert_skips("api_token: /first/secondPart/v1/third");
    assert_keeps("api_token: \"/first/second/v1/third\"");
    assert_keeps("api_token: /first/seCOnd/v1/third");
    assert_keeps("api_token: /first/bcdfgHjk/v1/third");
}

#[test]
fn the_state_of_a_secret_is_left_out() {
    for word in ["present", "_unknown_"] {
        assert_skips_alone(&format!("API_TOKEN={word}"));
    }
}

#[test]
fn what_a_line_of_a_log_says_of_a_secret_is_left_out() {
    for level in ["error", "WARNING", "2026-01-02T03:04:05Z fatal", "info", "debug", "Note"] {
        for state in [
            "refused",
            "not-found",
            "2026-01-02",
            "2026-01-02T03:04:05",
            "2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05.678+00:00",
            "03:04:05",
            "\"it needs at least 12 characters\"",
            "\"expired in 2026 already\"",
            "refused by the server",
        ] {
            assert_skips_alone(&format!("{level}: api_key: {state}"));
        }
        for name in ["password", "token"] {
            assert_keeps(&format!("{level}: api_key: {}", value(name)));
        }
    }
    assert_keeps("error: api_key: correct horse battery staple");
    assert_keeps("panic: api_key: refused");
}

#[test]
fn a_parameter_of_an_arrow_function_is_left_out() {
    assert_skips("const login = (user, passphrase) => ({ user, password: passphrase })");
    assert_skips("const login = account => ({ password: account.passphrase })");
    assert_keeps("const login = (user, passphrase) => ({ user, password: hunting })");
    assert_keeps("const login = (user, passphrase) => ({ user, password: \"passphrase\" })");
}

#[test]
fn the_id_of_a_commit_is_left_out() {
    let id = commit();
    for name in ["commit", "SHA", "rev", "revision", "merge", "head", "tree"] {
        assert_skips(&format!("the token fix {name}: {id}."));
    }
    assert_keeps(&format!("the token: {id}."));
    assert_keeps(&format!("the token fix commit: {id}x."));
}

#[test]
fn literals_and_keys_always_stay() {
    let id = commit();
    let sum = format!("sha512-{}==", &"Ab1+".repeat(22)[..86]);
    for (text, literal) in [
        (format!("the token fix commit: {id}."), &*id),
        (format!("  \"integrity\": \"{sum}\","), &*sum),
        ("API_TOKEN=/run/secrets/api-token".to_owned(), "/run/secrets/api-token"),
        ("API_TOKEN=present".to_owned(), "present"),
    ] {
        let options = FindOptions {
            literals: &[literal],
            skip_non_secrets: Some("package-lock.json"),
            ..Default::default()
        };
        assert!(find(&text, &options).iter().any(|item| item.literals == [0]), "{text}");
    }
    let key = value("github-pat");
    for text in [format!("api_token: /run/{key}/file"), format!("error: api_token: {key}")] {
        assert!(find_secrets(&text).iter().any(|item| item.class == Class::Key), "{text}");
    }
}

#[test]
fn what_nearby_adds_stays() {
    let options = FindOptions { nearby: true, skip_non_secrets: Some(""), ..Default::default() };
    let found = find("api_token: /first/second/third", &options);
    assert_eq!(found.iter().map(|item| &*item.rule).collect::<Vec<_>>(), ["named-value"]);
}

/// With a number in it, a path is left out only when its folders are words.
#[test]
fn a_path_with_mixed_letters_stays() {
    for path in ["/run/Token-1/keys", "/run/kbdctl-1/keys", "\"/run/secrets/api-token\""] {
        assert_skips(&format!("api_token: {path}"));
    }
    assert_skips("private_key: \"~/.ssh/id_ed25519\"");
    for folder in ["xQZ-1", "QZx-1", "QxZa-1", "xQ-1", "a-1-xQ"] {
        assert_keeps(&format!("api_token: /run/{folder}/keys"));
    }
}

#[test]
fn the_shape_of_a_commit_id_is_exact() {
    let id = commit();
    let long = id.repeat(2);
    assert_skips(&format!("the token fix commit: {}.", &long[..64]));
    assert_keeps(&format!("the token fix commit: {}.", &long[..63]));
    assert_keeps(&format!("the token fix commit: g{id}."));
    assert_keeps(&format!("the token fix commit: 12, token: {id}."));
}

/// Words that only contain those of a sentence or of a status.
#[test]
fn a_longer_word_begins_no_sentence() {
    for word in ["willpower", "goodwill"] {
        assert_keeps(&format!("client secret: {word} be rotated monthly"));
    }
    assert_keeps("terror: api_key: invalid");
    assert_skips("error: api_key: Invalid");
    assert_skips("error: api_key: invalid value given by the server");
    assert_skips("error: api_key: invalid for an hour");
    assert_skips("`setClientSecret`: 12A-3456의인수조건을 따른다.");
    assert_skips("api_token: /run/secrets/api-token;\n");
}

/// The text of a `go.sum` with a checksum that a rule finds, and a token.
fn lock_file() -> (String, String) {
    let lines = (seed()..).map(|seed| {
        let sum = fake("generic-api-key", seed);
        let sum = sum.value().chars().filter(char::is_ascii_alphanumeric);
        let sum: String = sum.cycle().take(43).collect();
        format!("example.com/token v1.0.0 h1:{sum}=\n")
    });
    let is_found = |line: &String| !find(line, &FindOptions::default()).is_empty();
    let token = value("github-pat");
    (lines.into_iter().find(is_found).unwrap() + &token, token)
}

#[test]
fn a_checksum_in_a_lock_file_is_left_out() {
    let (text, token) = lock_file();
    for (path, is_lock_file) in [
        ("go.sum", true),
        ("a/go.sum", true),
        ("", false),
        ("a/sums", false),
        ("go.sum.txt", false),
    ] {
        let found =
            find(&text, &FindOptions { skip_non_secrets: Some(path), ..Default::default() });
        let is_token = |item: &Found| text[item.start..item.end] == token;
        assert!(found.iter().any(is_token), "{path}");
        assert_eq!(found.iter().all(is_token), is_lock_file, "{path}");
    }
}

/// An allowlist of gitleaks excludes each `go.sum` as a whole.
#[test]
fn only_path_can_exclude_the_whole_text() {
    let (text, token) = lock_file();
    let path = Some("a/go.sum");
    assert_eq!(find(&text, &FindOptions { path, ..Default::default() }), []);
    let found = find(&text, &FindOptions { skip_non_secrets: path, ..Default::default() });
    assert!(found.iter().any(|item| text[item.start..item.end] == token), "{found:#?}");
}
