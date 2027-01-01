use std::collections::BTreeSet;

use secret_filter::{FileNameEntry, SecretFileNames};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Examples {
    paths: Vec<Example>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Example {
    path: String,
    id: Option<String>,
    #[serde(default)]
    is_sample: bool,
    #[serde(default)]
    even_committed: bool,
}

/// The id of the entry for each path, or an empty text.
fn ids<'a>(names: &'a SecretFileNames, paths: &[&str]) -> Vec<&'a str> {
    paths.iter().map(|path| names.judge(path).map_or("", |found| &found.entry.id)).collect()
}

#[test]
fn the_examples_get_their_answers() {
    let names = SecretFileNames::builtin();
    let Examples { paths } = toml::from_str(include_str!("../secret-files/examples.toml")).unwrap();
    for Example { path, id, is_sample, even_committed } in &paths {
        let found = names.judge(path);
        let answer = found.map(|found| (&*found.entry.id, found.is_sample, found.even_committed));
        let expected = id.as_deref().map(|id| (id, *is_sample, *even_committed));
        assert_eq!(answer, expected, "{path}");
    }
    let tried: BTreeSet<_> = paths.iter().filter_map(|example| example.id.as_deref()).collect();
    let listed: BTreeSet<_> = names.entries().map(|entry| &*entry.id).collect();
    assert_eq!(tried, listed, "each entry has an example");
}

#[test]
fn a_list_of_the_caller_is_judged_like_the_built_in_one() {
    let list = r#"
        names = [
          { id = "vault", pattern = "vault-?.txt" },
          { id = "backup", pattern = "db*-old*.sql" },
          { id = "korean", pattern = "비밀*" },
          { id = "acme-env", pattern = "acme.env*", has_samples = true },
          { id = "acme", pattern = ".acme/*", even_committed = true },
        ]
    "#;
    let entries = FileNameEntry::read_list(list).unwrap();
    let mut added = SecretFileNames::builtin();
    added.extend(entries.clone());
    let replaced = SecretFileNames::new(entries);

    let paths = ["vault-1.txt", "VAULT-é.txt", "vault-/.txt", "vault-.txt", "vault-12.txt"];
    let expected = ["vault", "vault", "", "", ""];
    assert_eq!(ids(&replaced, &paths), expected);
    assert_eq!(ids(&added, &paths), expected);
    let paths = ["db-old.sql", "db1-older-old2.sql", "db-old.sql.txt", "a/비밀.txt", "비.txt"];
    assert_eq!(ids(&replaced, &paths), ["backup", "backup", "", "korean", ""]);

    let paths = [".env", "x/acme.env", "acme.env.example"];
    assert_eq!(ids(&replaced, &paths), ["", "acme-env", "acme-env"]);
    assert_eq!(ids(&added, &paths), ["dotenv", "env-suffix", "env-infix"]);
    assert!(replaced.judge("acme.env.example").unwrap().is_sample);
    let found = added.judge(".acme/.env.example").unwrap();
    assert_eq!((&*found.entry.id, found.is_sample, found.even_committed), ("acme", false, true));
}

#[test]
fn the_case_matters_only_if_the_caller_says_so() {
    let names = SecretFileNames::builtin().case_sensitive(true);
    assert_eq!(ids(&names, &[".env", ".ENV", "a.Pem"]), ["dotenv", "", ""]);
}

#[test]
fn a_word_alone_is_the_name_of_a_sample() {
    let mut all = FileNameEntry::new("all", "*");
    all.has_samples = true;
    let names = SecretFileNames::new([all]);
    assert!(names.judge(".example").unwrap().is_sample);
    assert!(!names.judge("example").unwrap().is_sample);
}

#[test]
fn a_path_can_be_no_unicode() {
    let names = SecretFileNames::builtin();
    assert_eq!(names.judge(b"\xff/\xfe.pem").unwrap().entry.id, "pem");

    // A question mark in the path is a character of its own. Any other byte takes those
    // that go on with it.
    let names = SecretFileNames::new([FileNameEntry::new("one", "?")]);
    assert!(names.judge(b"?").is_some());
    assert!(names.judge(b"?\x80").is_none());
    assert!(names.judge(b"a\x80").is_some());
}

#[test]
fn a_list_that_cannot_be_read_is_an_error() {
    for (list, expected) in [
        ("", "missing field `names`"),
        ("names = [", "TOML parse error"),
        ("[[names]]\nid = 'a'", "missing field `pattern`"),
        ("[[names]]\npattern = 'a'", "missing field `id`"),
        ("[[names]]\nid = 'a'\npattern = 'a'\nsample = true", "unknown field `sample`"),
        ("[[names]]\nid = 'a'\npattern = ''", "the entry `a` has an empty pattern"),
        (
            "[[names]]\nid = 'a'\npattern = 'a'\n[[names]]\nid = 'a'\npattern = 'b'",
            "the entry `a` is there twice",
        ),
    ] {
        let error = FileNameEntry::read_list(list).unwrap_err().to_string();
        assert!(error.starts_with("invalid list of file names: "), "{error}");
        assert!(error.contains(expected), "{error}");
    }
}
