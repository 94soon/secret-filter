//! Puts the words of `src/words.rs` and the patterns of `rules/patterns.toml` into the
//! text of a rule file.
//!
//! `build.rs` and the crate for fakes compile this module. The crate itself has the
//! finished rules.

use std::collections::BTreeMap;

use crate::words::{QUALIFIERS, SPOKEN_WORDS, WRITTEN_WORDS};

/// Replaces the names in double braces:
///
/// - `{{secret_word}}` is a pattern for the words of a secret.
/// - `{{qualifiers}}` is a pattern for any number of qualifiers behind it.
/// - `"{{keywords}}"` is the list of the keywords that a name with such a word has.
/// - `{{spoken_word}}` and `"{{spoken_keywords}}"` are the same for the words of a
///   sentence, which can also have a space inside, as in `api key`.
/// - Every other name is one of `rules/patterns.toml`.
pub(crate) fn fill(rules: &str) -> String {
    let patterns: BTreeMap<String, String> =
        toml::from_str(include_str!("patterns.toml")).expect("rules/patterns.toml can be read");
    let mut rules = rules.to_owned();
    // One can hold others.
    while let Some((name, text)) =
        patterns.iter().find(|(name, _)| rules.contains(&format!("{{{{{name}}}}}")))
    {
        rules = rules.replace(&format!("{{{{{name}}}}}"), text);
    }
    let words = [SPOKEN_WORDS, WRITTEN_WORDS].concat();
    rules
        .replace("{{secret_word}}", &pattern(&words, "[_-]"))
        .replace("{{qualifiers}}", &format!("(?:[_-](?:{}|[0-9]+))*", QUALIFIERS.join("|")))
        .replace("\"{{keywords}}\"", &keywords(&words, &["_", "-"]))
        .replace("{{spoken_word}}", &pattern(SPOKEN_WORDS, "[ _-]"))
        .replace("\"{{spoken_keywords}}\"", &keywords(SPOKEN_WORDS, &[" ", "_", "-"]))
}

/// A pattern for one of the words. A separator at the start of a word has to be there.
fn pattern(words: &[&str], separator: &str) -> String {
    let words = words.iter().map(|word| match word.strip_prefix('_') {
        Some(word) => format!("{separator}{word}"),
        None => word.replace('_', &format!("{separator}?")),
    });
    format!("(?:{})", words.collect::<Vec<_>>().join("|"))
}

/// The items of a TOML array: each word with each separator, and without one.
fn keywords(words: &[&str], separators: &[&str]) -> String {
    let mut keywords = Vec::new();
    for word in words {
        let with = separators.iter().map(|separator| word.replace('_', separator));
        keywords.extend(with);
        if !word.starts_with('_') {
            keywords.push(word.replace('_', ""));
        }
    }
    keywords.sort();
    keywords.dedup();
    keywords.iter().map(|word| format!("{word:?}")).collect::<Vec<_>>().join(", ")
}
