//! Counts how often a value that `secret_values` keeps stands in a text by accident.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use secret_filter::{Filter, FindOptions, MAX_INPUT_BYTES, secret_values};
use secret_filter_fake::fake;

use crate::{Result, files};

const VALUES_OF_A_KIND: u32 = 1000;

const WORDS: [&str; 2] =
    [include_str!("../../words/english.txt"), include_str!("../../words/technical.txt")];

/// Prints the count for each kind of value as Markdown. Fails when there is one.
pub fn run(folder: &str, seed: u32) -> Result<ExitCode> {
    let folder = Path::new(folder);
    // Joined, because each search takes a while to prepare for this many values.
    let mut texts = vec![String::new()];
    let mut count = 0;
    for file in files(folder)? {
        // Pictures and archives are no text.
        let Ok(text) = String::from_utf8(fs::read(folder.join(file))?) else { continue };
        if texts[texts.len() - 1].len() + text.len() >= MAX_INPUT_BYTES {
            texts.push(String::new());
        }
        let last = texts.len() - 1;
        texts[last] += &text;
        texts[last].push('\n');
        count += 1;
    }

    let seeds = || (0..VALUES_OF_A_KIND).map(|i| seed.wrapping_add(i));
    let mut kinds: Vec<(&str, Vec<String>)> = [
        "word",
        "strong-password",
        "passphrase",
        "numbered-words",
        "token",
        "long-token",
        "hex-key",
        "uuid",
    ]
    .map(|name| (name, seeds().map(|seed| fake(name, seed).value().to_owned()).collect()))
    .into();
    // Steps of a prime number lead to digits without a pattern.
    let number = |seed: u32| (u64::from(seed) * 6_700_417_393) % 10_000_000_000;
    kinds.push(("ten digits", seeds().map(|seed| format!("{:010}", number(seed))).collect()));
    let words = WORDS.iter().flat_map(|list| list.lines());
    let words = words.filter(|line| !line.is_empty() && !line.starts_with('#'));
    kinds.push(("words of the lists", words.map(str::to_owned).collect()));

    let mut kind_of = HashMap::new();
    for (kind, values) in &kinds {
        let kept = secret_values(values.iter().map(|value| ("API_TOKEN", &**value)));
        kind_of.extend(kept.into_iter().map(|secret| (secret.value, *kind)));
    }
    let literals: Vec<&str> = kind_of.keys().copied().collect();
    let options = FindOptions { literals: &literals, ..Default::default() };
    // Without any rule, only the values are found.
    let filter = Filter::with_configs(&[""])?;
    let mut places: HashMap<&str, usize> = HashMap::new();
    for text in &texts {
        for found in filter.find(text, &options)? {
            let kind = kind_of.get(&text[found.start..found.end]);
            *places.entry(kind.unwrap_or(&"encoded")).or_default() += 1;
        }
    }

    let bytes: usize = texts.iter().map(String::len).sum();
    println!("{count} texts with {bytes} bytes\n");
    println!("| kind | values | kept | places |\n|---|---|---|---|");
    for (kind, values) in &kinds {
        let kept = kind_of.values().filter(|other| *other == kind).count();
        let count = places.get(kind).unwrap_or(&0);
        println!("| {kind} | {} | {kept} | {count} |", values.len());
    }
    println!("| any, in an encoded form | | | {} |", places.get("encoded").unwrap_or(&0));
    Ok(if places.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}
