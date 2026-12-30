//! Shows that a test with a fake secret tests something: the same test passes
//! with the rule and fails without it.

use std::process::ExitCode;

use secret_filter::{Filter, FindOptions, Found};
use secret_filter_fake::{Fake, fake, rules};

use crate::Result;

/// How many fakes each rule gets.
const FAKES: u32 = 20;

/// Rules that judge the path of a file alone. There is no value to mask.
const NO_VALUE: [&str; 1] = ["pkcs12-file"];

/// How many characters in a row can be part of a secret when any others would do
/// in their place. The words around the values in `fake/shapes.toml` are shorter.
const PART_OF_SECRET: usize = 12;

fn find(filter: &Filter, fake: &Fake, text: &[u8]) -> std::result::Result<Vec<Found>, String> {
    let options = FindOptions { path: fake.path.as_deref(), nearby: true, ..Default::default() };
    let mut found = filter.find(text, &options).map_err(|e| e.to_string())?;
    found.retain(|item| item.rule == fake.name);
    Ok(found)
}

/// The test: the rule finds exactly the value, and masking takes it away.
fn test(filter: &Filter, fake: &Fake) -> std::result::Result<(), String> {
    let found = find(filter, fake, fake.text.as_bytes())?;
    let places: Vec<_> = found.iter().map(|item| (item.start, item.end)).collect();
    if places != [(fake.start, fake.end)] {
        return Err(format!("found {places:?} and not {:?}", (fake.start, fake.end)));
    }
    if fake.value().is_empty() != NO_VALUE.contains(&&*fake.name) {
        return Err("NO_VALUE is wrong about this rule".to_owned());
    }
    let masked = filter.mask(&fake.text, &found, |_| "");
    if !fake.value().is_empty() && masked.contains(fake.value()) {
        return Err("the value is still there after masking".to_owned());
    }
    let left = longest_free_run(filter, fake)?;
    if left >= PART_OF_SECRET {
        return Err(format!("{left} characters beside the found range can be part of the secret"));
    }
    Ok(())
}

/// The most characters in a row outside the value that the rule needs, but not as
/// they are: it finds the value with another one in the place of each, and not
/// without it. So they are neither a word that the rule looks for nor any text that
/// can stand before one.
fn longest_free_run(filter: &Filter, fake: &Fake) -> std::result::Result<usize, String> {
    let (mut longest, mut run) = (0, 0);
    for (at, original) in fake.text.bytes().enumerate() {
        let finds = |with: &[u8]| -> std::result::Result<bool, String> {
            let text = [&fake.text.as_bytes()[..at], with, &fake.text.as_bytes()[at + 1..]];
            let start = if at < fake.start { fake.start + with.len() - 1 } else { fake.start };
            let end = start + fake.value().len();
            let found = find(filter, fake, &text.concat())?;
            Ok(found.iter().any(|item| (item.start, item.end) == (start, end)))
        };
        let mut is_free = false;
        if !(fake.start..fake.end).contains(&at)
            && (original.is_ascii_alphanumeric() || b"+/=_-".contains(&original))
            && !finds(b"")?
        {
            for other in [b"b", b"x", b"7"].into_iter().filter(|other| **other != [original]) {
                is_free |= finds(other)?;
            }
        }
        run = if is_free { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    Ok(longest)
}

/// Prints one line of Markdown per rule. Fails unless every test passes with its
/// rule and fails without it.
pub fn run(seed: u32) -> Result<ExitCode> {
    let filter = Filter::builtin();
    let mut problems = Vec::new();
    println!("FAKE_SEED={seed}\n");
    println!("| rule | passed with the rule | failed without it |\n|---|---|---|");
    for rule in rules() {
        let without =
            Filter::with_config(&format!("[extend]\ndisabledRules = ['{rule}']")).unwrap();
        let (mut passed, mut failed) = (0, 0);
        for i in 0..FAKES {
            let fake = fake(rule, seed + i);
            match test(&filter, &fake) {
                Ok(()) => passed += 1,
                Err(problem) => problems.push(format!("{fake:?}: {problem}")),
            }
            match test(&without, &fake) {
                Ok(()) => problems.push(format!("{fake:?}: passes without the rule")),
                Err(_) => failed += 1,
            }
        }
        println!("| {rule} | {passed} of {FAKES} | {failed} of {FAKES} |");
    }
    println!("\n{} rules, {} problems", rules().count(), problems.len());
    println!("\nWithout a value to mask, since they judge a path alone: {}", NO_VALUE.join(", "));
    for problem in &problems {
        println!("- {problem}");
    }
    Ok(if problems.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}
