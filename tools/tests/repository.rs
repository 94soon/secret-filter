//! No file of this repository holds a secret-looking value, not even a fake one.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use secret_filter::{Filter, FindOptions};

/// It has the examples of gitleaks in its patterns, and CI checks its hash.
const GITLEAKS_RULES: &str = "rules/gitleaks.toml";

#[test]
fn every_finding_in_the_repository_has_a_reason() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."));
    let listed = Command::new("git").arg("-C").arg(root).args(["ls-files", "-z"]).output().unwrap();
    assert!(listed.status.success(), "{}", String::from_utf8_lossy(&listed.stderr));

    let filter = Filter::builtin();
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for file in str::from_utf8(&listed.stdout).unwrap().split_terminator('\0') {
        let text = fs::read(root.join(file)).unwrap();
        // Some rules need the path, and with it the allowlists skip some files.
        let paths = [Some(file), None];
        let places: BTreeSet<_> = paths[..if file == GITLEAKS_RULES { 1 } else { 2 }]
            .iter()
            .flat_map(|&path| {
                filter.find(&text, &FindOptions { path, ..Default::default() }).unwrap()
            })
            .map(|item| (item.rule, item.start, item.end))
            .collect();
        for (rule, ..) in places {
            *found.entry(format!("{file} {rule}")).or_default() += 1;
        }
    }

    let expected: BTreeMap<String, usize> = include_str!("../expected/repository.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (count, rest) = line.split_once(' ').unwrap();
            (rest.split_once(": ").unwrap().0.to_owned(), count.parse().unwrap())
        })
        .collect();
    assert_eq!(found, expected, "see tools/expected/repository.txt");
}
