//! Writes down what is found in a folder, and compares two such lists.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use secret_filter::{Filter, FindOptions};
use serde::{Deserialize, Serialize};

use crate::{Result, files};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Place {
    file: String,
    start: usize,
    end: usize,
    rule: String,
    class: String,
}

impl Place {
    fn overlaps(&self, other: &Place) -> bool {
        // A finding about the path alone is empty. It counts as one byte.
        let end = |place: &Place| place.end.max(place.start + 1);
        self.file == other.file && self.start < end(other) && other.start < end(self)
    }
}

/// Prints one JSON object per finding.
pub fn write(filter: &Filter, folder: &str) -> Result<ExitCode> {
    let folder = Path::new(folder);
    for file in files(folder)? {
        let text = fs::read(folder.join(&file))?;
        let file = file.to_str().ok_or("a file name is not UTF-8")?;
        for found in filter.find(&text, &FindOptions { path: Some(file), ..Default::default() })? {
            let place = Place {
                file: file.to_owned(),
                start: found.start,
                end: found.end,
                rule: found.rule.into_owned(),
                class: format!("{:?}", found.class),
            };
            println!("{}", serde_json::to_string(&place)?);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Prints as Markdown what differs, and fails when a place is no longer found.
pub fn compare(old: &str, new: &str) -> Result<ExitCode> {
    let (old, new) = (read(old)?, read(new)?);
    let gone: Vec<&Place> = old.difference(&new).collect();
    let added: Vec<&Place> = new.difference(&old).collect();
    let (moved, lost): (Vec<&Place>, Vec<&Place>) =
        gone.iter().partition(|place| new.iter().any(|other| place.overlaps(other)));
    let found: Vec<&Place> = added
        .iter()
        .filter(|place| !old.iter().any(|other| place.overlaps(other)))
        .copied()
        .collect();

    println!("| | places |\n|---|---|");
    println!("| the same | {} |", old.intersection(&new).count());
    for (title, places) in [("new", &found), ("lost", &lost), ("moved", &moved)] {
        println!("| {title} | {} |", places.len());
    }
    for (title, places) in [("New", &found), ("Lost", &lost), ("Moved", &moved)] {
        if !places.is_empty() {
            println!("\n{title}:\n");
        }
        for place in places.iter().take(100) {
            let Place { file, start, end, rule, class } = place;
            println!("- `{file}` {start}..{end} {rule} ({class})");
        }
        if places.len() > 100 {
            println!("- and {} more", places.len() - 100);
        }
    }
    Ok(if lost.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn read(path: &str) -> Result<BTreeSet<Place>> {
    fs::read_to_string(path)?.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}
