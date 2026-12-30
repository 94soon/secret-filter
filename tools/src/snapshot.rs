//! Writes down what is found in a folder, and compares two such lists.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use secret_filter::{Filter, FindOptions};
use serde::{Deserialize, Serialize};

use crate::{Result, all_options, files};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

    /// Whether `other` has the whole range of this place in a class that is at
    /// least as certain.
    fn is_kept_by(&self, other: &Place) -> bool {
        let certainty =
            |place: &Place| ["Guess", "Assigned", "Key"].iter().position(|c| *c == place.class);
        self.overlaps(other)
            && other.start <= self.start
            && self.end <= other.end
            && certainty(self) <= certainty(other)
    }
}

/// Prints one JSON object per finding. `is_all` stands for [`all_options`].
pub fn write(filter: &Filter, folder: &str, is_all: bool) -> Result<ExitCode> {
    let folder = Path::new(folder);
    for file in files(folder)? {
        let text = fs::read(folder.join(&file))?;
        let file = file.to_str().ok_or("a file name is not UTF-8")?;
        let options = if is_all {
            FindOptions { skip_non_secrets: Some(file), ..all_options() }
        } else {
            FindOptions { path: Some(file), ..Default::default() }
        };
        for found in filter.find(&text, &options)? {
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

#[derive(Debug, Default)]
struct Changes<'a> {
    new: Vec<&'a Place>,
    /// Places where nothing is found any more.
    lost: Vec<&'a Place>,
    /// Places of which only a part is found, or in a less certain class.
    weaker: Vec<&'a Place>,
    moved: Vec<&'a Place>,
}

fn changes<'a>(old: &'a BTreeSet<Place>, new: &'a BTreeSet<Place>) -> Changes<'a> {
    let mut changes = Changes::default();
    for place in old.difference(new) {
        if new.iter().any(|other| place.is_kept_by(other)) {
            changes.moved.push(place);
        } else if new.iter().any(|other| place.overlaps(other)) {
            changes.weaker.push(place);
        } else {
            changes.lost.push(place);
        }
    }
    changes.new = new
        .difference(old)
        .filter(|place| !old.iter().any(|other| place.overlaps(other)))
        .collect();
    changes
}

/// Prints as Markdown what differs, and fails when a place is lost or weaker.
pub fn compare(old: &str, new: &str) -> Result<ExitCode> {
    let (old, new) = (read(old)?, read(new)?);
    let Changes { new: found, lost, weaker, moved } = changes(&old, &new);
    let lists = [("new", &found), ("lost", &lost), ("weaker", &weaker), ("moved", &moved)];

    println!("| | places |\n|---|---|");
    println!("| the same | {} |", old.intersection(&new).count());
    for (title, places) in lists {
        println!("| {title} | {} |", places.len());
    }
    for (title, places) in lists {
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
    let kept = lost.is_empty() && weaker.is_empty();
    Ok(if kept { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn read(path: &str) -> Result<BTreeSet<Place>> {
    fs::read_to_string(path)?.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(start: usize, end: usize, rule: &str, class: &str) -> Place {
        Place { file: "a".into(), start, end, rule: rule.into(), class: class.into() }
    }

    #[test]
    fn a_smaller_range_or_a_lower_class_is_weaker() {
        let old = BTreeSet::from([place(10, 20, "old", "Assigned")]);
        let count = |new: Place| {
            let new = BTreeSet::from([new]);
            let Changes { new, lost, weaker, moved } = changes(&old, &new);
            [new.len(), lost.len(), weaker.len(), moved.len()]
        };
        assert_eq!(count(place(10, 20, "other", "Assigned")), [0, 0, 0, 1]);
        assert_eq!(count(place(9, 21, "old", "Key")), [0, 0, 0, 1]);
        assert_eq!(count(place(10, 20, "old", "Guess")), [0, 0, 1, 0]);
        assert_eq!(count(place(11, 20, "old", "Key")), [0, 0, 1, 0]);
        assert_eq!(count(place(20, 30, "old", "Assigned")), [1, 1, 0, 0]);
    }
}
