//! Reads the texts in `cases/`, which say what must be found in them.

use std::collections::BTreeMap;
use std::fs;
use std::ops::Range;
use std::path::Path;
use std::process::ExitCode;

use serde::Deserialize;

use crate::{Result, files};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    case: Vec<Written>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    /// Each place that must be found stands between `«` and `»`.
    text: String,
    /// The rules that must find something, with their class.
    #[serde(default)]
    rules: BTreeMap<String, String>,
}

pub struct Case {
    /// The file and the number of the case in it.
    pub name: String,
    pub text: String,
    #[cfg_attr(not(test), allow(dead_code))]
    pub places: Vec<Range<usize>>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub rules: BTreeMap<String, String>,
}

pub fn load(folder: &Path) -> Result<Vec<Case>> {
    let mut cases = Vec::new();
    for file in files(folder)? {
        let content: File = toml::from_str(&fs::read_to_string(folder.join(&file))?)?;
        for (i, Written { text: marked, rules }) in content.case.into_iter().enumerate() {
            let (mut text, mut places) = (String::new(), Vec::new());
            for (i, part) in marked.split(['«', '»']).enumerate() {
                if i % 2 == 1 {
                    places.push(text.len()..text.len() + part.len());
                }
                text.push_str(part);
            }
            let name = format!("{}-{:03}", file.with_extension("").display(), i + 1);
            cases.push(Case { name, text, places, rules });
        }
    }
    Ok(cases)
}

/// Writes the text of each case to a file of its own.
pub fn unpack(folder: &str, out: &str) -> Result<ExitCode> {
    for case in load(Path::new(folder))? {
        let path = Path::new(out).join(case.name + ".txt");
        fs::create_dir_all(path.parent().expect("the path has two parts"))?;
        fs::write(path, case.text)?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use secret_filter::{Filter, FindOptions};

    /// Lines put around each text. They must change nothing but the place.
    const AROUND: [(&[u8], &[u8]); 4] = [
        (b"", b""),
        ("앞 줄입니다\n".as_bytes(), "\n뒤 줄입니다".as_bytes()),
        ("前の行です\n".as_bytes(), "\n次の行です".as_bytes()),
        (b"\xff\xfe\x80\n", b"\n\xc3\x28\xff"),
    ];

    fn cases() -> Vec<super::Case> {
        super::load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../cases"))).unwrap()
    }

    #[test]
    fn json_stays_json_after_masking() {
        let filter = Filter::builtin();
        let is_json = |text: &str| serde_json::from_str::<serde_json::Value>(text).is_ok();
        let (mut checked, mut broken) = (0, Vec::new());
        for case in cases().iter().filter(|case| !case.places.is_empty() && is_json(&case.text)) {
            let found = filter.find(&case.text, &FindOptions::default()).unwrap();
            checked += 1;
            if !is_json(&filter.mask(&case.text, &found, |_| "[hidden]")) {
                broken.push(case.name.clone());
            }
        }
        assert!(checked > 0 && broken.is_empty(), "{} of {checked}: {broken:?}", broken.len());
    }

    #[test]
    fn finds_exactly_the_marked_places() {
        let filter = Filter::builtin();
        let cases = cases();
        let mut wrong = Vec::new();
        for case in &cases {
            for (before, after) in AROUND {
                let text = [before, case.text.as_bytes(), after].concat();
                let found = filter.find(&text, &FindOptions::default()).unwrap();
                let places: BTreeSet<_> =
                    found.iter().map(|f| (f.start - before.len(), f.end - before.len())).collect();
                let rules: BTreeMap<_, _> = found
                    .iter()
                    .map(|f| (f.rule.to_string(), format!("{:?}", f.class).to_lowercase()))
                    .collect();
                let expected =
                    case.places.iter().map(|p| (p.start, p.end)).collect::<BTreeSet<_>>();
                if places != expected || rules != case.rules {
                    wrong.push(format!("{}: found {places:?} by {rules:?}", case.name));
                    break;
                }
            }
        }
        assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }
}
