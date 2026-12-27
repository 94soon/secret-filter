//! Compares the findings in a folder with a report of `gitleaks dir`.
//!
//! The report holds the found values, so it is read here and never printed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use secret_filter::{Filter, FindOptions, Found};
use serde::Deserialize;

use crate::{Result, files};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Finding {
    #[serde(rename = "RuleID")]
    rule: String,
    file: PathBuf,
    start_line: usize,
    secret: String,
    tags: Vec<String>,
}

impl Finding {
    fn is_same_place(&self, text: &[u8], found: &Found) -> bool {
        // gitleaks reports where the match starts, which can be some lines before
        // the secret. Its end line is not set for the last line of a text.
        let same_line = self.start_line <= found.line;
        // After decoding, gitleaks reports the decoded value and we report the
        // place of the encoded one.
        let decoded = self.tags.iter().any(|tag| tag.starts_with("decoded:"));
        same_line
            && (decoded
                || String::from_utf8_lossy(&text[found.start..found.end]) == self.secret.as_str())
    }
}

/// Rule by rule: the number of findings, and one place as an example.
pub type Tally = BTreeMap<String, (usize, String)>;

#[derive(Default)]
pub struct Comparison {
    both: usize,
    pub other_rule: Tally,
    pub only_gitleaks: Tally,
    pub only_ours: Tally,
}

fn count(tally: &mut Tally, rule: &str, file: &Path, line: usize) {
    let place = || format!("{}:{line}", file.display());
    tally.entry(rule.to_owned()).or_insert_with(|| (0, place())).0 += 1;
}

/// Compares the findings in those files of `folder` that `searched` accepts.
pub fn findings(
    filter: &Filter,
    folder: &Path,
    report: &Path,
    searched: impl Fn(&Path) -> bool,
) -> Result<Comparison> {
    let mut theirs: BTreeMap<PathBuf, Vec<Finding>> = BTreeMap::new();
    for finding in serde_json::from_slice::<Vec<Finding>>(&fs::read(report)?)? {
        theirs.entry(finding.file.clone()).or_default().push(finding);
    }

    let mut result = Comparison::default();
    let Comparison { both, other_rule, only_gitleaks, only_ours } = &mut result;
    for file in files(folder)?.into_iter().filter(|file| searched(file)) {
        let text = fs::read(folder.join(&file))?;
        let options = FindOptions { path: file.to_str(), ..Default::default() };
        let mut ours = filter.find(&text, &options)?;
        let all = ours.clone();
        for finding in theirs.remove(&file).unwrap_or_default() {
            let same = |found: &Found| finding.is_same_place(&text, found);
            if let Some(i) = ours.iter().position(|found| found.rule == finding.rule && same(found))
            {
                ours.swap_remove(i);
                *both += 1;
            } else if all.iter().any(|found| {
                same(found) || contains(&text[found.start..found.end], finding.secret.as_bytes())
            }) {
                count(other_rule, &finding.rule, &file, finding.start_line);
            } else {
                count(only_gitleaks, &finding.rule, &file, finding.start_line);
            }
        }
        for found in ours {
            count(only_ours, &found.rule, &file, found.line);
        }
    }
    if !theirs.is_empty() {
        return Err(format!("{} reported files are not in the folder", theirs.len()).into());
    }
    Ok(result)
}

pub fn run(filter: &Filter, folder: &str, report: &str, reasons: &str) -> Result<ExitCode> {
    let Comparison { both, other_rule, only_gitleaks, only_ours } =
        findings(filter, Path::new(folder), Path::new(report), |_| true)?;

    let reasons = fs::read_to_string(reasons)?;
    let reason = |rule: &str| {
        let lines = reasons.lines().filter(|line| !line.starts_with('#'));
        lines
            .filter_map(|line| line.split_once(": "))
            .find(|(id, _)| *id == rule)
            .map(|(_, why)| why)
    };
    println!("both: {both}");
    print("found by both, under another rule here", &other_rule, |_| None);
    print("only gitleaks", &only_gitleaks, reason);
    print("only secret-filter", &only_ours, |_| None);
    let unexplained = only_gitleaks.keys().filter(|rule| reason(rule).is_none()).count();
    if unexplained > 0 {
        println!("{unexplained} rules under \"only gitleaks\" have no reason");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

fn print<'r>(title: &str, tally: &Tally, reason: impl Fn(&str) -> Option<&'r str>) {
    println!("{title}: {}", tally.values().map(|(count, _)| count).sum::<usize>());
    for (rule, (count, place)) in tally {
        println!("  {count} {rule}, first at {place}. {}", reason(rule).unwrap_or_default());
    }
}

fn contains(text: &[u8], value: &[u8]) -> bool {
    !value.is_empty() && text.windows(value.len()).any(|window| window == value)
}
