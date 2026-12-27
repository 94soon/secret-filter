//! Compares [`Filter::with_configs`] and [`Filter::excludes_path`] with gitleaks
//! on configurations that extend each other.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

use secret_filter::Filter;
use serde::Deserialize;

use crate::{Result, cases, compare};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// The texts that are searched, by path. Those of `cases/` are added.
    files: BTreeMap<String, String>,
    chain: Vec<Chain>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chain {
    name: String,
    /// The configurations, the innermost first. Each one names the file before
    /// it, `../1.toml` or `../2.toml`, in `extend.path`.
    configs: Vec<String>,
    /// Paths that gitleaks skips and secret-filter does not.
    #[serde(default)]
    only_gitleaks_skips: BTreeSet<String>,
}

pub fn run(chains: &str, cases: &str, gitleaks: &str) -> Result<ExitCode> {
    let file: File = toml::from_str(&fs::read_to_string(chains)?)?;
    let work = std::env::temp_dir().join(format!("secret-filter-layers-{}", std::process::id()));
    let tree = work.join("tree");
    fs::create_dir(&work)?;
    let _ = cases::unpack(cases, tree.join("cases").to_str().ok_or("the folder is not UTF-8")?)?;
    for (path, text) in &file.files {
        let path = tree.join(path);
        fs::create_dir_all(path.parent().expect("the path is in the tree"))?;
        fs::write(path, text)?;
    }

    let mut wrong = 0;
    for chain in &file.chain {
        for problem in check(chain, &work, &tree, gitleaks)? {
            println!("- {}: {problem}", chain.name);
            wrong += 1;
        }
    }
    fs::remove_dir_all(&work)?;
    println!("{} chains, {wrong} differences", file.chain.len());
    Ok(if wrong == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn check(chain: &Chain, work: &Path, tree: &Path, gitleaks: &str) -> Result<Vec<String>> {
    for (i, config) in chain.configs.iter().enumerate() {
        fs::write(work.join(format!("{}.toml", i + 1)), config)?;
    }
    let report = work.join("report.json");
    let output = Command::new(gitleaks)
        .current_dir(tree)
        .args(["dir", ".", "--no-banner", "--no-color", "--log-level", "debug"])
        .args(["--exit-code", "0", "--report-format", "json", "--report-path"])
        .arg(&report)
        .arg("--config")
        .arg(format!("../{}.toml", chain.configs.len()))
        .output()?;

    let configs: Vec<&str> = chain.configs.iter().map(String::as_str).collect();
    let filter = match (Filter::with_configs(&configs), output.status.success()) {
        (Ok(filter), true) => filter,
        (Err(_), false) => return Ok(Vec::new()),
        (Ok(_), false) => return Ok(vec!["only gitleaks refuses it".to_owned()]),
        (Err(e), true) => return Ok(vec![format!("only secret-filter refuses it: {e}")]),
    };

    let mut problems = Vec::new();
    let log = String::from_utf8(output.stderr)?;
    let theirs: BTreeSet<String> = log
        .lines()
        .filter(|line| line.contains(": global allowlist"))
        .filter_map(|line| line.split_once("path=").map(|(_, path)| path.to_owned()))
        .collect();
    let mut ours = BTreeSet::new();
    walk(&filter, tree, ".", &mut ours)?;
    let only_theirs: BTreeSet<String> = theirs.difference(&ours).cloned().collect();
    for path in only_theirs.symmetric_difference(&chain.only_gitleaks_skips) {
        problems.push(format!("{path} is not skipped as expected"));
    }
    for path in ours.difference(&theirs) {
        problems.push(format!("only secret-filter skips {path}"));
    }

    let searched = |file: &Path| {
        !file.ancestors().any(|path| theirs.contains(path.to_str().unwrap_or_default()))
            && !theirs.contains(".")
    };
    let found = compare::findings(&filter, tree, &report, searched)?;
    // The built-in rules have more than those of gitleaks.
    let builtin = chain.configs.iter().any(|config| config.contains("useDefault"));
    for (title, tally, counts) in [
        ("under another rule here", &found.other_rule, !builtin),
        ("found only by gitleaks", &found.only_gitleaks, true),
        ("found only by secret-filter", &found.only_ours, !builtin),
    ] {
        for (rule, (count, place)) in tally.iter().filter(|_| counts) {
            problems.push(format!("{count} {rule} {title}, first at {place}"));
        }
    }
    Ok(problems)
}

/// Lists what a walk through the tree skips. It does not go below a folder that
/// is excluded.
fn walk(filter: &Filter, tree: &Path, path: &str, skipped: &mut BTreeSet<String>) -> Result<()> {
    if filter.excludes_path(path)? {
        skipped.insert(path.to_owned());
        return Ok(());
    }
    if tree.join(path).is_dir() {
        for entry in fs::read_dir(tree.join(path))? {
            let name = entry?.file_name().into_string().map_err(|_| "a file name is not UTF-8")?;
            let below = if path == "." { name } else { format!("{path}/{name}") };
            walk(filter, tree, &below, skipped)?;
        }
    }
    Ok(())
}
