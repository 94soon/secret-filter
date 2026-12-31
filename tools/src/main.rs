//! Measures secret-filter and compares it with gitleaks. Not a product: the
//! output format can change at any time.

mod accidents;
mod bench;
mod cases;
mod compare;
mod layers;
mod proof;
mod snapshot;

use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use secret_filter::{Filter, FindOptions};
use secret_filter_fake::{fake, own_rules, rules, seed, shapes};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "usage: secret-filter-tools COMMAND

  scan [all]                      count the findings in standard input; `all` turns on
                                  the options that find more or leave out more
  unpack CASES DIR                write each text of cases/ to a file of its own
  snapshot DIR [all]              list the findings in a folder
  changes OLD NEW                 compare two such lists
  compare DIR REPORT REASONS      compare with a JSON report of `gitleaks dir`
  layers CHAINS CASES GITLEAKS    compare configurations that extend each other
  fakes                           print the fake for each rule and shape as JSON
  rules                           print rules/own.toml with the words in place
  proof                           test each rule with fakes, once with the rule and
                                  once without it
  accidents DIR                   count the places where random values of secret
                                  variables stand in public texts
  bench RUNS INPUT... + LABEL PROGRAM [ARG...] [+ LABEL PROGRAM...]
                                  time programs that read an input on standard input";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[&str]) -> Result<ExitCode> {
    match *args {
        ["scan"] => scan(&FindOptions::default()),
        ["scan", "all"] => scan(&all_options()),
        ["unpack", cases, folder] => cases::unpack(cases, folder),
        ["snapshot", folder] => snapshot::write(&Filter::builtin(), folder, false),
        ["snapshot", folder, "all"] => snapshot::write(&Filter::builtin(), folder, true),
        ["changes", old, new] => snapshot::compare(old, new),
        ["compare", folder, report, reasons] => {
            compare::run(&Filter::builtin(), folder, report, reasons)
        }
        ["layers", chains, cases, gitleaks] => layers::run(chains, cases, gitleaks),
        ["fakes"] => {
            for name in rules().chain(shapes()) {
                println!("{}", serde_json::to_string(&fake(name, seed()))?);
            }
            Ok(ExitCode::SUCCESS)
        }
        ["rules"] => {
            print!("{}", own_rules());
            Ok(ExitCode::SUCCESS)
        }
        ["proof"] => proof::run(seed()),
        ["accidents", folder] => accidents::run(folder, seed()),
        ["bench", runs, ref programs @ ..] => bench::run(runs.parse()?, programs),
        _ => Err(USAGE.into()),
    }
}

fn all_options() -> FindOptions<'static> {
    FindOptions { nearby: true, skip_non_secrets: Some(""), copies: true, ..Default::default() }
}

fn scan(options: &FindOptions) -> Result<ExitCode> {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input)?;
    println!("{}", Filter::builtin().find(input, options)?.len());
    Ok(ExitCode::SUCCESS)
}

/// The files below `root`, relative to it.
fn files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut folders = vec![root.to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path().strip_prefix(root)?.to_owned());
            }
        }
    }
    files.sort();
    Ok(files)
}
