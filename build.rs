//! Turns the rule files into constant tables.
//!
//! The build fails when a rule does not compile, when a gitleaks rule has no class in
//! `rules/classes.toml`, or when a rule is missing in `rules/vendors.toml`.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;
use std::{env, fs};

use regex::bytes::RegexBuilder;
use serde::Deserialize;

#[path = "src/config.rs"]
#[allow(dead_code)]
mod config;
#[path = "rules/fill.rs"]
mod fill;
#[path = "src/syntax.rs"]
mod syntax;
#[path = "src/words.rs"]
mod words;

use config::{Allowlist, Class, Origin, Rule, Rules, Str};

const GITLEAKS_RULES: &str = "rules/gitleaks.toml";
const CLASSES: &str = "rules/classes.toml";
const OWN_RULES: &str = "rules/own.toml";
const NEARBY_RULES: &str = "rules/nearby.toml";
const PATTERNS: &str = "rules/patterns.toml";
const VENDORS: &str = "rules/vendors.toml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Classes {
    key: Vec<String>,
    assigned: Vec<String>,
    guess: Vec<String>,
    whole_match: Vec<String>,
    own_allowlists_only: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vendors {
    none: Vec<String>,
    /// The ids of the rules of each vendor.
    vendors: BTreeMap<String, Vec<String>>,
    /// The vendor of each prefix.
    prefixes: BTreeMap<String, String>,
}

fn main() {
    let modules = ["build.rs", "rules/fill.rs", "src/config.rs", "src/syntax.rs", "src/words.rs"];
    let rule_files = [GITLEAKS_RULES, CLASSES, OWN_RULES, NEARBY_RULES, PATTERNS, VENDORS];
    for path in modules.into_iter().chain(rule_files) {
        println!("cargo::rerun-if-changed={path}");
    }

    let mut rules = Rules::default();
    rules.extend(&read(GITLEAKS_RULES), Origin::Gitleaks).unwrap();
    let classes: Classes = toml::from_str(&read(CLASSES)).unwrap();
    classify(&mut rules.rules, &classes);
    rules.extend(&fill::fill(&read(OWN_RULES)), Origin::SecretFilter).unwrap();
    let others = rules.rules.len();
    rules.extend(&fill::fill(&read(NEARBY_RULES)), Origin::SecretFilter).unwrap();
    for rule in &mut rules.rules[others..] {
        rule.nearby = true;
        rule.own_allowlists_only = classes.own_allowlists_only.iter().any(|id| *id == rule.id);
    }
    let vendors: Vendors = toml::from_str(&read(VENDORS)).unwrap();
    name_vendors(&mut rules.rules, &vendors);
    check_patterns(&rules);

    let prefixes: Vec<_> = vendors.prefixes.iter().collect();
    let table = format!(
        "pub(crate) static RULES: &[Rule] = &[{}];\n\
         pub(crate) static ALLOWLISTS: &[Allowlist] = {};\n\
         pub(crate) static VENDOR_PREFIXES: &[(&str, &str)] = &{prefixes:?};\n",
        rules.rules.iter().map(rule).collect::<String>(),
        allowlists(&rules.allowlists),
    );
    let out = env::var_os("OUT_DIR").unwrap();
    fs::write(Path::new(&out).join("rules.rs"), table).unwrap();
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn classify(rules: &mut [Rule], classes: &Classes) {
    for rule in rules {
        let listed = |ids: &[String]| ids.iter().any(|id| *id == rule.id);
        rule.class = match (listed(&classes.key), listed(&classes.assigned), listed(&classes.guess))
        {
            (true, false, false) => Class::Key,
            (false, true, false) => Class::Assigned,
            (false, false, true) => Class::Guess,
            _ => panic!("{CLASSES}: {} needs exactly one class", rule.id),
        };
        rule.whole_match = listed(&classes.whole_match);
    }
}

fn name_vendors(rules: &mut [Rule], vendors: &Vendors) {
    let mut listed: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    let of_vendors = vendors.vendors.iter().map(|(vendor, ids)| (Some(vendor.as_str()), ids));
    for (vendor, ids) in of_vendors.chain([(None, &vendors.none)]) {
        for id in ids {
            assert!(listed.insert(id, vendor).is_none(), "{VENDORS}: {id} is there twice");
        }
    }
    for rule in rules {
        let Some(vendor) = listed.remove(&*rule.id) else {
            panic!("{VENDORS}: {} needs a vendor, or a place in `none`", rule.id);
        };
        rule.vendor = vendor.map(|vendor| vendor.to_owned().into());
    }
    assert!(listed.is_empty(), "{VENDORS}: no rule has the id {:?}", listed.keys());
}

fn check_patterns(rules: &Rules) {
    let of_lists = |lists: &[Allowlist]| -> Vec<Str> {
        lists.iter().flat_map(|a| [&a.paths, &a.regexes]).flatten().cloned().collect()
    };
    let mut patterns = vec![("allowlists", of_lists(&rules.allowlists))];
    for rule in &rules.rules {
        patterns
            .push((&rule.id, [&rule.regex, &rule.path].into_iter().flatten().cloned().collect()));
        patterns.push((&rule.id, of_lists(&rule.allowlists)));
    }
    for (owner, sources) in patterns {
        for source in sources {
            let mut regex = RegexBuilder::new(&source);
            if let Err(e) = regex.size_limit(config::PATTERN_LIMIT).build() {
                panic!("{owner}: {e}");
            }
        }
    }
}

fn rule(rule: &Rule) -> String {
    assert!(rule.required.is_empty(), "{}: no built-in rule may use `required`", rule.id);
    format!(
        "Rule {{ id: {}, description: {}, class: Class::{:?}, origin: Origin::{:?}, vendor: {}, regex: {}, \
         path: {}, entropy: {:?}, secret_group: {}, whole_match: {}, keywords: {}, allowlists: Cow::Borrowed({}), required: Cow::Borrowed(&[]), \
         skip_report: {}, nearby: {}, own_allowlists_only: {} }},\n",
        string(&rule.id),
        string(&rule.description),
        rule.class,
        rule.origin,
        option(&rule.vendor),
        option(&rule.regex),
        option(&rule.path),
        rule.entropy,
        rule.secret_group,
        rule.whole_match,
        strings(&rule.keywords),
        allowlists(&rule.allowlists),
        rule.skip_report,
        rule.nearby,
        rule.own_allowlists_only,
    )
}

fn allowlists(lists: &[Allowlist]) -> String {
    let mut out = String::from("&[");
    for list in lists {
        write!(
            out,
            "Allowlist {{ all: {}, target: Target::{:?}, paths: {}, regexes: {}, stopwords: {}, commits: {} }},",
            list.all,
            list.target,
            option(&list.paths),
            option(&list.regexes),
            strings(&list.stopwords),
            strings(&list.commits),
        )
        .unwrap();
    }
    out + "]"
}

fn string(value: &Str) -> String {
    format!("Cow::Borrowed({value:?})")
}

fn option(value: &Option<Str>) -> String {
    value.as_ref().map_or("None".to_owned(), |value| format!("Some({})", string(value)))
}

fn strings(values: &[Str]) -> String {
    format!("Cow::Borrowed(&[{}])", values.iter().map(|v| string(v) + ",").collect::<String>())
}
