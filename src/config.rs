//! The rule format of gitleaks, read from TOML into [`Rules`].
//!
//! `build.rs` compiles this module too. It turns the files in `rules/` into
//! constant tables, so a program that uses only the built-in rules reads no
//! TOML when it runs.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;

use regex_syntax::hir::{Hir, HirKind};
use serde::Deserialize;

use crate::syntax;

pub(crate) type Str = Cow<'static, str>;
pub(crate) type List<T> = Cow<'static, [T]>;

/// How many files that extend each other gitleaks reads. It ignores the
/// `[extend]` of the last one.
const MAX_LAYERS: usize = 3;

/// How large the copies of an allowlist for its target rules can be, all together,
/// and those of a rule id for the commits of the rule.
const MAX_COPIED_BYTES: usize = 64 << 20;

/// What a rule finds: a secret, with how sure the rule is, or personal data.
///
/// The order is from the most to the least certain secret, and then personal
/// data. [`Filter::mask`](crate::Filter::mask) prefers the first of two classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// The value identifies itself: a key with a known prefix and length, a
    /// private key block, a JWT, a login in a URL, the value after `Bearer`, or
    /// one of [`FindOptions::literals`](crate::FindOptions::literals).
    Key,
    /// The value of a setting whose name says that it is a secret, such as
    /// `DB_PASSWORD=value` or `"token": "value"`.
    Assigned,
    /// A secret word nearby and a value that looks random.
    Guess,
    /// No secret, but personal data such as a customer number. Only a rule file
    /// can have rules of this class. See
    /// [`Filter::from_rule_file`](crate::Filter::from_rule_file).
    #[serde(skip_deserializing)]
    Personal,
}

/// Where the rule behind a finding comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// A default rule of gitleaks. This crate adds some exceptions and patterns
    /// to `generic-api-key`, which still counts as a rule of gitleaks.
    Gitleaks,
    /// A rule of this crate that gitleaks does not have.
    SecretFilter,
    /// A rule of the caller's configuration. This includes a built-in rule that
    /// the configuration changes with a `[[rules]]` entry of the same id,
    /// whatever the entry sets. An allowlist with `targetRules` is no such entry.
    Config,
    /// A rule of a rule file. See
    /// [`Filter::from_rule_file`](crate::Filter::from_rule_file).
    RuleFile,
    /// No rule, but one of [`FindOptions::literals`](crate::FindOptions::literals).
    Literal,
}

/// What a configuration contains, with patterns in the syntax of the `regex`
/// crate.
#[derive(Clone, Debug, Default)]
pub(crate) struct Rules {
    pub rules: Vec<Rule>,
    /// Allowlists that apply to every rule.
    pub allowlists: Vec<Allowlist>,
}

#[derive(Clone, Debug)]
pub(crate) struct Rule {
    pub id: Str,
    pub description: Str,
    pub class: Class,
    pub origin: Origin,
    /// Whose key it finds, for a built-in rule of one vendor.
    pub vendor: Option<Str>,
    pub regex: Option<Str>,
    pub path: Option<Str>,
    pub entropy: f64,
    pub secret_group: usize,
    /// Whether the place of the secret is that of the whole match. Entropy and
    /// allowlists still judge the group.
    pub whole_match: bool,
    /// Words, one of which has to occur in the text. Their ASCII letters are
    /// lowercase.
    pub keywords: List<Str>,
    pub allowlists: List<Allowlist>,
    pub required: List<Required>,
    /// Whether the rule only serves the `required` lists of other rules.
    pub skip_report: bool,
    /// Whether the rule is one of `rules/nearby.toml`, which search only when the caller
    /// asks for them.
    pub nearby: bool,
    /// Whether the built-in allowlists for every rule do not apply to this one.
    pub own_allowlists_only: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Allowlist {
    /// Whether every check has to agree, instead of one.
    pub all: bool,
    pub target: Target,
    /// The alternatives joined into one pattern.
    pub paths: Option<Str>,
    pub regexes: Option<Str>,
    pub stopwords: List<Str>,
    pub commits: List<Str>,
}

/// The text that the regular expressions of an allowlist are tried on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Target {
    Secret,
    Match,
    Line,
}

#[derive(Clone, Debug)]
pub(crate) struct Required {
    pub id: Str,
    pub within_lines: Option<usize>,
    pub within_columns: Option<usize>,
}

/// The reason why a rule configuration was not accepted.
///
/// The message names the rule or the line, and the problem. It does not quote a
/// value of the configuration, except for the id of a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "invalid rule configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

fn error<T>(message: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(message.into()))
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "lowercase")]
#[derive(Default)]
struct File {
    #[serde(rename = "title")]
    _title: String,
    #[serde(rename = "description")]
    _description: String,
    #[serde(rename = "minversion")]
    _min_version: String,
    extend: Extend,
    rules: Vec<FileRule>,
    allowlists: Vec<FileAllowlist>,
    allowlist: Option<FileAllowlist>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Extend {
    path: String,
    url: String,
    #[serde(rename = "usedefault")]
    use_default: bool,
    #[serde(rename = "disabledrules")]
    disabled_rules: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileRule {
    id: String,
    description: String,
    class: Option<Class>,
    regex: String,
    path: String,
    entropy: f64,
    #[serde(rename = "secretgroup")]
    secret_group: usize,
    keywords: Vec<String>,
    #[serde(rename = "tags")]
    _tags: Vec<String>,
    allowlists: Vec<FileAllowlist>,
    allowlist: Option<FileAllowlist>,
    required: Vec<FileRequired>,
    #[serde(rename = "skipreport")]
    skip_report: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileAllowlist {
    #[serde(rename = "description")]
    _description: String,
    #[serde(rename = "targetrules")]
    target_rules: Vec<String>,
    condition: String,
    commits: Vec<String>,
    paths: Vec<String>,
    #[serde(rename = "regextarget")]
    regex_target: String,
    regexes: Vec<String>,
    stopwords: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRequired {
    id: String,
    #[serde(rename = "withinlines")]
    within_lines: Option<usize>,
    #[serde(rename = "withincolumns")]
    within_columns: Option<usize>,
}

impl Rules {
    /// Adds the rules and allowlists of a gitleaks configuration.
    ///
    /// A rule whose id exists already changes that rule the way `[extend]` does
    /// in gitleaks: what the new rule sets replaces the old value, and keywords
    /// and allowlists are added.
    pub fn extend(&mut self, toml: &str, origin: Origin) -> Result<(), ConfigError> {
        let file = parse(toml)?;
        if !file.extend.path.is_empty() || !file.extend.url.is_empty() {
            return error("extend.path and extend.url are not followed, pass one merged file");
        }
        self.disable(file.extend.disabled_rules);

        let mut index = self.index();
        for rule in file.rules {
            let class = rule.class;
            let rule = Rule::from_file(rule, origin)?;
            if !index.contains_key(&rule.id) {
                rule.check_matches_something()?;
            }
            self.add(rule, class, &mut index);
        }
        for rule in &self.rules {
            rule.validate(&index)?;
        }

        let mut targeted = Vec::new();
        for list in one_or_many(file.allowlists, file.allowlist, "")? {
            let targets = list.target_rules.clone();
            let allowlist = Allowlist::from_file(list, "allowlists")?;
            if targets.is_empty() {
                self.allowlists.push(allowlist);
            } else {
                targeted.push((targets, allowlist));
            }
        }
        self.target(targeted, &index)?;
        self.check_commits()
    }

    /// Lays configurations over each other, the innermost first, as gitleaks
    /// 8.30.1 does with files that extend each other by `path`.
    ///
    /// Each text is read for itself, and the result is checked at the end. So
    /// this differs from calling [`Rules::extend`] for one text after another.
    pub fn layered(texts: &[&str], builtin: impl FnOnce() -> Rules) -> Result<Rules, ConfigError> {
        if texts.len() > MAX_LAYERS {
            return error(format!(
                "gitleaks lays at most {MAX_LAYERS} configurations over each other"
            ));
        }
        let in_text =
            |i: usize| move |e: ConfigError| ConfigError(format!("text {}: {}", i + 1, e.0));
        let mut files = Vec::with_capacity(texts.len());
        for (i, text) in texts.iter().enumerate() {
            files.push(parse(text).map_err(in_text(i))?);
        }
        // gitleaks does not follow the `[extend]` of the third file.
        let first_followed = files.len().saturating_sub(MAX_LAYERS - 1);
        for (i, file) in files.iter().enumerate().skip(first_followed) {
            if file.extend.use_default && !file.extend.path.is_empty() {
                return error("extend.path cannot be used together with extend.useDefault")
                    .map_err(in_text(i));
            }
        }
        let use_default = files[first_followed..].iter().any(|file| file.extend.use_default);

        let mut rules = if use_default { builtin() } else { Rules::default() };
        let outermost = files.len().saturating_sub(1);
        for (i, file) in files.into_iter().enumerate() {
            rules.lay(file, i == outermost).map_err(in_text(i))?;
        }
        Ok(rules)
    }

    /// Lays one configuration over the rules. The outermost one also finishes
    /// them.
    fn lay(&mut self, file: File, outermost: bool) -> Result<(), ConfigError> {
        // The last of several rules with one id counts.
        let mut own: HashMap<String, usize> = HashMap::new();
        let mut rules: Vec<(Rule, Option<Class>)> = Vec::new();
        for rule in file.rules {
            let class = rule.class;
            let rule = Rule::from_file(rule, Origin::Config)?;
            match own.get(&*rule.id) {
                Some(&i) => rules[i] = (rule, class),
                None => {
                    own.insert(rule.id.to_string(), rules.len());
                    rules.push((rule, class));
                }
            }
        }
        for (rule, _) in &rules {
            rule.check_required(|id| own.contains_key(id))?;
        }

        self.disable(file.extend.disabled_rules);
        let mut index = self.index();
        for (rule, class) in rules {
            self.add(rule, class, &mut index);
        }

        let mut targeted = Vec::new();
        for list in one_or_many(file.allowlists, file.allowlist, "")? {
            let targets = list.target_rules.clone();
            let allowlist = Allowlist::from_file(list, "allowlists")?;
            if targets.is_empty() {
                self.allowlists.push(allowlist);
            } else {
                targeted.push((targets, allowlist));
            }
        }
        // gitleaks reads `targetRules` only in the outermost file.
        if !outermost {
            return Ok(());
        }

        for rule in &mut self.rules {
            rule.check_matches_something()?;
            if rule.regex.is_some() {
                rule.check_secret_group()?;
            }
            // A rule that needs a disabled one never reports, but others may
            // still need it.
            if rule.required.iter().any(|required| !index.contains_key(&required.id)) {
                rule.required = Cow::Borrowed(&[]);
                rule.skip_report = true;
            }
        }
        self.target(targeted, &index)?;
        self.check_commits()
    }

    /// Gives allowlists to the rules that they name.
    fn target(
        &mut self,
        targeted: Vec<(Vec<String>, Allowlist)>,
        index: &HashMap<Str, usize>,
    ) -> Result<(), ConfigError> {
        let mut bytes = 0;
        for (targets, allowlist) in targeted {
            for id in targets {
                let Some(&i) = index.get(id.as_str()) else {
                    return error(format!("allowlists: target rule {id} does not exist"));
                };
                bytes += allowlist.bytes();
                if bytes > MAX_COPIED_BYTES {
                    return error("allowlists: they are too large for the number of target rules");
                }
                self.rules[i].allowlists.to_mut().push(allowlist.clone());
            }
        }
        Ok(())
    }

    /// The filter names the rule of each commit.
    fn check_commits(&self) -> Result<(), ConfigError> {
        let mut bytes = 0;
        for rule in &self.rules {
            bytes += rule.allowlists.iter().map(|a| a.commits.len()).sum::<usize>() * rule.id.len();
            if bytes > MAX_COPIED_BYTES {
                return error("the ids of the rules are too long for the number of commits");
            }
        }
        Ok(())
    }

    fn disable(&mut self, ids: Vec<String>) {
        let ids: HashSet<String> = ids.into_iter().collect();
        self.rules.retain(|rule| !ids.contains(&*rule.id));
    }

    fn index(&self) -> HashMap<Str, usize> {
        self.rules.iter().enumerate().map(|(i, rule)| (rule.id.clone(), i)).collect()
    }

    /// Adds a rule, or changes the one that has its id.
    fn add(&mut self, rule: Rule, class: Option<Class>, index: &mut HashMap<Str, usize>) {
        match index.get(&rule.id) {
            Some(&i) => {
                if rule.origin == Origin::Config {
                    self.rules[i].origin = Origin::Config;
                }
                self.rules[i].merge(rule);
                self.rules[i].class = class.unwrap_or(self.rules[i].class);
            }
            None => {
                index.insert(rule.id.clone(), self.rules.len());
                self.rules.push(rule);
            }
        }
    }
}

fn parse(toml: &str) -> Result<File, ConfigError> {
    // gitleaks reads keys without regard to case.
    fn lowercase_keys(value: toml::Value) -> toml::Value {
        match value {
            toml::Value::Table(table) => toml::Value::Table(
                table.into_iter().map(|(k, v)| (k.to_lowercase(), lowercase_keys(v))).collect(),
            ),
            toml::Value::Array(items) => {
                toml::Value::Array(items.into_iter().map(lowercase_keys).collect())
            }
            other => other,
        }
    }
    // Most messages of the toml crate quote what they are about.
    let table: toml::Table = toml.parse().map_err(|e: toml::de::Error| {
        let before = toml.get(..e.span().map_or(0, |span| span.start)).unwrap_or_default();
        ConfigError(format!("line {} is not valid TOML", before.matches('\n').count() + 1))
    })?;
    lowercase_keys(table.into()).try_into().map_err(|e: toml::de::Error| {
        let message = e.message();
        // These two quote only the names of fields.
        let safe = ["unknown field", "missing field"].iter().any(|s| message.starts_with(s));
        ConfigError(if safe { message } else { "a field has a value it cannot have" }.to_owned())
    })
}

/// Joins the current `allowlists` and the older single `allowlist`.
fn one_or_many(
    mut many: Vec<FileAllowlist>,
    one: Option<FileAllowlist>,
    rule: &str,
) -> Result<Vec<FileAllowlist>, ConfigError> {
    if one.is_some() && !many.is_empty() {
        return error(format!("{rule}: allowlist cannot be used together with allowlists"));
    }
    many.extend(one);
    Ok(many)
}

impl Rule {
    fn from_file(file: FileRule, origin: Origin) -> Result<Rule, ConfigError> {
        let id = file.id;
        if id.trim().is_empty() {
            return error("a rule has no id");
        }
        let allowlists = one_or_many(file.allowlists, file.allowlist, &id)?
            .into_iter()
            .map(|list| Allowlist::from_file(list, &id))
            .collect::<Result<_, _>>()?;
        Ok(Rule {
            regex: pattern(&[file.regex], &id)?,
            path: pattern(&[file.path], &id)?,
            description: file.description.into(),
            class: file.class.unwrap_or(Class::Key),
            origin,
            vendor: None,
            entropy: file.entropy,
            secret_group: file.secret_group,
            whole_match: false,
            keywords: strings(file.keywords, |word| word.to_ascii_lowercase()),
            allowlists: Cow::Owned(allowlists),
            required: file
                .required
                .into_iter()
                .map(|r| Required {
                    id: r.id.into(),
                    within_lines: r.within_lines,
                    within_columns: r.within_columns,
                })
                .collect(),
            skip_report: file.skip_report,
            nearby: false,
            own_allowlists_only: false,
            id: id.into(),
        })
    }

    fn merge(&mut self, new: Rule) {
        if !new.description.is_empty() {
            self.description = new.description;
        }
        if new.entropy != 0.0 {
            self.entropy = new.entropy;
        }
        if new.secret_group != 0 {
            self.secret_group = new.secret_group;
        }
        // Another pattern or group says itself where the secret is.
        self.whole_match &=
            (new.regex.is_none() || new.regex == self.regex) && new.secret_group == 0;
        // With a pattern of its own it is the rule of the caller, who expects it to search.
        self.nearby &= new.regex.is_none();
        self.own_allowlists_only &= new.regex.is_none();
        self.regex = new.regex.or(self.regex.take());
        self.path = new.path.or(self.path.take());
        self.keywords.to_mut().extend(new.keywords.into_owned());
        self.allowlists.to_mut().extend(new.allowlists.into_owned());
    }

    fn validate(&self, known: &HashMap<Str, usize>) -> Result<(), ConfigError> {
        self.check_required(|id| known.contains_key(id))?;
        self.check_secret_group()
    }

    fn check_matches_something(&self) -> Result<(), ConfigError> {
        if self.regex.is_none() && self.path.is_none() {
            return error(format!("{}: a rule needs a regex or a path", self.id));
        }
        Ok(())
    }

    fn check_required(&self, known: impl Fn(&str) -> bool) -> Result<(), ConfigError> {
        for required in self.required.iter() {
            if !known(&required.id) {
                return error(format!("{}: required rule {} does not exist", self.id, required.id));
            }
        }
        Ok(())
    }

    fn check_secret_group(&self) -> Result<(), ConfigError> {
        if self.secret_group > 0 {
            let groups = self.regex.as_deref().map_or(0, capture_groups);
            if self.secret_group > groups {
                return error(format!("{}: secretGroup is larger than {groups}", self.id));
            }
        }
        Ok(())
    }
}

impl Allowlist {
    fn from_file(file: FileAllowlist, owner: &str) -> Result<Allowlist, ConfigError> {
        if [&file.commits, &file.paths, &file.regexes, &file.stopwords].iter().all(|v| v.is_empty())
        {
            return error(format!("{owner}: an allowlist is empty"));
        }
        Ok(Allowlist {
            all: match file.condition.to_uppercase().as_str() {
                "" | "OR" | "||" => false,
                "AND" | "&&" => true,
                _ => return error(format!("{owner}: condition has to be AND or OR")),
            },
            target: match file.regex_target.as_str() {
                "" | "secret" => Target::Secret,
                "match" => Target::Match,
                "line" => Target::Line,
                _ => return error(format!("{owner}: regexTarget has to be secret, match or line")),
            },
            paths: pattern(&file.paths, owner)?,
            regexes: pattern(&file.regexes, owner)?,
            stopwords: strings(file.stopwords, |word| word.to_lowercase()),
            commits: strings(file.commits, |commit| commit.trim().to_lowercase()),
        })
    }

    /// The memory that a copy needs.
    fn bytes(&self) -> usize {
        let words = [&self.stopwords, &self.commits].into_iter().flat_map(|words| words.iter());
        let texts = [&self.paths, &self.regexes].into_iter().flatten();
        size_of::<Self>() + words.chain(texts).map(|s| size_of::<Str>() + s.len()).sum::<usize>()
    }
}

pub(crate) fn strings(values: Vec<String>, normalize: fn(&str) -> String) -> List<Str> {
    values.iter().map(|value| normalize(value).into()).collect()
}

/// Translates Go patterns and joins them into one alternation. No pattern, or
/// one empty pattern, is `None`.
fn pattern(sources: &[String], owner: &str) -> Result<Option<Str>, ConfigError> {
    if sources.iter().all(|source| source.is_empty()) {
        return Ok(None);
    }
    let mut translated = Vec::with_capacity(sources.len());
    for source in sources {
        match translate(source) {
            Ok((source, _)) => translated.push(source),
            Err(kind) => {
                return error(format!("{owner}: a regular expression does not parse: {kind}"));
            }
        }
    }
    Ok(Some(alternation(&translated)))
}

/// Translates a Go pattern and parses the result. The error says what is wrong
/// with the pattern and does not quote it.
pub(crate) fn translate(source: &str) -> Result<(String, Hir), String> {
    let source = syntax::from_go(source);
    match regex_syntax::ParserBuilder::new().utf8(false).build().parse(&source) {
        Ok(hir) if repeats_more_than(&hir, MAX_REPEAT) => {
            Err(format!("a repetition is larger than {MAX_REPEAT}, the limit of Go"))
        }
        Ok(hir) => Ok((source, hir)),
        Err(regex_syntax::Error::Parse(e)) => Err(e.kind().to_string()),
        Err(regex_syntax::Error::Translate(e)) => Err(e.kind().to_string()),
        Err(_) => Err("unknown error".to_owned()),
    }
}

/// The largest repetition of a Go pattern. The numbers of repetitions inside each
/// other are multiplied.
const MAX_REPEAT: u32 = 1000;

fn repeats_more_than(hir: &Hir, limit: u32) -> bool {
    let limit = match hir.kind() {
        HirKind::Repetition(repetition) => {
            let times = repetition.max.unwrap_or(repetition.min);
            if times > limit {
                return true;
            }
            limit / times.max(1)
        }
        _ => limit,
    };
    hir.kind().subs().iter().any(|item| repeats_more_than(item, limit))
}

/// Joins translated patterns into one.
pub(crate) fn alternation(patterns: &[String]) -> Str {
    match patterns {
        [one] => one.clone().into(),
        many => format!("(?:{})", many.join(")|(?:")).into(),
    }
}

/// The largest compiled pattern of the built-in rules and of a configuration in
/// the format of gitleaks, in bytes.
pub(crate) const PATTERN_LIMIT: usize = 64 << 20;

fn capture_groups(pattern: &str) -> usize {
    regex_syntax::ParserBuilder::new()
        .utf8(false)
        .build()
        .parse(pattern)
        .map_or(0, |hir| hir.properties().explicit_captures_len())
}
