//! The rule file, read from TOML into [`Rules`].
//!
//! Unlike the reader of gitleaks configurations, this one notes everything that
//! is wrong with a file, with the line.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use memchr::memchr_iter;
use regex_syntax::hir::Hir;
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::config::{self, Allowlist, Class, Origin, Rule, Rules, Str, Target};

/// The reason why a rule file was not accepted: everything that is wrong with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleFileError {
    issues: Vec<RuleFileIssue>,
}

impl RuleFileError {
    /// The issues in the order of their lines. There is at least one.
    pub fn issues(&self) -> &[RuleFileIssue] {
        &self.issues
    }
}

/// One thing that is wrong with a rule file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleFileIssue {
    /// The line in the file, counted from 1.
    pub line: usize,
    /// What is wrong there. The message quotes the names of fields and rules, but
    /// no other value of the file.
    pub message: String,
}

impl fmt::Display for RuleFileIssue {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl fmt::Display for RuleFileError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let issues: Vec<String> = self.issues.iter().map(ToString::to_string).collect();
        write!(f, "invalid rule file: {}", issues.join("; "))
    }
}

impl std::error::Error for RuleFileError {}

const CLASSES: [(&str, Class); 4] = [
    ("key", Class::Key),
    ("assigned", Class::Assigned),
    ("guess", Class::Guess),
    ("personal", Class::Personal),
];
const CONDITIONS: [(&str, bool); 2] = [("OR", false), ("AND", true)];
const TARGETS: [(&str, Target); 3] =
    [("secret", Target::Secret), ("match", Target::Match), ("line", Target::Line)];

type Value<'t> = Spanned<DeValue<'t>>;

pub(crate) fn read(toml: &str) -> Result<Rules, RuleFileError> {
    let (table, errors) = DeTable::parse_recoverable(toml);
    let mut reader = Reader { toml, issues: Vec::new(), id_lines: HashMap::new() };
    for e in errors {
        reader.report(e.span().map_or(0, |span| span.start), e.message());
    }
    // What the parser could save of broken TOML would lead to wrong messages.
    let rules = if reader.issues.is_empty() { reader.file(table.get_ref()) } else { Vec::new() };
    if reader.issues.is_empty() {
        return Ok(Rules { rules, allowlists: Vec::new() });
    }
    reader.issues.sort_by_key(|issue| issue.line);
    Err(RuleFileError { issues: reader.issues })
}

/// Reads values and notes what is wrong with them. After an issue it goes on, so
/// that it finds the others too.
///
/// `what` is how a message calls the value, such as "`regex`".
struct Reader<'t> {
    toml: &'t str,
    issues: Vec<RuleFileIssue>,
    /// The line of every rule id so far.
    id_lines: HashMap<String, usize>,
}

impl<'t> Reader<'t> {
    fn line(&self, at: usize) -> usize {
        memchr_iter(b'\n', &self.toml.as_bytes()[..at]).count() + 1
    }

    fn report(&mut self, at: usize, message: impl Into<String>) {
        self.issues.push(RuleFileIssue { line: self.line(at), message: message.into() });
    }

    fn file(&mut self, table: &DeTable<'t>) -> Vec<Rule> {
        let mut rules = Vec::new();
        if !table.contains_key("version") {
            self.report(0, "`version = 1` is missing");
        }
        for (key, value) in table {
            let what = &format!("`{}`", key.get_ref());
            match &**key.get_ref() {
                "version" => {
                    if self.integer(what, value).is_some_and(|version| version != 1) {
                        self.report(value.span().start, "`version` has to be 1");
                    }
                }
                "rules" => rules = self.list(what, value, Self::rule),
                _ => self.report(
                    key.span().start,
                    format!("{what} is unknown, a rule file has version and rules"),
                ),
            }
        }
        rules
    }

    fn rule(&mut self, what: &str, value: &Value<'t>) -> Option<Rule> {
        let table = self.table(what, value)?;
        for field in ["id", "regex"] {
            if !table.contains_key(field) {
                self.report(value.span().start, format!("the rule has no `{field}`"));
            }
        }

        let mut rule = Rule {
            id: Str::default(),
            description: Str::default(),
            class: Class::Key,
            origin: Origin::RuleFile,
            regex: None,
            path: None,
            entropy: 0.0,
            secret_group: 0,
            keywords: Cow::default(),
            allowlists: Cow::default(),
            required: Cow::default(),
            skip_report: false,
        };
        let mut groups = None;
        for (key, value) in table {
            let what = &format!("`{}`", key.get_ref());
            let at = value.span().start;
            match &**key.get_ref() {
                "id" => {
                    if let Some(id) = self.string(what, value) {
                        let line = self.line(at);
                        if let Some(first) = self.id_lines.insert(id.clone(), line) {
                            self.report(at, format!("the id `{id}` is also in line {first}"));
                        }
                        rule.id = id.into();
                    }
                }
                "description" => {
                    rule.description = self.string(what, value).unwrap_or_default().into();
                }
                "regex" => {
                    if let Some((pattern, hir)) = self.regex(what, value) {
                        if hir.properties().minimum_len() == Some(0) {
                            self.report(at, "`regex` matches an empty text");
                        }
                        groups = Some(hir.properties().explicit_captures_len());
                        rule.regex = Some(pattern.into());
                    }
                }
                "secretGroup" => {
                    rule.secret_group = self.integer(what, value).unwrap_or_default();
                }
                "keywords" => {
                    let words = self.list(what, value, Self::string);
                    rule.keywords = config::strings(words, |word| word.to_ascii_lowercase());
                }
                "entropy" => rule.entropy = self.number(what, value).unwrap_or_default(),
                "class" => {
                    rule.class = self.one_of(what, value, CLASSES).unwrap_or(rule.class);
                }
                "allowlists" => rule.allowlists = self.list(what, value, Self::allowlist).into(),
                _ => self.report(
                    key.span().start,
                    format!(
                        "{what} is unknown, a rule has id, description, regex, secretGroup, \
                         keywords, entropy, class and allowlists"
                    ),
                ),
            }
        }
        if let Some(groups) = groups.filter(|&groups| rule.secret_group > groups) {
            let at = table["secretGroup"].span().start;
            let expected = format!("at most {groups}, the number of groups in `regex`");
            self.report(at, format!("`secretGroup` has to be {expected}"));
        }
        if rule.description.is_empty() {
            rule.description = rule.id.clone();
        }
        Some(rule)
    }

    fn allowlist(&mut self, what: &str, value: &Value<'t>) -> Option<Allowlist> {
        let table = self.table(what, value)?;
        if !["regexes", "stopwords", "paths"].iter().any(|field| table.contains_key(*field)) {
            self.report(
                value.span().start,
                "the allowlist has no `regexes`, `stopwords` or `paths`",
            );
        }

        let mut allowlist = Allowlist {
            all: false,
            target: Target::Secret,
            paths: None,
            regexes: None,
            stopwords: Cow::default(),
            commits: Cow::default(),
        };
        for (key, value) in table {
            let what = &format!("`{}`", key.get_ref());
            match &**key.get_ref() {
                "description" => _ = self.string(what, value),
                "condition" => {
                    allowlist.all = self.one_of(what, value, CONDITIONS).unwrap_or(allowlist.all);
                }
                "regexTarget" => {
                    allowlist.target =
                        self.one_of(what, value, TARGETS).unwrap_or(allowlist.target);
                }
                "regexes" => allowlist.regexes = Some(self.regexes(what, value)),
                "paths" => allowlist.paths = Some(self.regexes(what, value)),
                "stopwords" => {
                    let words = self.list(what, value, Self::string);
                    allowlist.stopwords = config::strings(words, |word| word.to_lowercase());
                }
                _ => self.report(
                    key.span().start,
                    format!(
                        "{what} is unknown, an allowlist has description, condition, regexTarget, \
                         regexes, stopwords and paths"
                    ),
                ),
            }
        }
        Some(allowlist)
    }

    /// Returns the value, or notes that it is not `expected`.
    fn expect<T>(
        &mut self,
        what: &str,
        value: &Value<'t>,
        read: Option<T>,
        expected: &str,
    ) -> Option<T> {
        if read.is_none() {
            self.report(value.span().start, format!("{what} has to be {expected}"));
        }
        read
    }

    fn table<'v>(&mut self, what: &str, value: &'v Value<'t>) -> Option<&'v DeTable<'t>> {
        self.expect(what, value, value.get_ref().as_table(), "a table")
    }

    fn list<T>(
        &mut self,
        what: &str,
        value: &Value<'t>,
        read: fn(&mut Self, &str, &Value<'t>) -> Option<T>,
    ) -> Vec<T> {
        let items = value.get_ref().as_array().filter(|items| !items.is_empty());
        let items = self.expect(what, value, items, "a list that is not empty");
        let what = format!("an item of {what}");
        items.into_iter().flatten().filter_map(|item| read(self, &what, item)).collect()
    }

    fn string(&mut self, what: &str, value: &Value<'t>) -> Option<String> {
        let text = value.get_ref().as_str().filter(|text| !text.is_empty()).map(str::to_owned);
        self.expect(what, value, text, "a string that is not empty")
    }

    fn one_of<T, const N: usize>(
        &mut self,
        what: &str,
        value: &Value<'t>,
        choices: [(&str, T); N],
    ) -> Option<T> {
        let names = choices.each_ref().map(|(name, _)| *name).join(", ");
        let text = value.get_ref().as_str();
        let choice = choices.into_iter().find(|(name, _)| text == Some(name));
        self.expect(what, value, choice.map(|(_, choice)| choice), &format!("one of {names}"))
    }

    fn integer(&mut self, what: &str, value: &Value<'t>) -> Option<usize> {
        let number = value.get_ref().as_integer();
        let number = number.and_then(|n| usize::from_str_radix(n.as_str(), n.radix()).ok());
        self.expect(what, value, number, "a whole number, 0 or larger")
    }

    fn number(&mut self, what: &str, value: &Value<'t>) -> Option<f64> {
        let number = match value.get_ref() {
            DeValue::Integer(number) => number.as_str().parse().ok(),
            DeValue::Float(number) => number.as_str().parse().ok(),
            _ => None,
        };
        let number = number.filter(|number: &f64| number.is_finite() && *number >= 0.0);
        self.expect(what, value, number, "a number, 0 or larger")
    }

    fn regex(&mut self, what: &str, value: &Value<'t>) -> Option<(String, Hir)> {
        let source = self.string(what, value)?;
        config::translate(&source)
            .map_err(|kind| {
                self.report(value.span().start, format!("{what} does not parse: {kind}"))
            })
            .ok()
    }

    fn regexes(&mut self, what: &str, value: &Value<'t>) -> Str {
        let regexes = self.list(what, value, Self::regex);
        config::alternation(&regexes.into_iter().map(|(pattern, _)| pattern).collect::<Vec<_>>())
    }
}
