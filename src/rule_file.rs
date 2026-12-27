//! The rule file, read from TOML into [`Rules`].
//!
//! Unlike the reader of gitleaks configurations, this one notes everything that
//! is wrong with a file, with the line.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use memchr::memchr_iter;
use regex_syntax::ast::parse::Parser;
use regex_syntax::ast::{Ast, ClassSet, ClassSetItem, RepetitionKind, RepetitionRange};
use regex_syntax::hir::Hir;
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::config::{self, Allowlist, Class, List, Origin, Rule, Rules, Str, Target};
use crate::syntax;

/// The reason why a rule file was not accepted: everything that is wrong with it, up
/// to 100 issues.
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

/// The largest file, in bytes.
const MAX_BYTES: usize = 256 << 10;

/// How many rules and allowlists a file can have together.
const MAX_TABLES: usize = 300;

/// How many issues an error lists.
const MAX_ISSUES: usize = 100;

/// The largest regular expression, in [`parts`]. The time of a search and the
/// memory grow with it. With no shape that was tried does the search for the next
/// match take longer than half a second in 40 KB in WebAssembly. A call can pass its
/// time limit by that much. It can search many times until then.
const MAX_PARTS: usize = 500;

/// The sum of the [`parts`] of all regular expressions in a file. It keeps the
/// memory of a filter near 100 MB.
const MAX_FILE_PARTS: usize = 20_000;

/// How many keywords and stopwords a file can have together. All of them can match
/// at one place of a text.
const MAX_WORDS: usize = 5_000;

type Value<'t> = Spanned<DeValue<'t>>;

pub(crate) fn read(toml: &str) -> Result<Rules, RuleFileError> {
    if toml.len() > MAX_BYTES {
        let message = format!("the file has {} bytes, the limit is {MAX_BYTES}", toml.len());
        return Err(RuleFileError { issues: vec![RuleFileIssue { line: 1, message }] });
    }
    let (table, errors) = DeTable::parse_recoverable(toml);
    let mut reader = Reader {
        newlines: memchr_iter(b'\n', toml.as_bytes()).collect(),
        issues: Vec::new(),
        id_lines: HashMap::new(),
        tables: 0,
        parts: 0,
        words: 0,
    };
    for e in errors {
        reader.report(e.span().map_or(0, |span| span.start), e.message());
    }
    // What the parser could save of broken TOML would lead to wrong messages.
    let rules = if reader.issues.is_empty() { reader.file(table.get_ref()) } else { Vec::new() };
    if reader.issues.is_empty() {
        return Ok(Rules { rules, allowlists: Vec::new() });
    }
    reader.issues.sort_by_key(|issue| issue.line);
    reader.issues.truncate(MAX_ISSUES);
    Err(RuleFileError { issues: reader.issues })
}

/// The size of a regular expression: how many characters, classes and assertions
/// it has when each repetition is written out.
///
/// A Unicode class such as `\pL` compiles to as much as 80 simple ones, and a
/// group that captures costs the search as much as 20.
fn parts(ast: &Ast) -> usize {
    let sum = |items: &[Ast]| items.iter().map(parts).fold(0, usize::saturating_add);
    match ast {
        Ast::Repetition(repetition) => {
            let times = match &repetition.op.kind {
                RepetitionKind::Range(RepetitionRange::Bounded(_, n))
                | RepetitionKind::Range(
                    RepetitionRange::Exactly(n) | RepetitionRange::AtLeast(n),
                ) => *n as usize,
                _ => 1,
            };
            parts(&repetition.ast).saturating_mul(times.max(1))
        }
        Ast::Group(group) => {
            parts(&group.ast).saturating_add(if group.is_capturing() { 20 } else { 0 })
        }
        Ast::Alternation(alternation) => sum(&alternation.asts),
        Ast::Concat(concat) => sum(&concat.asts),
        Ast::ClassUnicode(_) => 80,
        Ast::ClassBracketed(class) => match &class.kind {
            ClassSet::Item(item) => 1 + class_items(item) / 8,
            ClassSet::BinaryOp(_) => 80,
        },
        _ => 1,
    }
}

fn class_items(item: &ClassSetItem) -> usize {
    match item {
        ClassSetItem::Union(union) => union.items.iter().map(class_items).sum(),
        ClassSetItem::Unicode(_) => 8 * 80,
        _ => 1,
    }
}

/// Reads values and notes what is wrong with them. After an issue it goes on, so
/// that it finds the others too.
///
/// `what` is how a message calls the value, such as "`regex`".
struct Reader {
    /// The places of the line breaks.
    newlines: Vec<usize>,
    issues: Vec<RuleFileIssue>,
    /// The line of every rule id so far.
    id_lines: HashMap<String, usize>,
    /// How many rules and allowlists there are so far.
    tables: usize,
    /// The sum of the [`parts`] so far.
    parts: usize,
    /// How many keywords and stopwords there are so far.
    words: usize,
}

impl<'t> Reader {
    fn line(&self, at: usize) -> usize {
        self.newlines.partition_point(|&newline| newline < at) + 1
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
            let what = &quoted(key.get_ref());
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
        self.count_table(value)?;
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
            whole_match: false,
            keywords: Cow::default(),
            allowlists: Cow::default(),
            required: Cow::default(),
            skip_report: false,
        };
        let mut groups = None;
        for (key, value) in table {
            let what = &quoted(key.get_ref());
            let at = value.span().start;
            match &**key.get_ref() {
                "id" => {
                    if let Some(id) = self.name(what, value) {
                        let line = self.line(at);
                        if let Some(first) = self.id_lines.insert(id.clone(), line) {
                            self.report(at, format!("the id `{id}` is also in line {first}"));
                        }
                        rule.id = id.into();
                    }
                }
                "description" => {
                    rule.description = self.name(what, value).unwrap_or_default().into();
                }
                "regex" => {
                    if let Some((pattern, hir)) = self.regex(what, value) {
                        groups = Some(hir.properties().explicit_captures_len());
                        rule.regex = Some(pattern.into());
                    }
                }
                "secretGroup" => {
                    rule.secret_group = self.integer(what, value).unwrap_or_default();
                }
                "keywords" => {
                    rule.keywords = self.words(what, value, |word| word.to_ascii_lowercase());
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

    /// Counts a rule or an allowlist. Those above the limit are not read.
    fn count_table(&mut self, value: &Value<'t>) -> Option<()> {
        self.tables += 1;
        if self.tables == MAX_TABLES + 1 {
            let message = format!("the file has more than {MAX_TABLES} rules and allowlists");
            self.report(value.span().start, message);
        }
        (self.tables <= MAX_TABLES).then_some(())
    }

    fn allowlist(&mut self, what: &str, value: &Value<'t>) -> Option<Allowlist> {
        let table = self.table(what, value)?;
        self.count_table(value)?;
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
            let what = &quoted(key.get_ref());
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
                    allowlist.stopwords = self.words(what, value, |word| word.to_lowercase());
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

    /// Reads a list of words. One that comes again counts once.
    fn words(&mut self, what: &str, value: &Value<'t>, normalize: fn(&str) -> String) -> List<Str> {
        let words = self.list(what, value, Self::string);
        let mut words: Vec<String> = words.iter().map(|word| normalize(word)).collect();
        words.sort_unstable();
        words.dedup();
        let before = self.words;
        self.words += words.len();
        if before <= MAX_WORDS && self.words > MAX_WORDS {
            let message = format!("the file has more than {MAX_WORDS} keywords and stopwords");
            self.report(value.span().start, message);
        }
        words.into_iter().map(Str::from).collect()
    }

    /// Reads a string that a program shows, for example in place of a value.
    fn name(&mut self, what: &str, value: &Value<'t>) -> Option<String> {
        let text = value.get_ref().as_str();
        let text = text.filter(|text| !text.chars().all(is_blank) && !text.contains(is_control));
        let expected = "one line of visible text without control characters";
        self.expect(what, value, text.map(str::to_owned), expected)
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
        let at = value.span().start;
        let before = self.parts;
        self.parts += self.measure(what, at, &syntax::from_go(&source))?;
        if self.parts > MAX_FILE_PARTS {
            if before <= MAX_FILE_PARTS {
                let message = "the regular expressions of the file are too large together";
                self.report(at, format!("{message}, the limit is {MAX_FILE_PARTS} parts"));
            }
            return None;
        }
        match config::translate(&source) {
            Ok((_, hir)) if hir.properties().minimum_len() == Some(0) => {
                self.report(at, format!("{what} matches an empty text"));
                None
            }
            Ok(regex) => Some(regex),
            Err(kind) => {
                self.report(at, format!("{what} does not parse: {kind}"));
                None
            }
        }
    }

    /// Returns the [`parts`] of a translated pattern, or notes that it does not
    /// parse or is too large. This comes before [`config::translate`], which can
    /// take long for a large one.
    fn measure(&mut self, what: &str, at: usize, pattern: &str) -> Option<usize> {
        let parts = match Parser::new().parse(pattern) {
            Ok(ast) => parts(&ast),
            Err(e) => {
                self.report(at, format!("{what} does not parse: {}", e.kind()));
                return None;
            }
        };
        if parts > MAX_PARTS {
            let message = format!("{what} is too large");
            self.report(
                at,
                format!("{message}, it has {parts} parts and the limit is {MAX_PARTS}"),
            );
            return None;
        }
        Some(parts)
    }

    /// Reads a list of regular expressions, one of which has to match, as one.
    fn regexes(&mut self, what: &str, value: &Value<'t>) -> Str {
        let regexes = self.list(what, value, Self::regex);
        let patterns: Vec<String> = regexes.into_iter().map(|(pattern, _)| pattern).collect();
        let joined = config::alternation(&patterns);
        if patterns.len() > 1 {
            // Two of them can have a group of the same name, for example.
            self.measure(&format!("{what} as one"), value.span().start, &joined);
        }
        joined
    }
}

/// Whether a character breaks a line, controls a terminal or turns the direction of
/// the text.
fn is_control(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}')
        || matches!(c, '\u{2066}'..='\u{2069}')
}

/// Whether a character shows nothing: white space, and what Unicode calls
/// `Default_Ignorable_Code_Point`. Among visible ones they can have a meaning, as in
/// an emoji.
fn is_blank(c: char) -> bool {
    c.is_whitespace()
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}')
        || matches!(c, '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}')
        || matches!(c, '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}')
        || matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}')
        || matches!(c, '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}')
        || matches!(c, '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// How a message calls a field. The name can have any character.
fn quoted(field: &str) -> String {
    format!("`{}`", field.escape_debug())
}
