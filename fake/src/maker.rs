//! Writes a text that a rule finds, by walking through its pattern.

use std::collections::HashMap;
use std::ops::Range;

use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::hir::{Class, Hir, HirKind};
use serde::Deserialize;

use crate::config::{self, Allowlist, List, Rule, Str, Target};

/// How many times more often than necessary a part of a value can repeat.
const MAX_EXTRA_REPETITIONS: u32 = 24;

/// How many drafts can fail before the maker gives up.
const MAX_DRAFTS: usize = 10_000;

/// Stands for the value in the text of a shape.
const PLACE: &str = "{{ value }}";

/// An entry of `shapes.toml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shape {
    #[serde(default = "value_alone")]
    text: String,
    value: String,
    #[serde(default)]
    entropy: f64,
}

fn value_alone() -> String {
    PLACE.to_owned()
}

/// What makes the fakes for one name.
pub struct Maker {
    before: String,
    /// `None` for a rule that judges the path alone.
    pattern: Option<Hir>,
    after: String,
    path: Option<Hir>,
    judge: Judge,
}

pub struct Made {
    pub text: String,
    pub value: Range<usize>,
    pub path: Option<String>,
}

impl Maker {
    /// Follows the pattern of the shape or, without one, of the rule.
    pub fn new(shape: Option<&Shape>, rule: Option<&Rule>, for_every_rule: &[Allowlist]) -> Maker {
        let (before, after) = shape.map_or(("", ""), |shape| {
            shape.text.split_once(PLACE).expect("the text of a shape has a place for the value")
        });
        let pattern = match shape {
            Some(shape) => Some(&*shape.value),
            None => rule.and_then(|rule| rule.regex.as_deref()),
        };
        Maker {
            before: before.to_owned(),
            pattern: pattern.map(parse),
            after: after.to_owned(),
            path: rule.and_then(|rule| rule.path.as_deref()).map(parse),
            judge: match rule {
                Some(rule) => Judge::of_rule(rule, for_every_rule),
                None => {
                    Judge { entropy: shape.map_or(0.0, |shape| shape.entropy), ..Judge::default() }
                }
            },
        }
    }

    /// Returns `None` when the rule finds none of many drafts.
    pub fn make(&self, random: &mut Random) -> Option<Made> {
        (0..MAX_DRAFTS).find_map(|_| {
            let path = self.path.as_ref().map(|path| Draft::write(path, random, false).text);
            let Some(pattern) = &self.pattern else {
                return Some(Made { text: String::new(), value: 0..0, path });
            };
            let whole = self.judge.whole_match;
            let Draft { text, mut groups, .. } = Draft::write(pattern, random, whole);
            let group = match self.judge.secret_group {
                _ if whole => None,
                n if n > 0 && n <= groups.len() => groups.swap_remove(n - 1),
                _ => groups.into_iter().flatten().find(|group| !group.is_empty()),
            };
            let Range { start, end } = group.unwrap_or(0..text.len());
            let value = self.before.len() + start..self.before.len() + end;
            let text = format!("{}{text}{}", self.before, self.after);
            self.judge.accepts(&text, &value).then_some(Made { text, value, path })
        })
    }
}

/// Decides whether a rule finds the value of a draft. The pattern alone does not
/// tell: the value can be too regular, or be on an allowlist.
#[derive(Default)]
struct Judge {
    /// `None` for a shape without a rule.
    regex: Option<Regex>,
    secret_group: usize,
    whole_match: bool,
    entropy: f64,
    /// Words in lowercase, one of which has to be in the text.
    keywords: List<Str>,
    allowlists: Vec<(Allowlist, Option<Regex>)>,
}

impl Judge {
    fn of_rule(rule: &Rule, for_every_rule: &[Allowlist]) -> Judge {
        let compile = |source: &str| {
            let mut regex = RegexBuilder::new(source);
            regex.size_limit(config::PATTERN_LIMIT).build().expect("build.rs compiled it too")
        };
        Judge {
            regex: rule.regex.as_deref().map(compile),
            secret_group: rule.secret_group,
            whole_match: rule.whole_match,
            entropy: rule.entropy,
            keywords: rule.keywords.clone(),
            allowlists: for_every_rule
                .iter()
                .chain(rule.allowlists.iter())
                // A fake has no commit, and its path is not one that a list names.
                .filter(|list| !list.all || (list.paths.is_none() && list.commits.is_empty()))
                .map(|list| (list.clone(), list.regexes.as_deref().map(compile)))
                .collect(),
        }
    }

    fn accepts(&self, text: &str, value: &Range<usize>) -> bool {
        let lowercase = text.to_lowercase();
        if !self.keywords.is_empty()
            && !self.keywords.iter().any(|word| lowercase.contains(&**word))
        {
            return false;
        }
        let mut matched = 0..text.len();
        // What entropy and allowlists judge.
        let mut judged = value.clone();
        if let Some(regex) = &self.regex {
            let Some(groups) = regex.captures(text.as_bytes()) else { return false };
            let group = match self.secret_group {
                0 => groups.iter().skip(1).flatten().find(|group| !group.is_empty()),
                n => groups.get(n),
            };
            matched = groups.get_match().range();
            judged = group.map_or(matched.clone(), |group| group.range());
            if *value != if self.whole_match { matched.clone() } else { judged.clone() } {
                return false;
            }
        }
        let lowercase = &lowercase[judged.clone()];
        let value = &text[judged];
        let excluded = self.allowlists.iter().any(|(list, regex)| {
            let target = match list.target {
                Target::Secret => value,
                Target::Match => &text[matched.clone()],
                // Few texts have more than one line.
                Target::Line => text,
            };
            let by_regex = regex.as_ref().map(|regex| regex.is_match(target.as_bytes()));
            let by_word = (!list.stopwords.is_empty())
                .then(|| list.stopwords.iter().any(|word| lowercase.contains(&**word)));
            let mut checks = [by_regex, by_word].into_iter().flatten();
            if list.all { checks.all(|agrees| agrees) } else { checks.any(|agrees| agrees) }
        });
        // The margin is for rounding, which can differ between machines.
        !excluded && (self.entropy == 0.0 || entropy(value) > self.entropy + 1e-6)
    }
}

/// The Shannon entropy in bits per character.
fn entropy(value: &str) -> f64 {
    let mut counts: HashMap<char, f64> = HashMap::new();
    for c in value.chars() {
        *counts.entry(c).or_default() += 1.0;
    }
    let total = value.len() as f64;
    counts.values().map(|count| -count / total * (count / total).log2()).sum()
}

/// Reads a pattern without its `i` flag, so that letters are written in the case
/// that the pattern shows.
fn parse(pattern: &str) -> Hir {
    let pattern = pattern.replace("(?i)", "").replace("(?i:", "(?:").replace("(?im)", "(?m)");
    regex_syntax::ParserBuilder::new()
        .utf8(false)
        .build()
        .parse(&pattern)
        .expect("the pattern parses with the flag too")
}

struct Draft<'r> {
    random: &'r mut Random,
    text: String,
    /// The place of each group that was written.
    groups: Vec<Option<Range<usize>>>,
}

impl Draft<'_> {
    /// The value is what stands in a group, or all of it when `whole` is set or
    /// there is no group.
    fn write<'r>(pattern: &Hir, random: &'r mut Random, whole: bool) -> Draft<'r> {
        let count = pattern.properties().explicit_captures_len();
        let mut draft = Draft { random, text: String::new(), groups: vec![None; count] };
        draft.push(pattern, whole || count == 0);
        draft
    }

    /// Writes a value at random. The text around it is the same each time, and no
    /// longer than the pattern needs.
    fn push(&mut self, pattern: &Hir, in_value: bool) {
        match pattern.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(literal) => {
                self.text += std::str::from_utf8(&literal.0).expect("the pattern is UTF-8");
            }
            HirKind::Class(class) => {
                let chars = visible(class);
                let c = chars[self.choose(chars.len(), in_value)];
                self.text.push(c);
            }
            HirKind::Repetition(repetition) => {
                let min = repetition.min;
                let max = repetition.max.unwrap_or(u32::MAX).min(min + MAX_EXTRA_REPETITIONS);
                let more = self.choose((max - min + 1) as usize, in_value);
                for _ in 0..min as usize + more {
                    self.push(&repetition.sub, in_value);
                }
            }
            HirKind::Capture(group) => {
                let start = self.text.len();
                self.push(&group.sub, true);
                self.groups[group.index as usize - 1] = Some(start..self.text.len());
            }
            HirKind::Concat(parts) => parts.iter().for_each(|part| self.push(part, in_value)),
            HirKind::Alternation(options) => {
                // `(?:["\s]|$)` asks for the end of the value. The end of the text will do.
                let is_empty = |option: &Hir| option.properties().maximum_len() == Some(0);
                if !options.iter().any(is_empty) {
                    let chosen = self.choose(options.len(), in_value);
                    self.push(&options[chosen], in_value);
                }
            }
        }
    }

    /// Returns a number below `limit`, which is 0 for the text around a value.
    fn choose(&mut self, limit: usize, in_value: bool) -> usize {
        if in_value { self.random.below(limit) } else { 0 }
    }
}

/// The characters of a class that a key can have. A class that also has letters
/// of other scripts means "anything but" and stands for a letter or a digit.
fn visible(class: &Class) -> Vec<char> {
    let Class::Unicode(class) = class else { unreachable!("no rule has a class of bytes") };
    let has = |c: &char| class.iter().any(|range| (range.start()..=range.end()).contains(c));
    let anything_but = has(&'\u{ac00}');
    let chars: Vec<char> =
        ('!'..='~').filter(|c| has(c) && (!anything_but || c.is_ascii_alphanumeric())).collect();
    if chars.is_empty() { [' ', '\n'].into_iter().filter(has).collect() } else { chars }
}

/// SplitMix64. It gives the same numbers on every machine.
pub struct Random(u64);

impl Random {
    /// The numbers for a name differ from those for another one with the same seed.
    pub fn new(name: &str, seed: u32) -> Random {
        let mix = |state: u64, byte: u8| (state ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        Random(name.bytes().fold(u64::from(seed), mix))
    }

    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % limit as u64) as usize
    }
}
