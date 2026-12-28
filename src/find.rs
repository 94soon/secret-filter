use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;
use std::time::Duration;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use memchr::{memchr, memchr_iter, memmem, memrchr};

use crate::Filter;
use crate::clock::{self, Deadline};
use crate::config::{Class, Origin, Str, Target};
use crate::decode::{self, Segments};
use crate::filter::{Allowlist, Rule, exclude};

/// The largest input of [`Filter::find`], in bytes.
pub const MAX_INPUT_BYTES: usize = 32 << 20;

/// The number of findings after which [`Filter::find`] gives up.
pub const MAX_FINDINGS: usize = 100_000;

/// How long the ids and descriptions of all findings can be together, in bytes. Each
/// finding has its own copy.
const MAX_NAME_BYTES: usize = 32 << 20;

/// How many bytes of values one automaton searches for. It needs about 50 times as much
/// memory.
const MAX_AUTOMATON_BYTES: usize = 1 << 20;

/// How often a text is decoded and searched again.
const DECODE_PASSES: usize = 5;

const ALLOW_COMMENT: &[u8] = b"gitleaks:allow";

/// What [`Filter::find`] knows about the input besides its bytes.
#[derive(Clone, Copy)]
pub struct FindOptions<'a> {
    /// Where the text comes from, with `/` between folders. Some rules and
    /// allowlists apply to certain files only.
    ///
    /// As in gitleaks, an allowlist can exclude a path as a whole. No rule
    /// searches the text then, only [`literals`](Self::literals) are found. Leave
    /// the path out when its author is not trusted.
    pub path: Option<&'a str>,
    /// Values that are known to be secret, such as a token the caller holds.
    ///
    /// Every place where the input holds one of them exactly as given is found.
    /// The decoded forms of the input are searched too. No path, allowlist or
    /// comment hides a literal.
    pub literals: &'a [&'a str],
    /// Whether a `gitleaks:allow` comment on a line hides what rules find
    /// there. Leave this off for text whose author is not trusted.
    pub honor_allow_comments: bool,
    /// How long the search may take. The clock is read often, also while one rule
    /// searches, so a call ends within about 0.4 seconds after this limit. Rules that
    /// need much of it show in [`Filter::time_rules`].
    pub time_limit: Duration,
}

impl Default for FindOptions<'_> {
    /// No path, no literals, no allow comments and a limit of 10 seconds.
    fn default() -> Self {
        FindOptions {
            path: None,
            literals: &[],
            honor_allow_comments: false,
            time_limit: Duration::from_secs(10),
        }
    }
}

/// Shows how many literals there are, but not the literals.
impl fmt::Debug for FindOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("FindOptions")
            .field("path", &self.path)
            .field("literals", &format_args!("{} values", self.literals.len()))
            .field("honor_allow_comments", &self.honor_allow_comments)
            .field("time_limit", &self.time_limit)
            .finish()
    }
}

/// One secret, described by its place. The value itself is not included, so a
/// `Found` is safe to log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The id of the rule, or `literal` for one of
    /// [`FindOptions::literals`].
    pub rule: Str,
    /// What the rule looks for, in words.
    pub name: Str,
    /// How sure the rule is.
    pub class: Class,
    /// Where the rule comes from. Rules of several origins can find one value, so
    /// look at all results of [`Filter::find`] to decide by origin.
    /// [`Filter::mask`] hands over only the most certain of those that overlap.
    pub origin: Origin,
    /// The first byte of the secret. For a value found by decoding, the first
    /// byte of the whole encoded value, or of its first character when those are
    /// percent-encoded one by one. Neither `start` nor `end` is inside a UTF-8
    /// character.
    pub start: usize,
    /// The byte after the secret. It equals `start` when the rule judged only
    /// [`FindOptions::path`], and when it matched nothing but line breaks.
    pub end: usize,
    /// The line of `start`, counted from 1.
    pub line: usize,
}

/// The reason why a text could not be checked.
///
/// The text may hold secrets. Do not treat an error like an empty result.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FindError {
    /// The input is larger than [`MAX_INPUT_BYTES`].
    InputTooLarge,
    /// The search did not finish within [`FindOptions::time_limit`].
    TimeLimit,
    /// There are more than [`MAX_FINDINGS`] findings, or their ids and descriptions
    /// need more than 32 MiB together.
    TooManyFindings,
    /// One of [`FindOptions::literals`] is empty.
    EmptyLiteral,
    /// The regular expression of this rule is too large to compile.
    RuleTooLarge(Str),
}

impl fmt::Display for FindError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            FindError::InputTooLarge => {
                write!(f, "the input is larger than {MAX_INPUT_BYTES} bytes")
            }
            FindError::TimeLimit => f.write_str("the search did not finish in time"),
            FindError::TooManyFindings => write!(
                f,
                "there are more than {MAX_FINDINGS} findings, or their names are too long together"
            ),
            FindError::EmptyLiteral => f.write_str("a literal is empty"),
            FindError::RuleTooLarge(rule) => {
                write!(f, "the regular expression of rule {rule} is too large")
            }
        }
    }
}

impl std::error::Error for FindError {}

/// How long a text took with one rule. See [`Filter::time_rules`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleTime {
    /// The id of the rule.
    pub rule: Str,
    /// The time of the search, also when it failed.
    pub time: Duration,
    /// Why the search did not finish, or `None` when it did.
    pub error: Option<FindError>,
}

/// The rule of a [`Hit`]; `None` stands for a literal.
type RuleIndex = Option<usize>;

struct Hit {
    rule: RuleIndex,
    /// The place of the secret in the input.
    range: Range<usize>,
    /// The start of the whole match in the input.
    match_start: usize,
    /// How many decoding passes the text of the rule has behind it.
    pass: usize,
    /// The place of the secret in that text.
    value: Range<usize>,
}

struct Search<'a> {
    filter: &'a Filter,
    input: &'a [u8],
    options: &'a FindOptions<'a>,
    /// The only rule to search with, whatever its words are.
    only: Option<usize>,
    deadline: Deadline,
    literals: Option<AhoCorasick>,
    /// The segments of every decoding pass so far.
    passes: Vec<Segments>,
    /// The text after each of these passes.
    decoded: Vec<Vec<u8>>,
    /// The places of the line breaks in the input.
    newlines: OnceCell<Vec<usize>>,
}

impl Filter {
    /// Finds the secrets in `input`, in the order of their place.
    ///
    /// Results can overlap: two rules may recognize the same value.
    /// [`Filter::mask`] merges them.
    ///
    /// The input does not have to be UTF-8. To mask bytes, turn them into a
    /// string first, for example with [`String::from_utf8_lossy`], and pass that
    /// same string to `find` and to `mask`. The places in the bytes and in the
    /// string can differ.
    ///
    /// # Errors
    ///
    /// An error means that the input was not fully checked. It never means that
    /// there is nothing to find.
    pub fn find(
        &self,
        input: impl AsRef<[u8]>,
        options: &FindOptions,
    ) -> Result<Vec<Found>, FindError> {
        self.search(input.as_ref(), options, None)
    }

    /// Measures how long [`Filter::find`] takes with each rule alone.
    ///
    /// Use it to check a rule file before you accept it, and to name the rule that
    /// is too slow or finds too much. The result has the order of the file.
    ///
    /// The time depends on the text. Pass one that is as long as those you will
    /// search and has many places where a match could begin, such as many of the
    /// letters that the rules look for. [`Filter::find`] can take the sum of the
    /// times.
    ///
    /// Each rule searches the text even if none of its keywords occurs there, so
    /// that its cost shows. It gets the whole [`FindOptions::time_limit`] for
    /// itself. [`FindOptions::literals`] are not searched.
    /// The search for the keywords is not measured.
    ///
    /// The first call on a filter includes the time to prepare the rules.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use secret_filter::{Filter, FindOptions};
    ///
    /// let filter = Filter::from_rule_file(
    ///     r"
    ///     version = 1
    ///     rules = [
    ///       { id = 'customer-number', regex = '\bCUST-[0-9]{6}\b' },
    ///       { id = 'any-letter', regex = '[a-zA-Z]' },
    ///     ]
    ///     ",
    /// )?;
    /// let text = "Orders of CUST-123456 and CUST-12345. ".repeat(6000);
    /// let times = filter.time_rules(&text, &FindOptions::default());
    /// let refused: Vec<_> = times
    ///     .iter()
    ///     .filter(|item| item.error.is_some() || item.time > Duration::from_secs(1))
    ///     .map(|item| &*item.rule)
    ///     .collect();
    /// assert_eq!(refused, ["any-letter"]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn time_rules(&self, input: impl AsRef<[u8]>, options: &FindOptions) -> Vec<RuleTime> {
        let options = FindOptions { literals: &[], ..*options };
        let reported = self.rules.iter().enumerate().filter(|(_, rule)| !rule.skip_report);
        reported
            .map(|(index, rule)| {
                let start = clock::now();
                let result = self.search(input.as_ref(), &options, Some(index));
                let time = clock::now().saturating_sub(start);
                RuleTime { rule: rule.id.clone(), time, error: result.err() }
            })
            .collect()
    }

    /// Searches with the rules whose words occur in the input, or with `only` one.
    fn search(
        &self,
        input: &[u8],
        options: &FindOptions,
        only: Option<usize>,
    ) -> Result<Vec<Found>, FindError> {
        if input.len() > MAX_INPUT_BYTES {
            return Err(FindError::InputTooLarge);
        }
        if options.literals.contains(&"") {
            return Err(FindError::EmptyLiteral);
        }
        let deadline = Deadline::after(options.time_limit);
        let literals = (!options.literals.is_empty())
            .then(|| {
                // By default it can be a DFA, which takes quadratic time to build
                // for a long literal that repeats itself.
                AhoCorasick::builder()
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .build(options.literals)
                    .map_err(|_| FindError::RuleTooLarge("literal".into()))
            })
            .transpose()?;
        let mut search = Search {
            filter: self,
            input,
            options,
            only,
            deadline,
            literals,
            passes: Vec::new(),
            decoded: Vec::new(),
            newlines: OnceCell::new(),
        };
        let hits = search.run()?;
        search.report(hits)
    }
}

impl Search<'_> {
    fn run(&mut self) -> Result<Vec<Hit>, FindError> {
        let use_rules = !self.path_allowed(&self.filter.allowlists, "allowlists")?;
        let mut hits = Vec::new();
        self.pass(self.input, use_rules, &mut hits)?;
        let mut current = decode::decode(self.input);
        while let Some((text, segments)) = current {
            self.passes.push(segments);
            self.pass(&text, use_rules, &mut hits)?;
            let is_last = self.passes.len() == DECODE_PASSES;
            current = if is_last { None } else { decode::decode(&text) };
            self.decoded.push(text);
        }
        Ok(hits)
    }

    /// The secret as the rule saw it, after decoding.
    fn secret(&self, hit: &Hit) -> &[u8] {
        let text = hit.pass.checked_sub(1).map_or(self.input, |i| &self.decoded[i]);
        &text[hit.value.clone()]
    }

    /// Searches the input, or what a decoding pass made of it.
    fn pass(&self, text: &[u8], use_rules: bool, hits: &mut Vec<Hit>) -> Result<(), FindError> {
        self.deadline.check()?;
        if let Some(literals) = &self.literals {
            for found in literals.find_overlapping_iter(text) {
                if self.is_new(&found.range()) {
                    let range = self.in_input(found.range());
                    let match_start = range.start;
                    let (pass, value) = (self.passes.len(), found.range());
                    self.push(hits, Hit { rule: None, range, match_start, pass, value })?;
                }
            }
        }
        if use_rules {
            let candidates = match self.only {
                Some(index) => vec![index],
                None => self.filter.candidates(text, &self.deadline)?,
            };
            for index in candidates {
                if !self.filter.rules[index].skip_report {
                    self.rule(index, text, hits)?;
                }
            }
        }
        Ok(())
    }

    fn push(&self, hits: &mut Vec<Hit>, hit: Hit) -> Result<(), FindError> {
        if hits.len() == MAX_FINDINGS {
            return Err(FindError::TooManyFindings);
        }
        hits.push(hit);
        Ok(())
    }

    /// Whether a match in the current text was not already there before the last
    /// decoding pass.
    fn is_new(&self, range: &Range<usize>) -> bool {
        self.passes.last().is_none_or(|segments| segments.touches(range))
    }

    /// Maps a range of the current text to the input.
    fn in_input(&self, range: Range<usize>) -> Range<usize> {
        self.passes.iter().rev().fold(range, |range, segments| segments.before(range))
    }

    /// Applies one rule and, when it needs others nearby, those too.
    fn rule(&self, index: usize, text: &[u8], hits: &mut Vec<Hit>) -> Result<(), FindError> {
        let rule = &self.filter.rules[index];
        let mut found = self.matches(index, text)?;
        for required in &rule.required {
            if found.is_empty() {
                break;
            }
            let others: Vec<_> = self
                .matches(required.rule, text)?
                .iter()
                .map(|other| self.position(other.match_start))
                .collect();
            let near = |limit: Option<usize>, a: usize, b: usize| {
                limit.is_none_or(|limit| a.abs_diff(b) <= limit)
            };
            let mut kept = Vec::new();
            for hit in found {
                let at = self.position(hit.match_start);
                // Reading the clock costs more than comparing two places.
                for others in others.chunks(1000) {
                    self.deadline.check()?;
                    if others.iter().any(|other| {
                        near(required.within_lines, at.0, other.0)
                            && near(required.within_columns, at.1, other.1)
                    }) {
                        kept.push(hit);
                        break;
                    }
                }
            }
            found = kept;
        }
        for hit in found {
            self.push(hits, hit)?;
        }
        Ok(())
    }

    fn matches(&self, index: usize, text: &[u8]) -> Result<Vec<Hit>, FindError> {
        self.deadline.check()?;
        let rule = &self.filter.rules[index];
        let mut hits = Vec::new();
        if self.path_allowed(&rule.allowlists, &rule.id)? {
            return Ok(hits);
        }
        if let Some(pattern) = &rule.path {
            let path = self.options.path.unwrap_or_default();
            if !pattern.get(&rule.id)?.is_match(path.as_bytes(), &self.deadline)? {
                return Ok(hits);
            }
        }
        let Some(pattern) = &rule.regex else {
            // The rule judges the path alone, which decoding does not change.
            if self.passes.is_empty() {
                hits.push(Hit {
                    rule: Some(index),
                    range: 0..0,
                    match_start: 0,
                    pass: 0,
                    value: 0..0,
                });
            }
            return Ok(hits);
        };
        let regex = pattern.get(&rule.id)?;
        let mut matches = regex.matches(text);
        let (mut line, mut input_line) = (LastLine::default(), LastLine::default());
        while let Some(found) = matches.next(&self.deadline)? {
            // Go sees characters, so that gitleaks has no empty match inside of one.
            if found.is_empty() && character_around(text, found.start).is_some() {
                continue;
            }
            if !self.is_new(&found) {
                continue;
            }
            let matched = trim_newlines(text, found);
            let in_input = self.in_input(matched.clone());
            if self.options.honor_allow_comments
                && input_line.ask(self.input, &in_input, 0, |line| {
                    Ok(memmem::find(line, ALLOW_COMMENT).is_some())
                })?
            {
                continue;
            }
            // gitleaks reads the groups from the match alone, without the text
            // around it. Patterns in its rule file rely on that.
            let mut secret = matched.clone();
            if regex.has_groups() {
                let whole = &text[matched.clone()];
                if let Some(group) = regex.group(whole, rule.secret_group, &self.deadline)? {
                    secret = matched.start + group.start..matched.start + group.end;
                }
            }
            let value = &text[secret.clone()];
            if rule.entropy != 0.0 && entropy(value, &self.deadline)? <= rule.entropy {
                continue;
            }
            if self.allowed(rule, text, &matched, value, &mut line)? {
                continue;
            }
            let hit = Hit {
                rule: Some(index),
                pass: self.passes.len(),
                value: secret.clone(),
                range: self.in_input(whole_characters(
                    text,
                    if rule.whole_match { unescaped(text, matched) } else { secret },
                )),
                match_start: in_input.start,
            };
            self.push(&mut hits, hit)?;
        }
        Ok(hits)
    }

    /// Whether an allowlist excludes the path as a whole.
    fn path_allowed(&self, lists: &[Allowlist], owner: &str) -> Result<bool, FindError> {
        self.options.path.map_or(Ok(false), |path| exclude(lists, path, owner, &self.deadline))
    }

    fn path_matches(&self, list: &Allowlist, owner: &str) -> Result<bool, FindError> {
        self.options.path.map_or(Ok(false), |path| list.has_path(path, owner, &self.deadline))
    }

    /// Whether an allowlist excludes one match of `rule`.
    fn allowed(
        &self,
        rule: &Rule,
        text: &[u8],
        matched: &Range<usize>,
        secret: &[u8],
        line: &mut LastLine,
    ) -> Result<bool, FindError> {
        let general = self.filter.allowlists.iter().map(|list| (list, "allowlists"));
        let lists = general.chain(rule.allowlists.iter().map(|list| (list, &*rule.id)));
        for (i, (list, owner)) in lists.enumerate() {
            self.deadline.check()?;
            let mut regex = || -> Result<bool, FindError> {
                let Some(pattern) = &list.regexes else { return Ok(false) };
                let is_match = |target: &[u8]| pattern.get(owner)?.is_match(target, &self.deadline);
                match list.target {
                    Target::Secret => is_match(secret),
                    Target::Match => is_match(&text[matched.clone()]),
                    Target::Line => line.ask(text, matched, i, is_match),
                }
            };
            let stopword = || list.stopwords.as_ref().is_some_and(|words| words.is_match(secret));
            let allowed = if list.all {
                // The commit is not known here, so a list that asks for one
                // never agrees.
                !list.has_commits
                    && (list.paths.is_none() || self.path_matches(list, owner)?)
                    && (list.stopwords.is_none() || stopword())
                    && (list.regexes.is_none() || regex()?)
            } else {
                stopword() || regex()?
            };
            if allowed {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The line, counted from 0, and the column of a byte of the input.
    fn position(&self, at: usize) -> (usize, usize) {
        let newlines =
            self.newlines.get_or_init(|| memchr_iter(b'\n', self.input).collect::<Vec<_>>());
        let line = newlines.partition_point(|&newline| newline < at);
        (line, at - line.checked_sub(1).map_or(0, |i| newlines[i] + 1))
    }

    fn report(&self, mut hits: Vec<Hit>) -> Result<Vec<Found>, FindError> {
        let line = |at: usize| self.position(at).0;

        self.drop_generic(&mut hits, line)?;
        hits.sort_by_key(|hit| (hit.range.start, hit.range.end, hit.rule));
        hits.dedup_by(|a, b| a.rule == b.rule && a.range == b.range);
        let names = hits.iter().filter_map(|hit| {
            let rule = &self.filter.rules[hit.rule?];
            Some(rule.id.len() + rule.description.len())
        });
        if names.sum::<usize>() > MAX_NAME_BYTES {
            return Err(FindError::TooManyFindings);
        }
        Ok(hits
            .into_iter()
            .map(|hit| {
                let (rule, name, class, origin) = match hit.rule {
                    None => (
                        "literal".into(),
                        "A value the caller asked for".into(),
                        Class::Key,
                        Origin::Literal,
                    ),
                    Some(index) => {
                        let rule = &self.filter.rules[index];
                        (rule.id.clone(), rule.description.clone(), rule.class, rule.origin)
                    }
                };
                let Range { start, end } = hit.range;
                Found { rule, name, class, origin, start, end, line: line(start) + 1 }
            })
            .collect())
    }

    /// Drops what a generic rule found when a specific rule found the same value
    /// on the same line. A rule of this crate drops only what its own generic
    /// rules found, so that the origins of a value stay complete. In a rule file
    /// the id of a rule has no such meaning.
    fn drop_generic(
        &self,
        hits: &mut Vec<Hit>,
        line: impl Fn(usize) -> usize,
    ) -> Result<(), FindError> {
        let rule = |hit: &Hit| hit.rule.map(|index| &self.filter.rules[index]);
        let is_generic = |rule: &Rule| {
            rule.origin != Origin::RuleFile && rule.id.to_lowercase().contains("generic")
        };
        if !hits.iter().filter_map(rule).any(is_generic) {
            return Ok(());
        }
        let is_own = |rule: &Rule| rule.origin == Origin::SecretFilter;
        let mut specific = Vec::new();
        // The length of the longest specific value on each line.
        let mut longest: HashMap<usize, usize> = HashMap::new();
        for hit in hits.iter() {
            let Some(rule) = rule(hit) else { continue };
            if !is_generic(rule) && rule.class != Class::Assigned {
                let (line, value) = (line(hit.match_start), self.secret(hit));
                specific.push((line, is_own(rule), value));
                let longest = longest.entry(line).or_default();
                *longest = value.len().max(*longest);
            }
        }
        let mut numbers: HashMap<&[u8], usize> = HashMap::new();
        let mut generic = Vec::new();
        for hit in hits.iter().filter(|hit| rule(hit).is_some_and(is_generic)) {
            let value = self.secret(hit);
            if longest.get(&line(hit.match_start)).is_some_and(|&len| value.len() <= len) {
                numbers.entry(value).or_insert_with(|| {
                    generic.push(value);
                    generic.len() - 1
                });
            }
        }
        // The line and the origin of a specific value, and a generic value in it. All
        // generic values are searched for at once: a line can have thousands of both.
        let mut covered = HashSet::new();
        let mut first = 0;
        while first < generic.len() {
            let mut bytes = 0;
            let fits = |value: &&&[u8]| {
                bytes += value.len();
                bytes <= MAX_AUTOMATON_BYTES
            };
            let some = &generic[first..][..generic[first..].iter().take_while(fits).count().max(1)];
            let automaton = (some.len() > 1).then(|| {
                let mut builder = AhoCorasick::builder();
                let builder = builder.kind(Some(AhoCorasickKind::ContiguousNFA));
                builder.build(some).expect("the values are far below the limits of the automaton")
            });
            self.deadline.check()?;
            // Reading the clock costs more than a search in a short value.
            let mut unchecked = 0;
            for &(line, own, value) in &specific {
                clock::count_work(value.len());
                unchecked += 100 + value.len();
                if unchecked > 100_000 {
                    unchecked = 0;
                    self.deadline.check()?;
                }
                match &automaton {
                    Some(automaton) => {
                        let found = automaton.find_overlapping_iter(value);
                        covered.extend(
                            found.map(|found| (line, own, first + found.pattern().as_usize())),
                        );
                    }
                    None if memmem::find(value, some[0]).is_some() => {
                        covered.insert((line, own, first));
                    }
                    None => {}
                }
            }
            first += some.len();
        }
        hits.retain(|hit| {
            let Some(rule) = rule(hit).filter(|rule| is_generic(rule)) else { return true };
            let Some(&number) = numbers.get(self.secret(hit)) else { return true };
            let line = line(hit.match_start);
            !(covered.contains(&(line, false, number))
                || is_own(rule) && covered.contains(&(line, true, number)))
        });
        Ok(())
    }
}

fn trim_newlines(text: &[u8], mut range: Range<usize>) -> Range<usize> {
    while range.start < range.end && text[range.start] == b'\n' {
        range.start += 1;
    }
    while range.start < range.end && text[range.end - 1] == b'\n' {
        range.end -= 1;
    }
    range
}

/// The character that begins before `at` and ends behind it, if there is one. Bytes that
/// are not UTF-8 are no part of a character.
fn character_around(text: &[u8], at: usize) -> Option<Range<usize>> {
    let start = (at.saturating_sub(3)..at).rfind(|&i| text[i] & 0xc0 != 0x80)?;
    let near = &text[start..text.len().min(start + 4)];
    let end = start + near.utf8_chunks().next()?.valid().chars().next()?.len_utf8();
    (at < end).then_some(start..end)
}

/// The range with all of the characters that it has a part of. A pattern with `(?-u:)`
/// can match single bytes.
fn whole_characters(text: &[u8], range: Range<usize>) -> Range<usize> {
    let start = character_around(text, range.start).map_or(range.start, |c| c.start);
    let end = character_around(text, range.end).map_or(range.end, |c| c.end);
    start..end
}

/// The range without the backslashes at its end, which belong to what is behind it,
/// such as a quote.
fn unescaped(text: &[u8], mut range: Range<usize>) -> Range<usize> {
    while text[range.clone()].ends_with(b"\\") {
        range.end -= 1;
    }
    range
}

/// The line of the last match with the answers about it. A text can be a single line
/// with many matches, so nothing may read the line for each of them.
#[derive(Default)]
struct LastLine {
    /// Is there when it has no line break in it.
    range: Option<Range<usize>>,
    answers: HashMap<usize, bool>,
}

impl LastLine {
    /// Answers the question with this number about the lines that hold `range`, without
    /// the last line break.
    fn ask(
        &mut self,
        text: &[u8],
        range: &Range<usize>,
        question: usize,
        answer: impl FnOnce(&[u8]) -> Result<bool, FindError>,
    ) -> Result<bool, FindError> {
        let line = match &self.range {
            Some(line) if line.start <= range.start && range.end <= line.end => {
                if let Some(&answer) = self.answers.get(&question) {
                    return Ok(answer);
                }
                line.clone()
            }
            _ => {
                let start = memrchr(b'\n', &text[..range.start]).map_or(0, |i| i + 1);
                let end = memchr(b'\n', &text[range.end..]).map_or(text.len(), |i| range.end + i);
                self.answers.clear();
                self.range = memchr(b'\n', &text[range.clone()]).is_none().then_some(start..end);
                start..end
            }
        };
        clock::count_work(line.len());
        let answer = answer(&text[line])?;
        self.answers.insert(question, answer);
        Ok(answer)
    }
}

/// The Shannon entropy in bits per character, computed like gitleaks does:
/// characters are counted, and the total is the number of bytes.
fn entropy(value: &[u8], deadline: &Deadline) -> Result<f64, FindError> {
    let mut counts: HashMap<char, u32> = HashMap::new();
    for (i, c) in String::from_utf8_lossy(value).chars().enumerate() {
        if i % 100_000 == 99_999 {
            deadline.check()?;
        }
        *counts.entry(c).or_default() += 1;
    }
    let total = value.len() as f64;
    let shares = counts.values().map(|&count| f64::from(count) / total);
    Ok(shares.map(|share| -share * share.log2()).sum())
}

#[cfg(test)]
mod tests {
    use secret_filter_fake::{fake, rules, shapes};

    use super::*;

    /// The text of each rule again and again on one line, each time with another value.
    #[test]
    fn the_work_for_a_line_grows_with_its_length() {
        let filter = Filter::builtin();
        // Its values are in those of `generic-api-key`, and the other way round.
        let both = |seed| fake("generic-api-key", seed).text + " " + &fake("github-pat", seed).text;
        let work = |text: &str| {
            clock::WORK.set(0);
            let options = FindOptions { honor_allow_comments: true, ..Default::default() };
            filter.find(text, &options).unwrap();
            clock::WORK.get() as f64 / text.len() as f64
        };
        let names = rules().chain(shapes()).map(Some).chain([None]);
        for name in names {
            let piece = |seed| name.map_or_else(|| both(seed), |name| fake(name, seed).text);
            let pieces: Vec<_> = (0..300).map(|seed| piece(seed).replace('\n', " ")).collect();
            let (short, long) = (work(&pieces[..75].join(" ")), work(&pieces.join(" ")));
            // Some rules search a longer text in another way, which counts too. To read
            // the line for each match would add hundreds.
            assert!(long < short + 30.0, "{name:?}: {short} {long}");
        }
    }
}
