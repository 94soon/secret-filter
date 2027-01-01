use std::cell::OnceCell;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::time::Duration;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use memchr::{memchr, memchr_iter, memmem, memrchr};

use crate::Filter;
use crate::behind_names::{self, Places};
use crate::clock::{self, Deadline};
use crate::config::{Class, Origin, Str, Target};
use crate::copies::{self, Parts, Value};
use crate::decode::{self, Segments};
use crate::filter::{Allowlist, Rule, builtin, exclude, vendor_of};
use crate::non_secrets::{self, Checksums};

/// The largest input of [`Filter::find`], in bytes.
pub const MAX_INPUT_BYTES: usize = 32 << 20;

/// The number of findings after which [`Filter::find`] gives up. Those that only
/// [`FindOptions::skip_non_secrets`] or [`FindOptions::copies`] adds count apart, each up
/// to the same number.
pub const MAX_FINDINGS: usize = 100_000;

/// How long the ids and descriptions of all findings can be together, in bytes. Each
/// finding has its own copy.
const MAX_NAME_BYTES: usize = 32 << 20;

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
    /// Whether to look further around the name of a secret: in the lines below it, behind
    /// other words, in brackets and in the headers of a request.
    ///
    /// This finds more secrets, and more values that are none. It suits text that is
    /// masked. Leave it off where a finding stops somebody's work.
    pub nearby: bool,
    /// Leaves out what a person sees to be no secret: a sentence behind the name of one,
    /// the path of a file, the id of a commit, and the checksums in a lock file.
    ///
    /// The value is the path of the text. For a text without one, `Some("")` turns this on.
    /// The path only tells whether the text is a lock file, such as `Cargo.lock`. Unlike with
    /// [`path`](Self::path), no allowlist can exclude the whole text by it.
    ///
    /// Sentences, paths and commit ids are left out only where no other word near them
    /// looks like a value, and never when the finding is a [`Class::Key`]. What
    /// [`nearby`](Self::nearby) adds and the [`literals`](Self::literals) always stay.
    pub skip_non_secrets: Option<&'a str>,
    /// Whether to find each other place of a found value too, such as the one in the next
    /// line of a log that has no name before it.
    ///
    /// The finding there has the rule, the class and the origin of the most certain one of
    /// the value. A short or ordinary word is not looked for, unless the words behind it are
    /// the same too, and one that is only a part of a longer name does not count.
    ///
    /// Only the text of the same call is searched. When you search a long text in parts,
    /// pass the values found in one part as [`literals`](Self::literals) with the others.
    ///
    /// A place that a rule of [`nearby`](Self::nearby) has found already gets no second
    /// finding, so the copy of a [`Class::Key`] can have a less certain class there.
    pub copies: bool,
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
            nearby: false,
            skip_non_secrets: None,
            copies: false,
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
            .field("nearby", &self.nearby)
            .field("skip_non_secrets", &self.skip_non_secrets)
            .field("copies", &self.copies)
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
    /// Whose key it is, such as `GitHub`: the vendor of the rule, or the one whose
    /// prefix the value has when it is a [`Class::Key`]. `None` when nothing says it, as
    /// for a private key or a password.
    pub vendor: Option<Str>,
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
    /// Which of [`FindOptions::literals`] were found here, as indices into that list.
    /// Empty for the finding of a rule.
    ///
    /// There are several when the list has a value twice, or when one encoded text holds
    /// more than one of them.
    pub literals: Vec<usize>,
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
    place: Range<usize>,
    /// The vendor by the prefix of the secret.
    vendor: Option<&'static str>,
    /// The index of the literal, and of the others at the same place.
    literals: Vec<usize>,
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
        let options = FindOptions { literals: &[], copies: false, ..*options };
        let reported = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| !rule.skip_report && (options.nearby || !rule.nearby));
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
        self.search_any(input, options, only)
    }

    /// The same for a text of any size.
    fn search_any(
        &self,
        input: &[u8],
        options: &FindOptions,
        only: Option<usize>,
    ) -> Result<Vec<Found>, FindError> {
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
        let names = self.pass(self.input, use_rules, &mut hits)?;
        let mut current = decode::decode(self.input);
        while let Some((text, segments)) = current {
            self.passes.push(segments);
            self.pass(&text, use_rules, &mut hits)?;
            let is_last = self.passes.len() == DECODE_PASSES;
            current = if is_last { None } else { decode::decode(&text) };
        }
        self.behind_names(&names, &mut hits)?;
        Ok(hits)
    }

    /// Finds the random values behind the names in the input that are at no place of
    /// another finding. `rules` are those for names that can match. See [`behind_names`].
    fn behind_names(&self, rules: &[usize], hits: &mut Vec<Hit>) -> Result<(), FindError> {
        if rules.is_empty() {
            return Ok(());
        }
        let text = &*behind_names::with_utf16_lengths(self.input);
        for (id, is_longer) in behind_names::RULES.into_iter().zip([false, true]) {
            let mut rules = rules.iter().map(|&index| (index, &self.filter.rules[index]));
            let Some((index, rule)) = rules.find(|(_, rule)| rule.id == id) else { continue };
            let Some(pattern) = &rule.regex else { continue };
            if self.path_allowed(&rule.allowlists, id)? {
                continue;
            }
            let mut names = Vec::new();
            let mut last_end = 0;
            let regex = pattern.get(id)?;
            let mut matches = regex.matches(text);
            while let Some(found) = matches.next(&self.deadline)? {
                if !is_longer {
                    names.push(behind_names::Name { end: found.end, is_token: false });
                } else if found.start >= last_end {
                    let start = found.start;
                    match behind_names::longer_name(text, found) {
                        Some(name) => {
                            last_end = name.end;
                            names.push(name);
                        }
                        None => matches.also_from(start + 1),
                    }
                }
            }
            let rule_of = |hit: &Hit| hit.rule.map(|index| &self.filter.rules[index]);
            // The caller can drop what its own rules find, and use what they only guess.
            let is_of_caller =
                |hit: &Hit| rule_of(hit).is_some_and(|rule| rule.origin == Origin::Config);
            // The rule for a described name comes with the longer names, not before them.
            let is_counted = |hit: &&Hit| match rule_of(hit) {
                Some(rule) if rule.id == "generic-described-value" => is_longer,
                Some(rule) => rule.class != Class::Guess || is_of_caller(hit),
                None => true,
            };
            // What a rule for one kind of value finds is more than a described value. So the
            // guess of the rule for those does not count where the two are the same.
            let specific = Places::new(hits.iter().filter_map(|hit| {
                let rule = rule_of(hit)?;
                let is_specific = rule.class != Class::Assigned && !rule.id.contains("generic");
                (is_specific && rule.origin != Origin::SecretFilter).then(|| hit.range.clone())
            }));
            let is_kept = |hit: &Hit| {
                let is_guess = rule_of(hit).is_some_and(|rule| rule.class == Class::Guess);
                !is_of_caller(hit) && !(is_guess && specific.hold(&hit.range))
            };
            let is_one_of =
                |hit: &Hit, ids: &[&str]| rule_of(hit).is_some_and(|rule| ids.contains(&&*rule.id));
            let ends = |hit: &Hit| is_kept(hit) && !is_one_of(hit, &behind_names::REACH_GOES_ON);
            let places = |is_wanted: &dyn Fn(&Hit) -> bool| {
                let hits = hits.iter().filter(is_counted).filter(|hit| is_wanted(hit));
                Places::new(hits.map(|hit| hit.range.clone()))
            };
            // Where a value of the first of the two rules begins or ends can depend on another
            // finding. Only one that stands alone ends the reach of the second.
            let is_first = |hit: &Hit| is_one_of(hit, &behind_names::RULES[..1]);
            let others = places(&|hit| !is_first(hit));
            let is_alone =
                |hit: &Hit| !others.touch(&behind_names::with_marks_before(text, &hit.range));
            let found = behind_names::Found {
                all: places(&|_| true),
                kept: places(&is_kept),
                last: places(&|hit| ends(hit) && (!is_first(hit) || is_alone(hit))),
            };
            let (mut line, mut comment_line) = (LastLine::default(), LastLine::default());
            let report = |range: Range<usize>| {
                let asked = found.asked(&range);
                let value = &self.input[asked.clone()];
                clock::count_work(value.len());
                if self.has_allow_comment(&range, &mut comment_line)?
                    || self.allowed(rule, self.input, &asked, value, &mut line)?
                {
                    return Ok(false);
                }
                let hit = Hit {
                    rule: Some(index),
                    match_start: range.start,
                    pass: 0,
                    place: range.clone(),
                    range,
                    vendor: None,
                    literals: Vec::new(),
                };
                self.push(hits, hit)?;
                Ok(true)
            };
            behind_names::values(text, &names, &found, is_longer, &self.deadline, report)?;
        }
        Ok(())
    }

    /// Whether a comment that the caller honors hides what is at a place of the input.
    fn has_allow_comment(
        &self,
        range: &Range<usize>,
        line: &mut LastLine,
    ) -> Result<bool, FindError> {
        Ok(self.options.honor_allow_comments
            && line.ask(self.input, range, 0, |line| {
                Ok(memmem::find(line, ALLOW_COMMENT).is_some())
            })?)
    }

    /// Searches the input, or what a decoding pass made of it. Returns the rules that match
    /// names alone and have a word in it: [`Self::behind_names`] searches with them.
    fn pass(
        &self,
        text: &[u8],
        use_rules: bool,
        hits: &mut Vec<Hit>,
    ) -> Result<Vec<usize>, FindError> {
        let mut names = Vec::new();
        self.deadline.check()?;
        if let Some(literals) = &self.literals {
            for found in literals.find_overlapping_iter(text) {
                if self.is_new(&found.range()) {
                    let range = self.in_input(found.range());
                    let match_start = range.start;
                    let (pass, place) = (self.passes.len(), found.range());
                    let literals = vec![found.pattern().as_usize()];
                    let vendor = vendor_of(&text[place.clone()]);
                    let hit = Hit { rule: None, range, match_start, pass, place, vendor, literals };
                    self.push(hits, hit)?;
                }
            }
        }
        if use_rules {
            let candidates = match self.only {
                Some(index) => vec![index],
                None => self.filter.candidates(text, &self.deadline)?,
            };
            for index in candidates {
                let rule = &self.filter.rules[index];
                if rule.nearby && !self.options.nearby {
                    continue;
                }
                if rule.nearby && behind_names::RULES.contains(&&*rule.id) {
                    names.push(index);
                } else if !rule.skip_report {
                    self.rule(index, text, hits)?;
                }
            }
        }
        Ok(names)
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
                    place: 0..0,
                    vendor: None,
                    literals: Vec::new(),
                });
            }
            return Ok(hits);
        };
        let regex = pattern.get(&rule.id)?;
        let mut matches = regex.matches(text);
        let (mut line, mut input_line) = (LastLine::default(), LastLine::default());
        // The last answer of `end_behind_ampersands`. Many matches can be in one long value.
        let mut joined = 0..0;
        // What follows the value of a key is another word.
        let behind_name = rule.is_for_named_value();
        // The last match without the word with a `&` at its end.
        let mut shorter = None;
        loop {
            let is_shorter = shorter.is_some();
            let next = match shorter.take() {
                None => matches.next(&self.deadline)?,
                shorter => shorter,
            };
            let Some(found) = next else { break };
            // Go sees characters, so that gitleaks has no empty match inside of one.
            if found.is_empty() && character_around(text, found.start).is_some() {
                continue;
            }
            let is_new = self.is_new(&found);
            let matched = trim_newlines(text, found);
            let has_ampersand =
                behind_name && !is_shorter && memchr(b'&', &text[matched.clone()]).is_some();
            if !is_new && !has_ampersand {
                continue;
            }
            let in_input = self.in_input(matched.clone());
            if self.has_allow_comment(&in_input, &mut input_line)? {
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
            if is_shorter && secret == matched {
                continue;
            }
            // A word with a `&` must not hide what is found without it: the note before it,
            // and the value of a name that it ends with, which has an equals sign behind it.
            if has_ampersand && is_word_with_ampersand(text, &matched, &secret) {
                let in_name = |b: &&u8| b.is_ascii_alphanumeric() || b"_.-".contains(b);
                let name = text[matched.clone()].iter().take_while(in_name).count();
                matches.also_from(matched.start + name.max(1));
                shorter = Some(matched.start..secret.start);
            }
            if !is_new {
                continue;
            }
            if behind_name && matched.start < secret.start && is_name(text, &secret) {
                matches.also_from(secret.start);
            }
            let mut end = secret.end;
            if behind_name && text.get(end) == Some(&b'&') {
                if !joined.contains(&end) {
                    joined = end..end_behind_ampersands(text, end);
                }
                end = joined.end;
            }
            // The allowlists know the first piece, such as `null` in `null&mask`. One of
            // up to three bytes says nothing: they leave out every value that is so short.
            // Then they see more of it, but not all, since many matches can share the end.
            let judged = if secret.len() < 4 { end.min(secret.start + 100) } else { secret.end };
            let value = &text[secret.start..judged];
            secret.end = end;
            if rule.entropy != 0.0 && entropy(value, &self.deadline)? <= rule.entropy {
                continue;
            }
            if self.allowed(rule, text, &matched, value, &mut line)? {
                continue;
            }
            if rule.origin == Origin::SecretFilter && is_line_of_finding(text, &secret) {
                continue;
            }
            let place = whole_characters(
                text,
                if rule.whole_match { unescaped(text, matched) } else { secret },
            );
            let hit = Hit {
                rule: Some(index),
                pass: self.passes.len(),
                range: self.in_input(place.clone()),
                vendor: vendor_of(&text[place.clone()]).filter(|_| rule.class == Class::Key),
                place,
                match_start: in_input.start,
                literals: Vec::new(),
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
        // The built-in ones for every rule come first, before those of a configuration.
        let skipped = if rule.own_allowlists_only { builtin::ALLOWLISTS.len() } else { 0 };
        let general = self.filter.allowlists.iter().skip(skipped).map(|list| (list, "allowlists"));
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

        self.drop_generic(&mut hits, line);
        sort(&mut hits);
        if let Some(path) = self.options.skip_non_secrets {
            self.skip_non_secrets(&mut hits, path)?;
        }
        if self.options.copies {
            self.add_copies(&mut hits)?;
        }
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
                let Range { start, end } = hit.range;
                let rule = hit.rule.map(|index| &self.filter.rules[index]);
                let vendor = rule.and_then(|rule| rule.vendor.clone());
                Found {
                    rule: rule.map_or("literal".into(), |rule| rule.id.clone()),
                    name: rule.map_or("A value the caller asked for".into(), |rule| {
                        rule.description.clone()
                    }),
                    class: rule.map_or(Class::Key, |rule| rule.class),
                    origin: rule.map_or(Origin::Literal, |rule| rule.origin),
                    vendor: vendor.or(hit.vendor.map(Str::from)),
                    start,
                    end,
                    line: line(start) + 1,
                    literals: hit.literals,
                }
            })
            .collect())
    }

    /// Drops the hits that are no secrets. See [`FindOptions::skip_non_secrets`]. `hits` are
    /// in their order, before and after.
    fn skip_non_secrets(&self, hits: &mut Vec<Hit>, path: &str) -> Result<(), FindError> {
        let text = self.input;
        let mut checksums = Checksums::of(path, text);
        let mut values = non_secrets::Values::default();
        let mut readable = readable(hits.iter().map(|hit| &hit.range)).into_iter();
        let mut kept = Vec::with_capacity(hits.len());
        let mut beside = Vec::new();
        for hit in hits.drain(..) {
            self.deadline.check()?;
            let is_readable = readable.next().expect("one for each hit");
            let Some(index) = hit.rule else {
                kept.push(hit);
                continue;
            };
            let rule = &self.filter.rules[index];
            if is_readable {
                clock::count_work(hit.range.len());
            }
            let is_no_value = is_readable
                && if rule.is_for_named_value() {
                    rule.id == "generic-named-value" && non_secrets::is_parameter(text, &hit.range)
                        || non_secrets::says_no_value(text, &hit.range, &mut values)
                } else {
                    rule.origin == Origin::Gitleaks
                        && rule.id == "generic-api-key"
                        && non_secrets::is_commit(text, &hit.range)
                };
            for word in values.take_beside() {
                let (range, place) = (word.clone(), word);
                self.push(&mut beside, Hit { range, place, literals: Vec::new(), ..hit })?;
            }
            if !is_no_value && !checksums.as_mut().is_some_and(|sums| sums.hold(&hit.range)) {
                kept.push(hit);
            }
        }
        kept.append(&mut beside);
        *hits = kept;
        sort(hits);
        Ok(())
    }

    /// Adds the other places of what was found. See [`FindOptions::copies`]. `hits` are in
    /// their order, before and after.
    fn add_copies(&self, hits: &mut Vec<Hit>) -> Result<(), FindError> {
        let text = self.input;
        let rule = |hit: &Hit| hit.rule.map(|index| &self.filter.rules[index]);
        // The places of the values, each with the index of its hit. The most certain one of
        // a value comes first.
        let mut values: Vec<_> = hits.iter().map(|hit| hit.range.clone()).zip(0..).collect();
        values.sort_by_key(|(_, hit)| rule(&hits[*hit]).map_or(Class::Key, |rule| rule.class));
        let goes_on = |(_, hit): &&Value| rule(&hits[*hit]).is_some_and(Rule::is_for_named_value);
        let parts = self.parts(&values.iter().filter(goes_on).cloned().collect::<Vec<_>>())?;
        // The search for the literals has found all their places.
        let is_literal = |(place, hit): &Value| {
            let mut literals = hits[*hit].literals.iter();
            literals.any(|i| self.options.literals[*i].as_bytes() == &text[place.clone()])
        };
        let mut values = only_readable(values);
        values.retain(|value| !is_literal(value));
        values.extend(only_readable(parts));

        let mut covered: Vec<Range<usize>> = Vec::new();
        for Hit { range, .. } in hits.iter() {
            match covered.last_mut() {
                Some(last) if range.start < last.end => last.end = last.end.max(range.end),
                _ => covered.push(range.clone()),
            }
        }
        let is_new = |place: &Range<usize>| {
            let next = covered.partition_point(|range| range.end < place.end);
            covered.get(next).is_none_or(|range| place.start < range.start)
        };
        let mut added = Vec::new();
        for (place, hit) in copies::find(text, &values, is_new, &self.deadline)? {
            let Hit { rule, vendor, ref literals, .. } = hits[hit];
            let (range, match_start, literals) = (place.clone(), place.start, literals.clone());
            let hit = Hit { rule, range, match_start, pass: 0, place, vendor, literals };
            self.push(&mut added, hit)?;
        }
        hits.append(&mut added);
        sort(hits);
        Ok(())
    }

    /// The parts of the values before a `&` that are found as values alone too, each with
    /// the index of its hit.
    fn parts(&self, values: &[Value]) -> Result<Vec<Value>, FindError> {
        let Some(parts) = Parts::of(self.input, values) else { return Ok(Vec::new()) };
        let options = FindOptions {
            literals: &[],
            copies: false,
            time_limit: self.deadline.left(),
            ..*self.options
        };
        let alone = self.filter.search_any(&parts.text, &options, None)?;
        let mut alone: Vec<_> =
            alone.iter().filter_map(|item| parts.part_at(item.start..item.end)).collect();
        alone.dedup();
        Ok(alone)
    }

    /// Drops what a generic rule found when what a specific rule found on the same line
    /// covers it. A rule of this crate drops only what its own generic rules found, so
    /// that the origins of a value stay complete. In a rule file the id of a rule has no
    /// such meaning, and the rules for values nearby take no part.
    fn drop_generic(&self, hits: &mut Vec<Hit>, line: impl Fn(usize) -> usize) {
        let rule =
            |hit: &Hit| hit.rule.map(|index| &self.filter.rules[index]).filter(|rule| !rule.nearby);
        let is_generic = |rule: &Rule| {
            rule.origin != Origin::RuleFile && rule.id.to_lowercase().contains("generic")
        };
        if !hits.iter().filter_map(rule).any(is_generic) {
            return;
        }
        let is_own = |rule: &Rule| rule.origin == Origin::SecretFilter;
        // The places of the specific hits in each line, for the generic hits of this crate
        // and for the others.
        let mut specific: HashMap<_, Vec<Range<usize>>> = HashMap::new();
        for hit in hits.iter() {
            let Some(rule) = rule(hit) else { continue };
            if is_generic(rule) || rule.class == Class::Assigned {
                continue;
            }
            for own in [true, false] {
                if own || !is_own(rule) {
                    let key = (own, hit.pass, line(hit.match_start));
                    specific.entry(key).or_default().push(hit.place.clone());
                }
            }
        }
        for places in specific.values_mut() {
            places.sort_by_key(|place| place.start);
            // From here on, `end` is the furthest one of this place and those before it.
            let mut end = 0;
            for place in places {
                end = end.max(place.end);
                place.end = end;
            }
        }
        hits.retain(|hit| {
            let Some(rule) = rule(hit).filter(|rule| is_generic(rule)) else { return true };
            let key = (is_own(rule), hit.pass, line(hit.match_start));
            let Some(places) = specific.get(&key) else { return true };
            let before = places.partition_point(|place| place.start <= hit.place.start);
            before == 0 || places[before - 1].end < hit.place.end
        });
    }
}

/// Puts the hits in the order of their place, each once.
fn sort(hits: &mut Vec<Hit>) {
    hits.sort_by(|a, b| {
        let key = |hit: &Hit| (hit.range.start, hit.range.end, hit.rule);
        key(a).cmp(&key(b)).then_with(|| a.literals.cmp(&b.literals))
    });
    hits.dedup_by(|hit, kept| {
        let is_same = hit.rule == kept.rule && hit.range == kept.range;
        if is_same && hit.literals.last() != kept.literals.last() {
            kept.literals.append(&mut hit.literals);
        }
        is_same
    });
}

/// How many values over the start of a long one leave it unread.
const MOST_OVER: usize = 16;
const LONG_VALUE: usize = 100;

/// Tells for each value whether it may be read once more.
///
/// Thousands of values can lie in each other, each up to the end of a long line, as in
/// `token:a&token:b&`. To read every one would take the square of its length. So a long
/// value does not count where `MOST_OVER` others go on over its start.
fn readable<'v>(values: impl Iterator<Item = &'v Range<usize>>) -> Vec<bool> {
    let values: Vec<_> = values.collect();
    let place = |at: usize| (values[at].start, Reverse(values[at].end));
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by_key(|at| place(*at));
    let mut readable = vec![true; values.len()];
    // The ends of the long values that count and go on.
    let mut over: Vec<usize> = Vec::with_capacity(MOST_OVER);
    let mut last = None;
    for at in order {
        let Range { start, end } = *values[at];
        // Two rules can find one value.
        if let Some(last) = last.filter(|last| place(*last) == place(at)) {
            readable[at] = readable[last];
            continue;
        }
        last = Some(at);
        if end - start > LONG_VALUE {
            over.retain(|end| *end > start);
            readable[at] = over.len() < MOST_OVER;
            if readable[at] {
                over.push(end);
            }
        }
    }
    readable
}

fn only_readable(values: Vec<Value>) -> Vec<Value> {
    let readable = readable(values.iter().map(|(place, _)| place));
    values.into_iter().zip(readable).filter_map(|(value, reads)| reads.then_some(value)).collect()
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

/// Whether a value can be the name of another one: a word with a colon at its end or
/// behind its closing quote.
fn is_name(text: &[u8], value: &Range<usize>) -> bool {
    match memchr(b':', &text[value.clone()]) {
        Some(at) => at + 1 == value.len(),
        None => matches!(text[value.end..], [b'"' | b'\'' | b'`', b':', ..]),
    }
}

/// Whether a value is the line number at the end of `<path>:<id of a rule>:<line>`. gitleaks
/// names a finding so, also in `.gitleaksignore`.
fn is_line_of_finding(text: &[u8], value: &Range<usize>) -> bool {
    let Some(before) = text[..value.start].strip_suffix(b":") else { return false };
    let behind = text[value.end..].iter().find(|b| !b" \t\r".contains(b));
    value.len() <= 6
        && text[value.clone()].iter().all(u8::is_ascii_digit)
        && matches!(behind, None | Some(b'\n'))
        && builtin::RULES.iter().any(|rule| {
            let path = before.strip_suffix(rule.id.as_bytes());
            matches!(path, Some([.., last, b':']) if !last.is_ascii_whitespace())
        })
}

/// Whether a value is a word with a `&` that no quote opens. A note can stand before it.
fn is_word_with_ampersand(text: &[u8], matched: &Range<usize>, value: &Range<usize>) -> bool {
    let word = &text[value.clone()];
    let before = text[matched.start..value.start].trim_ascii_end();
    let is_quoted =
        matches!(before, [.., b'"' | b'\'' | b'`']) && !matches!(before, [.., b'}' | b'>', b'"']);
    memchr(b'&', word).is_some() && !word.iter().any(u8::is_ascii_whitespace) && !is_quoted
}

/// The end of an unquoted value whose first `&` is at `end`. What stands behind a `&`
/// belongs to the value, unless it is empty, as in `value && command`, the next field of a
/// form, as in `value&name=`, a name with an opening bracket, or a common HTML entity.
fn end_behind_ampersands(text: &[u8], mut end: usize) -> usize {
    while text.get(end) == Some(&b'&') {
        let rest = &text[end + 1..];
        let is_end = |b: &u8| b.is_ascii_whitespace() || b"\"'`,;|&<>(){}[]\\=".contains(b);
        let len = rest.iter().position(is_end).unwrap_or(rest.len());
        match (&rest[..len], rest.get(len)) {
            (b"", _) | (_, Some(b'=' | b'(' | b'[' | b'{')) => break,
            (b"amp" | b"lt" | b"gt" | b"quot" | b"apos" | b"nbsp" | [b'#', ..], Some(b';')) => {
                break;
            }
            _ => end += 1 + len,
        }
    }
    end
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
    use secret_filter_fake::{fake, rules, seed, shapes};

    use super::*;

    /// The text of each rule again and again on one line, each time with another value.
    #[test]
    fn the_work_for_a_line_grows_with_its_length() {
        let filter = Filter::builtin();
        // Its values are in those of `generic-api-key`, and the other way round.
        let both = |seed| fake("generic-api-key", seed).text + " " + &fake("github-pat", seed).text;
        let work = |text: &str| {
            clock::WORK.set(0);
            let options = FindOptions {
                honor_allow_comments: true,
                skip_non_secrets: Some("package-lock.json"),
                ..Default::default()
            };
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
        // Generic values that are in each other, and a specific one that has them all.
        let nested = |count| {
            let values = (4..count).map(|len| format!("token: \"{}\" ", "ab".repeat(len)));
            values.collect::<String>() + "Bearer " + &"ab".repeat(count * count)
        };
        let (short, long) = (work(&nested(50)), work(&nested(200)));
        assert!(long < short + 30.0, "nested: {short} {long}");
    }

    /// A value with many findings inside, where an exception fits each long piece.
    #[test]
    fn the_work_for_a_value_with_exceptions_grows_with_its_length() {
        let options = FindOptions { nearby: true, ..Default::default() };
        let first = seed();
        let keys: Vec<_> = (0..50).map(|i| fake("github-pat", first + i)).collect();
        for exception in ["stopwords = ['zzq']", "regexes = ['zzq']", "regexes = ['zzq,?$']"] {
            let filter = Filter::with_config(&format!("[[allowlists]]\n{exception}")).unwrap();
            for name in ["API keys:", "Password 2, for all of us:"] {
                let work = |count: usize| {
                    let keys = keys.iter().cycle().take(count);
                    let joined: String = keys.map(|key| format!("{},zzq,", key.value())).collect();
                    clock::WORK.set(0);
                    filter.find(format!("{name} {joined}"), &options).unwrap();
                    clock::WORK.get() as f64 / joined.len() as f64
                };
                let (short, long) = (work(100), work(800));
                assert!(long < short + 5.0, "{exception}, {name} {short} {long}");
            }
        }
    }

    /// Each value goes on to the end of the line, as in `token:a&token:b&`.
    #[test]
    fn values_in_each_other_are_read_only_so_many_times() {
        let read = |count: usize| {
            let values: Vec<_> = (0..count).map(|number| 8 * number..8 * count).collect();
            let readable = readable(values.iter());
            values
                .iter()
                .zip(readable)
                .filter(|(_, reads)| *reads)
                .map(|(value, _)| value.len())
                .sum()
        };
        let all = |count: usize| 8 * count * (count + 1) / 2;
        assert_eq!(read(12), all(12));
        let bytes: usize = read(4_000);
        assert!(bytes < 8 * 4_000 * 20, "{bytes} of {}", all(4_000));
    }

    /// Lines with a few values, each of them in several places.
    #[test]
    fn what_a_rule_finds_stays_covered() {
        let filter = Filter::builtin();
        let options = FindOptions::default();
        let names: Vec<_> = rules().chain(shapes()).collect();
        let mut state = u64::from(seed());
        let mut below = |count: usize| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (state >> 33) as usize % count
        };
        let mut dropped = 0;
        // Each kind of value takes its turn.
        for round in 0..20 * names.len() {
            let others = [names[round % names.len()], names[below(names.len())]];
            let values = others.map(|name| fake(name, below(1 << 30) as u32));
            let mut line = String::new();
            for _ in 0..2 + below(4) {
                let made = &values[below(2)];
                let value = made.value();
                let word = ["api_key", "bearer", "password", "token", "webhook"][below(5)];
                line += &match below(10) {
                    0 | 1 => made.text.clone(),
                    2 => format!("https://{value}@git.example.com/app.git"),
                    3 => format!("https://app:{value}@example.com"),
                    4 => format!("Bearer {value}"),
                    5 => format!("{word}%3A%20{value}%20"),
                    6 => format!("\"{word}\": \"{value}\""),
                    7 => format!("{word}={value}"),
                    _ => format!("{word}: {value}"),
                };
                line += [" ", ", ", "; ", " | "][below(4)];
            }
            let line = line.replace('\n', " ");
            let mut search = Search {
                filter: &filter,
                input: line.as_bytes(),
                options: &options,
                only: None,
                deadline: Deadline::after(options.time_limit),
                literals: None,
                passes: Vec::new(),
                newlines: OnceCell::new(),
            };
            let hits = search.run().unwrap();
            let places: Vec<_> = hits.iter().map(|hit| (hit.rule, hit.range.clone())).collect();
            let found = search.report(hits).unwrap();
            for (rule, place) in places {
                let id = rule.map(|index| &filter.rules[index].id);
                let covers = |item: &Found| item.start <= place.start && place.end <= item.end;
                assert!(found.iter().any(covers), "{others:?}: {id:?} at {place:?}");
                let kept = |item: &Found| Some(&item.rule) == id && item.start == place.start;
                dropped += usize::from(!found.iter().any(kept));
            }
        }
        assert!(dropped > 100, "the lines have to drop something: {dropped}");
    }
}
