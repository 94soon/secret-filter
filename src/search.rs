//! Searches with one regular expression that end soon after a deadline.
//!
//! The engine of the `regex` crate cannot be stopped, and its time can grow with the
//! size of the expression times the length of the text. So there are several ways to
//! search, which all find the same places:
//!
//! 1. The engine searches one [`Window`] of the text after the other. A short text is
//!    a single window.
//! 2. Where a match could be too long for a window, a lazy automaton searches the
//!    rest of the text. It is fast with most texts and gives up with the others.
//! 3. Then [`Steps`] goes on byte by byte.

use std::collections::{HashMap, VecDeque};
use std::ops::{Range, RangeInclusive};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use memchr::memchr_iter;
use regex_automata::hybrid;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::meta::{self, Regex};
use regex_automata::nfa::thompson::{self, NFA, State, WhichCaptures};
use regex_automata::util::prefilter::Prefilter;
use regex_automata::util::primitives::StateID;
use regex_automata::{Anchored, Input, MatchKind};
use regex_syntax::ast::parse::Parser;
use regex_syntax::hir::translate::TranslatorBuilder;
use regex_syntax::hir::{Class, Hir, HirKind};

use crate::clock::Deadline;
use crate::config::Str;
use crate::find::FindError;
use crate::rule_file;

/// The largest [`cost`] times bytes for the engine between two looks at the clock. It
/// takes about 0.1 seconds at worst. The unit tests of this module have short texts.
const WORK: usize = if cfg!(test) { 500 } else { 8_000_000 };

/// A regular expression that is compiled when it is first used.
#[derive(Debug)]
pub(crate) struct Pattern {
    source: Str,
    /// The largest compiled size, in bytes.
    size_limit: usize,
    /// Where to keep it compiled, if not here.
    shelf: Option<Arc<Shelf>>,
    compiled: OnceLock<Option<Arc<Compiled>>>,
}

/// Compiled patterns, but not all: those of a large rule file would need gigabytes.
#[derive(Debug, Default)]
pub(crate) struct Shelf(Mutex<Kept>);

#[derive(Debug, Default)]
struct Kept {
    compiled: HashMap<Str, Arc<Compiled>>,
    /// The first one is the next to go.
    order: VecDeque<Str>,
    /// The sum of the [`rule_file::parts`].
    parts: usize,
}

/// The largest [`Kept::parts`]. They need 100 MB at most, or 250 MB if most of them
/// are groups.
const MAX_KEPT_PARTS: usize = 20_000;

impl Shelf {
    fn get(&self, pattern: &Pattern) -> Option<Arc<Compiled>> {
        let kept = || self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(compiled) = kept().compiled.get(&pattern.source) {
            return Some(Arc::clone(compiled));
        }
        let new = Arc::new(pattern.compile()?);
        let mut kept = kept();
        if kept.compiled.insert(pattern.source.clone(), Arc::clone(&new)).is_none() {
            kept.order.push_back(pattern.source.clone());
            kept.parts += new.parts;
        }
        while kept.parts > MAX_KEPT_PARTS {
            let Some(old) = kept.order.pop_front().and_then(|key| kept.compiled.remove(&key))
            else {
                break;
            };
            kept.parts -= old.parts;
        }
        Some(new)
    }
}

#[derive(Debug)]
struct Compiled {
    hir: Hir,
    parts: usize,
    cost: usize,
    /// How many newlines a match can have, if this has a limit. A newline behind a
    /// backslash does not count, because many rules have `(?:[^"\n]|\\.)*`.
    lines: Option<usize>,
    /// The bytes that a match cannot have in any number.
    rare: Bytes,
    /// How many of them a match can have.
    rare_count: usize,
    regex: OnceLock<Option<Regex>>,
    steps: OnceLock<Option<Steps>>,
}

impl Pattern {
    pub fn new(source: Str, size_limit: usize, shelf: Option<Arc<Shelf>>) -> Pattern {
        Pattern { source, size_limit, shelf, compiled: OnceLock::new() }
    }

    /// Prepares the pattern. `owner` is the rule that an error names.
    pub fn get<'p>(&'p self, owner: &'p str) -> Result<Searcher<'p>, FindError> {
        let compiled = match &self.shelf {
            Some(shelf) => shelf.get(self),
            None => self.compiled.get_or_init(|| self.compile().map(Arc::new)).clone(),
        };
        let compiled = compiled.ok_or_else(|| too_large(owner))?;
        Ok(Searcher { pattern: self, compiled, owner })
    }

    fn compile(&self) -> Option<Compiled> {
        let ast = Parser::new().parse(&self.source).ok()?;
        let mut translator = TranslatorBuilder::new().utf8(false).build();
        let hir = translator.translate(&self.source, &ast).ok()?;
        let rare = Bytes::endless(&hir).except();
        Some(Compiled {
            parts: rule_file::parts(&ast),
            cost: cost(&hir),
            lines: (!has_endless_lines(&hir, false)).then(|| Bytes::NEWLINE.count(&hir)),
            rare,
            rare_count: rare.count(&hir),
            hir,
            regex: OnceLock::new(),
            steps: OnceLock::new(),
        })
    }

    /// The memory for the states that a search has seen. A search can fill it
    /// whatever the size of the pattern, so it has to be small for a rule file with
    /// many rules.
    fn cache_size(&self) -> usize {
        self.size_limit >> 5
    }
}

fn too_large(owner: &str) -> FindError {
    FindError::RuleTooLarge(owner.to_owned().into())
}

/// How much one byte of text can cost.
///
/// The parts of a pattern are its characters and classes, with every repetition
/// written out. The engine can be at all parts at once that have the last byte, and
/// goes on from each of them. It also looks at other parts, which is faster.
fn cost(hir: &Hir) -> usize {
    let mut parts = Parts { all: 0, change: [0; 130] };
    parts.add(hir, 1);
    let mut having = 0;
    let most = parts.change.iter().map(|change| {
        having += change;
        having
    });
    usize::try_from(most.max().unwrap_or(0) + parts.all / 8 + 1).unwrap_or(usize::MAX)
}

struct Parts {
    all: i64,
    /// How many more parts have this byte than the one before. All bytes that are
    /// not ASCII count as 128.
    change: [i64; 130],
}

impl Parts {
    fn add(&mut self, hir: &Hir, times: i64) {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => self.all += times,
            HirKind::Class(Class::Bytes(class)) => {
                let ranges = class.ranges().iter();
                self.add_class(ranges.map(|r| (r.start().into(), r.end().into())), times);
            }
            HirKind::Class(Class::Unicode(class)) => {
                let ranges = class.ranges().iter();
                self.add_class(ranges.map(|r| (r.start().into(), r.end().into())), times);
            }
            HirKind::Literal(literal) => {
                for &byte in &literal.0 {
                    self.add_class([(byte.into(), byte.into())].into_iter(), times);
                }
            }
            HirKind::Repetition(repetition) => {
                let more = repetition.max.unwrap_or(repetition.min).max(1);
                // No pattern that compiles has so many parts.
                self.add(&repetition.sub, times.saturating_mul(more.into()).min(1 << 32));
            }
            kind => kind.subs().iter().for_each(|item| self.add(item, times)),
        }
    }

    fn add_class(&mut self, ranges: impl Iterator<Item = (u32, u32)>, times: i64) {
        self.all += times;
        for (start, end) in ranges {
            self.change[start.min(128) as usize] += times;
            self.change[end.min(128) as usize + 1] -= times;
            if end >= 128 {
                break;
            }
        }
    }
}

/// A set of bytes, with one bit for all that are not ASCII.
#[derive(Clone, Copy, Debug)]
struct Bytes {
    ascii: u128,
    not_ascii: bool,
}

impl Bytes {
    const NONE: Bytes = Bytes { ascii: 0, not_ascii: false };
    const NEWLINE: Bytes = Bytes { ascii: 1 << b'\n', not_ascii: false };

    /// The bytes that a match can have.
    fn of(hir: &Hir) -> Bytes {
        let range = |start: u32, end: u32| Bytes {
            ascii: if start < 128 {
                u128::MAX >> (127 - end.min(127)) >> start << start
            } else {
                0
            },
            not_ascii: end >= 128,
        };
        let join = |bytes: Bytes, more: Bytes| bytes.with(more);
        match hir.kind() {
            HirKind::Class(Class::Bytes(class)) => {
                let ranges = class.ranges().iter();
                ranges.map(|r| range(r.start().into(), r.end().into())).fold(Bytes::NONE, join)
            }
            HirKind::Class(Class::Unicode(class)) => {
                let ranges = class.ranges().iter();
                ranges.map(|r| range(r.start().into(), r.end().into())).fold(Bytes::NONE, join)
            }
            HirKind::Literal(literal) => {
                let bytes = literal.0.iter();
                bytes.map(|&byte| range(byte.into(), byte.into())).fold(Bytes::NONE, join)
            }
            kind => kind.subs().iter().map(Bytes::of).fold(Bytes::NONE, join),
        }
    }

    /// The bytes that a match can have in any number.
    fn endless(hir: &Hir) -> Bytes {
        match hir.kind() {
            HirKind::Repetition(repetition) if repetition.max.is_none() => {
                Bytes::of(&repetition.sub)
            }
            kind => {
                kind.subs().iter().map(Bytes::endless).fold(Bytes::NONE, |all, more| all.with(more))
            }
        }
    }

    fn with(self, more: Bytes) -> Bytes {
        Bytes { ascii: self.ascii | more.ascii, not_ascii: self.not_ascii || more.not_ascii }
    }

    fn except(self) -> Bytes {
        Bytes { ascii: !self.ascii, not_ascii: !self.not_ascii }
    }

    fn has(self, byte: u8) -> bool {
        if byte < 128 { self.ascii >> byte & 1 == 1 } else { self.not_ascii }
    }

    /// How many of these bytes a match can have, if none of them is endless.
    fn count(self, hir: &Hir) -> usize {
        let count = |item: &Hir| self.count(item);
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => 0,
            HirKind::Class(_) | HirKind::Literal(_) => {
                let bytes = Bytes::of(hir);
                let any = bytes.ascii & self.ascii != 0 || bytes.not_ascii && self.not_ascii;
                if any { hir.properties().maximum_len().unwrap_or(0) } else { 0 }
            }
            HirKind::Repetition(repetition) => {
                repetition.max.map_or(0, |max| count(&repetition.sub).saturating_mul(max as usize))
            }
            HirKind::Capture(capture) => count(&capture.sub),
            HirKind::Concat(items) => items.iter().map(count).fold(0, usize::saturating_add),
            HirKind::Alternation(items) => items.iter().map(count).max().unwrap_or(0),
        }
    }
}

/// Whether a repetition without a limit can have newlines that are not behind a
/// backslash. `inside` tells that `hir` is a part of such a repetition.
fn has_endless_lines(hir: &Hir, inside: bool) -> bool {
    let is_backslash = |item: &Hir| match item.kind() {
        HirKind::Literal(literal) => literal.0.ends_with(b"\\"),
        _ => false,
    };
    match hir.kind() {
        HirKind::Class(_) | HirKind::Literal(_) => inside && Bytes::of(hir).has(b'\n'),
        HirKind::Repetition(repetition) => {
            has_endless_lines(&repetition.sub, inside || repetition.max.is_none())
        }
        HirKind::Concat(items) => items.iter().enumerate().any(|(i, item)| {
            let is_escaped =
                matches!(item.kind(), HirKind::Class(_)) && i > 0 && is_backslash(&items[i - 1]);
            !is_escaped && has_endless_lines(item, inside)
        }),
        kind => kind.subs().iter().any(|item| has_endless_lines(item, inside)),
    }
}

/// A prepared [`Pattern`].
pub(crate) struct Searcher<'p> {
    pattern: &'p Pattern,
    compiled: Arc<Compiled>,
    owner: &'p str,
}

impl Searcher<'_> {
    pub fn is_match(&self, text: &[u8], deadline: &Deadline) -> Result<bool, FindError> {
        if self.is_quick(text.len()) {
            return Ok(self.regex()?.is_match(text));
        }
        Ok(self.matches(text).next(deadline)?.is_some())
    }

    /// The matches in their order, which do not overlap.
    pub fn matches<'s, 't>(&'s self, text: &'t [u8]) -> Matches<'s, 't> {
        let way = Way::Windows(Window { end: 0, next: 0 });
        Matches { searcher: self, text, at: 0, last_end: None, way }
    }

    pub fn has_groups(&self) -> bool {
        self.groups() > 0
    }

    fn groups(&self) -> usize {
        self.compiled.hir.properties().explicit_captures_len()
    }

    /// The place of a group in the first match. For the number 0 it is the first
    /// group that is not empty.
    pub fn group(
        &self,
        text: &[u8],
        number: usize,
        deadline: &Deadline,
    ) -> Result<Option<Range<usize>>, FindError> {
        let numbers = if number == 0 { 1..=self.groups() } else { number..=number };
        // Each group takes more time.
        if self.is_quick(text.len().saturating_mul(1 + self.groups())) {
            let regex = self.regex()?;
            let mut groups = regex.create_captures();
            regex.captures(text, &mut groups);
            let mut found = numbers.filter_map(|number| groups.get_group(number));
            return Ok(found.find(|group| !group.is_empty()).map(|group| group.range()));
        }
        let Some(whole) = self.matches(text).next(deadline)? else { return Ok(None) };
        self.steps()?.group(text, whole, numbers, deadline)
    }

    fn is_quick(&self, len: usize) -> bool {
        self.compiled.cost.saturating_mul(len) <= WORK
    }

    /// The window that begins at `at`, if there is one.
    fn window(&self, text: &[u8], at: usize) -> Option<Window> {
        let Compiled { cost, lines, rare, rare_count, .. } = *self.compiled;
        if self.is_quick(text.len() - at) {
            return Some(Window { end: text.len(), next: text.len() + 1 });
        }
        // A match cannot have all bytes from `next` to `end`. The next window has them
        // again, so there must not be too many.
        let len = WORK / cost;
        let next = at + len;
        let behind = &text[next..text.len().min(next + len / 2)];
        let by_lines = lines.and_then(|lines| {
            memchr_iter(b'\n', behind).filter(|&i| i > 0 && behind[i - 1] != b'\\').nth(lines)
        });
        let last = by_lines
            .or_else(|| (0..behind.len()).filter(|&i| rare.has(behind[i])).nth(rare_count))?;
        Some(Window { end: next + last + 1, next: next + 1 })
    }

    /// The way to search `len` bytes that do not begin with a window. A quick search
    /// reads some 500 MB in a second, and can come to a new state some 10,000 times
    /// before it gives up.
    fn without_windows(&self, len: usize) -> Result<Way, FindError> {
        let steps = self.steps()?;
        if len > 10 * WORK || self.compiled.cost > WORK / 5000 {
            return Ok(steps.slowly());
        }
        Ok(Way::Quick(steps.quick_cache()))
    }

    fn regex(&self) -> Result<&Regex, FindError> {
        let new = || {
            let config = meta::Config::new()
                .utf8_empty(false)
                .nfa_size_limit(Some(self.pattern.size_limit))
                .hybrid_cache_capacity(self.pattern.cache_size());
            meta::Builder::new().configure(config).build_from_hir(&self.compiled.hir).ok()
        };
        self.compiled.regex.get_or_init(new).as_ref().ok_or_else(|| too_large(self.owner))
    }

    fn steps(&self) -> Result<&Steps, FindError> {
        let new = || Steps::new(self.pattern, &self.compiled);
        self.compiled.steps.get_or_init(new).as_ref().ok_or_else(|| too_large(self.owner))
    }
}

/// A part of a text for one search of the engine.
///
/// A match that begins before `next` has no way to go on behind `end`. The engine
/// also sees the bytes around the window, so it finds this match as it would in the
/// whole text.
#[derive(Clone, Copy)]
struct Window {
    end: usize,
    next: usize,
}

/// See [`Searcher::matches`].
pub(crate) struct Matches<'s, 't> {
    searcher: &'s Searcher<'s>,
    text: &'t [u8],
    at: usize,
    last_end: Option<usize>,
    way: Way,
}

/// How to search. A search begins with the first way and goes on with the next one
/// where a way has no answer.
enum Way {
    Windows(Window),
    /// The memory of [`Steps::quick`].
    Quick(hybrid::regex::Cache),
    /// The memory of [`Steps::forward`] and [`Steps::reverse`].
    Steps(Cache, Cache),
}

impl Matches<'_, '_> {
    pub fn next(&mut self, deadline: &Deadline) -> Result<Option<Range<usize>>, FindError> {
        let mut found = self.find(deadline)?;
        // An empty match right behind the last one does not count.
        if found.as_ref().is_some_and(|m| m.is_empty() && Some(m.end) == self.last_end) {
            self.at += 1;
            found = self.find(deadline)?;
        }
        if let Some(found) = &found {
            self.at = found.end;
            self.last_end = Some(found.end);
        }
        Ok(found)
    }

    /// Finds the first match at or after `self.at`.
    fn find(&mut self, deadline: &Deadline) -> Result<Option<Range<usize>>, FindError> {
        let Matches { searcher, text, mut at, .. } = *self;
        let shortest = searcher.compiled.hir.properties().minimum_len().unwrap_or(0);
        while at + shortest <= text.len() {
            deadline.check()?;
            match &mut self.way {
                Way::Windows(window) => {
                    if at >= window.next {
                        let Some(new) = searcher.window(text, at) else {
                            self.way = searcher.without_windows(text.len() - at)?;
                            continue;
                        };
                        *window = new;
                    }
                    let input = Input::new(text).range(at..window.end);
                    match searcher.regex()?.find(input) {
                        Some(found) if found.start() < window.next => {
                            return Ok(Some(found.range()));
                        }
                        _ => at = window.next,
                    }
                }
                Way::Quick(cache) => {
                    let steps = searcher.steps()?;
                    match steps.quick.try_search(cache, &Input::new(text).range(at..)) {
                        Ok(found) => return Ok(found.map(|found| found.range())),
                        Err(_) => self.way = steps.slowly(),
                    }
                }
                Way::Steps(forward, reverse) => {
                    let steps = searcher.steps()?;
                    let Some(end) = steps.end(forward, text, at, deadline)? else { break };
                    return Ok(Some(steps.start(reverse, text, at..end, deadline)?..end));
                }
            }
        }
        Ok(None)
    }
}

impl Drop for Matches<'_, '_> {
    fn drop(&mut self) {
        let used = std::mem::replace(&mut self.way, Way::Windows(Window { end: 0, next: 0 }));
        if let Way::Quick(cache) = used {
            if let Ok(steps) = self.searcher.steps() {
                steps.unused.lock().unwrap_or_else(PoisonError::into_inner).push(cache);
            }
        }
    }
}

/// A search that can stop at each byte.
///
/// It does what the `regex` engine does with its lazy automata, but not what makes
/// that faster. The groups come from a simulation of the NFA.
#[derive(Debug)]
struct Steps {
    /// The same automata as below. They cannot stop, but give up when their memory
    /// is full.
    quick: hybrid::regex::Regex,
    /// The memory of finished searches with `quick`. The next one is faster with it.
    unused: Mutex<Vec<hybrid::regex::Cache>>,
    cache_size: usize,
    /// Finds the end of a match.
    forward: DFA,
    /// Finds the start of a match from its end.
    reverse: DFA,
    prefilter: Option<Prefilter>,
    /// How many bytes to read between two looks at the clock.
    pace: usize,
}

const NEVER_GIVES_UP: &str = "no pattern has a Unicode word boundary, and the cache has no limit \
                              for how often it is cleared";

impl Steps {
    fn new(pattern: &Pattern, compiled: &Compiled) -> Option<Steps> {
        let &Compiled { ref hir, cost, .. } = compiled;
        let prefilter = Prefilter::from_hir_prefix(MatchKind::LeftmostFirst, hir);
        let automaton = |reverse: bool, prefilter: Option<Prefilter>| {
            let (captures, kind) = if reverse {
                (WhichCaptures::None, MatchKind::All)
            } else {
                (WhichCaptures::All, MatchKind::LeftmostFirst)
            };
            let config = thompson::Config::new()
                .utf8(false)
                .reverse(reverse)
                .which_captures(captures)
                .nfa_size_limit(Some(pattern.size_limit));
            let nfa = NFA::compiler().configure(config).build_from_hir(hir).ok()?;
            let config = DFA::config()
                .match_kind(kind)
                .prefilter(prefilter)
                .cache_capacity(pattern.cache_size())
                .skip_cache_capacity_check(true);
            DFA::builder().configure(config).build_from_nfa(nfa).ok()
        };
        let forward = automaton(false, prefilter.clone())?;
        let reverse = automaton(true, None)?;
        let quick = |dfa: &DFA| {
            let config = dfa.get_config().clone().minimum_cache_clear_count(Some(0));
            DFA::builder().configure(config).build_from_nfa(dfa.get_nfa().clone()).ok()
        };
        Some(Steps {
            quick: hybrid::regex::Builder::new()
                .build_from_dfas(quick(&forward)?, quick(&reverse)?),
            unused: Mutex::default(),
            cache_size: pattern.cache_size(),
            forward,
            reverse,
            prefilter,
            pace: (WORK / 10 / cost).clamp(1, 10_000),
        })
    }

    /// Memory for `quick` with room for more states.
    fn quick_cache(&self) -> hybrid::regex::Cache {
        let cache = self.unused.lock().unwrap_or_else(PoisonError::into_inner).pop();
        let mut cache = cache.unwrap_or_else(|| self.quick.create_cache());
        if cache.memory_usage() > self.cache_size / 2 {
            self.quick.reset_cache(&mut cache);
        }
        cache
    }

    fn slowly(&self) -> Way {
        Way::Steps(self.forward.create_cache(), self.reverse.create_cache())
    }

    /// The end of the first match at or after `at`.
    fn end(
        &self,
        cache: &mut Cache,
        text: &[u8],
        mut at: usize,
        deadline: &Deadline,
    ) -> Result<Option<usize>, FindError> {
        let dfa = &self.forward;
        let start = |cache: &mut Cache, at: usize| {
            dfa.start_state_forward(cache, &Input::new(text).range(at..)).expect(NEVER_GIVES_UP)
        };
        let mut state = start(cache, at);
        let mut end = None;
        let mut pause = at;
        while at < text.len() {
            if at >= pause {
                deadline.check()?;
                pause = at + self.pace;
            }
            // No match has begun here, so that the search can go to the next place
            // where one can.
            if state.is_start() && end.is_none() {
                if let Some(prefilter) = &self.prefilter {
                    match prefilter.find(text, (at..text.len()).into()) {
                        None => return Ok(None),
                        Some(place) if place.start > at => {
                            at = place.start;
                            state = start(cache, at);
                        }
                        Some(_) => {}
                    }
                }
            }
            state = dfa.next_state(cache, state, text[at]).expect(NEVER_GIVES_UP);
            // The automaton tells a match one byte late.
            if state.is_match() {
                end = Some(at);
            } else if state.is_dead() {
                return Ok(end);
            }
            at += 1;
        }
        state = dfa.next_eoi_state(cache, state).expect(NEVER_GIVES_UP);
        Ok(if state.is_match() { Some(at) } else { end })
    }

    /// The start of the match that ends where `range` does, and begins in it.
    fn start(
        &self,
        cache: &mut Cache,
        text: &[u8],
        range: Range<usize>,
        deadline: &Deadline,
    ) -> Result<usize, FindError> {
        let dfa = &self.reverse;
        let input = Input::new(text).range(range.clone()).anchored(Anchored::Yes);
        let mut state = dfa.start_state_reverse(cache, &input).expect(NEVER_GIVES_UP);
        let mut start = range.end;
        for at in range.clone().rev() {
            if (range.end - at) % self.pace == 0 {
                deadline.check()?;
            }
            state = dfa.next_state(cache, state, text[at]).expect(NEVER_GIVES_UP);
            if state.is_match() {
                start = at + 1;
            } else if state.is_dead() {
                return Ok(start);
            }
        }
        state = match range.start.checked_sub(1) {
            Some(before) => dfa.next_state(cache, state, text[before]),
            None => dfa.next_eoi_state(cache, state),
        }
        .expect(NEVER_GIVES_UP);
        Ok(if state.is_match() { range.start } else { start })
    }

    /// The place of the first of these groups in the match `whole` that is not empty.
    fn group(
        &self,
        text: &[u8],
        whole: Range<usize>,
        numbers: RangeInclusive<usize>,
        deadline: &Deadline,
    ) -> Result<Option<Range<usize>>, FindError> {
        // A state needs memory for each group, so a large pattern takes more rounds.
        let at_once = (1_000_000 / self.forward.get_nfa().states().len()).clamp(1, 16);
        for first in numbers.clone().step_by(at_once) {
            let end = (first + at_once).min(numbers.end() + 1);
            let slots = self.slots(text, whole.clone(), 2 * first..2 * end, deadline)?;
            if let Some(group) = slots.chunks_exact(2).find(|group| group[0] < group[1]) {
                return Ok(Some(group[0] - 1..group[1] - 1));
            }
        }
        Ok(None)
    }

    /// Where groups start and end in the match `whole`, plus one. It is 0 for a group
    /// that is not there. Group `n` has the slots `2 * n` and `2 * n + 1`.
    fn slots(
        &self,
        text: &[u8],
        whole: Range<usize>,
        wanted: Range<usize>,
        deadline: &Deadline,
    ) -> Result<Vec<usize>, FindError> {
        let nfa = self.forward.get_nfa();
        let mut now = Threads::new(nfa, wanted.clone());
        let mut next = Threads::new(nfa, wanted.clone());
        let mut slots = vec![0; wanted.len()];
        let mut found = slots.clone();
        now.add(nfa, text, whole.start, nfa.start_anchored(), &mut slots);
        for at in whole.start..=whole.end {
            if at % self.pace == 0 {
                deadline.check()?;
            }
            for &id in &now.states {
                let to = match nfa.state(id) {
                    State::ByteRange { trans } => trans.matches(text, at).then_some(trans.next),
                    State::Sparse(transitions) => transitions.matches(text, at),
                    State::Dense(transitions) => transitions.matches(text, at),
                    State::Match { .. } => {
                        // The threads behind this one have a lower priority.
                        found.copy_from_slice(now.slots(id));
                        break;
                    }
                    _ => None,
                };
                if let Some(to) = to {
                    slots.copy_from_slice(now.slots(id));
                    next.add(nfa, text, at + 1, to, &mut slots);
                }
            }
            std::mem::swap(&mut now, &mut next);
            next.states.clear();
        }
        Ok(found)
    }
}

/// The states that a simulation of an NFA is in, the most important one first.
struct Threads {
    states: Vec<StateID>,
    /// Where a state is in `states`, if it is there. Otherwise the number has no
    /// meaning.
    index: Vec<usize>,
    /// The slots to follow.
    wanted: Range<usize>,
    /// The `wanted` slots of each state that reads a byte or ends the match.
    slots: Vec<usize>,
    waiting: Vec<Step>,
}

/// What [`Threads::add`] still has to do, the next step last.
enum Step {
    Go(StateID),
    /// Give a slot the value back that it had on the way to the next states.
    Restore(usize, usize),
}

impl Threads {
    fn new(nfa: &NFA, wanted: Range<usize>) -> Threads {
        let len = nfa.states().len();
        Threads {
            states: Vec::with_capacity(len),
            index: vec![0; len],
            slots: vec![0; len * wanted.len()],
            wanted,
            waiting: Vec::new(),
        }
    }

    fn slots(&self, id: StateID) -> &[usize] {
        &self.slots[id.as_usize() * self.wanted.len()..][..self.wanted.len()]
    }

    /// Goes to a state and to all that follow from it without another byte. `slots`
    /// is the same again at the end.
    fn add(&mut self, nfa: &NFA, text: &[u8], at: usize, id: StateID, slots: &mut [usize]) {
        self.waiting.push(Step::Go(id));
        while let Some(step) = self.waiting.pop() {
            let id = match step {
                Step::Go(id) => id,
                Step::Restore(i, value) => {
                    slots[i] = value;
                    continue;
                }
            };
            if self.states.get(self.index[id]) == Some(&id) {
                continue;
            }
            self.index[id] = self.states.len();
            self.states.push(id);
            match nfa.state(id) {
                State::Look { look, next } => {
                    if nfa.look_matcher().matches(*look, text, at) {
                        self.waiting.push(Step::Go(*next));
                    }
                }
                State::Union { alternates } => {
                    self.waiting.extend(alternates.iter().rev().map(|&id| Step::Go(id)));
                }
                State::BinaryUnion { alt1, alt2 } => {
                    self.waiting.extend([Step::Go(*alt2), Step::Go(*alt1)]);
                }
                State::Capture { next, slot, .. } => {
                    if self.wanted.contains(&slot.as_usize()) {
                        let i = slot.as_usize() - self.wanted.start;
                        self.waiting.push(Step::Restore(i, slots[i]));
                        slots[i] = at + 1;
                    }
                    self.waiting.push(Step::Go(*next));
                }
                _ => {
                    let len = slots.len();
                    self.slots[id.as_usize() * len..][..len].copy_from_slice(slots);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::iter;
    use std::time::Duration;

    use super::*;

    /// A linear congruential generator.
    struct Random(u64);

    impl Random {
        fn below(&mut self, limit: usize) -> usize {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (self.0 >> 33) as usize % limit
        }

        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }

        fn text(&mut self, len: usize) -> String {
            // Most texts have long runs of a few characters.
            let all = ["a", "b", "c", " ", "\"", "\\", "\n", "\\\n", "é"];
            let few = [self.pick(&all), self.pick(&all), self.pick(&all)];
            (0..len)
                .map(|_| if self.below(8) == 0 { self.pick(&all) } else { self.pick(&few) })
                .collect()
        }

        fn pattern(&mut self, depth: usize) -> String {
            const ATOMS: [&str; 19] = [
                "a",
                "b",
                "ab",
                "\"",
                "\\\\",
                "\n",
                "é",
                "[ab]",
                "[^a]",
                "[^\"\n]",
                "[^\"\\\\\n]",
                "\\\\[^\"]",
                ".",
                "(?s:.)",
                "[ \n]",
                "^",
                "$",
                "(?-u:\\b)",
                "(?m:$)",
            ];
            const TIMES: [&str; 9] = ["*", "+", "?", "*?", "+?", "{2}", "{0,3}", "{2,}", "{1,4}?"];
            match if depth == 0 { 0 } else { self.below(6) } {
                0 | 1 => self.pick(&ATOMS).to_owned(),
                2 => format!("(?:{}){}", self.pattern(depth - 1), self.pick(&TIMES)),
                3 => format!("(?:{}|{})", self.pattern(depth - 1), self.pattern(depth - 1)),
                4 => format!("({})", self.pattern(depth - 1)),
                _ => format!("{}{}", self.pattern(depth - 1), self.pattern(depth - 1)),
            }
        }
    }

    #[test]
    fn every_way_to_search_finds_the_same() {
        let deadline = Deadline::after(Duration::MAX);
        let mut random = Random(1);
        let mut windows = 0;
        for _ in 0..4000 {
            let source = random.pattern(5);
            let pattern = Pattern::new(source.clone().into(), 1 << 24, None);
            let searcher = pattern.get(&source).unwrap();
            let (regex, steps) = (searcher.regex().unwrap(), searcher.steps().unwrap());
            let len = random.below(400);
            let text = random.text(len);
            let text = text.as_bytes();
            let expected: Vec<_> = regex.find_iter(text).map(|found| found.range()).collect();
            let ways = [
                Way::Windows(Window { end: 0, next: 0 }),
                Way::Quick(steps.quick.create_cache()),
                steps.slowly(),
            ];
            for way in ways {
                let mut matches = searcher.matches(text);
                matches.way = way;
                let mut found = Vec::new();
                while let Some(range) = matches.next(&deadline).unwrap() {
                    found.push(range);
                    windows +=
                        usize::from(matches!(matches.way, Way::Windows(w) if w.end < text.len()));
                }
                assert_eq!(found, expected, "{source:?} in {:?}", text.escape_ascii().to_string());
            }
            assert_eq!(searcher.is_match(text, &deadline), Ok(!expected.is_empty()), "{source:?}");
            let mut groups = regex.create_captures();
            regex.captures(text, &mut groups);
            let last = searcher.groups();
            for numbers in (0..=last).map(|number| number..=number).chain(iter::once(1..=last)) {
                let Some(whole) = expected.first() else { break };
                let mut groups = numbers.clone().filter_map(|number| groups.get_group(number));
                let expected = groups.find(|group| !group.is_empty()).map(|group| group.range());
                let found = steps.group(text, whole.clone(), numbers.clone(), &deadline).unwrap();
                assert_eq!(found, expected, "groups {numbers:?} of {source:?}");
            }
        }
        assert!(windows > 1000, "{windows}");
    }
}
