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

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::ops::{Range, RangeInclusive};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};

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
use regex_syntax::utf8::Utf8Sequences;

use crate::clock::{Deadline, count_work};
use crate::config::Str;
use crate::find::FindError;
use crate::rule_file;

/// The largest [`cost`] times bytes for the engine between two looks at the clock. It
/// takes about 0.1 seconds at worst. The unit tests of this module have short texts.
const WORK: usize = if cfg!(test) { 500 } else { 8_000_000 };

/// The largest [`rule_file::parts`] times groups for the engine to look for groups. It
/// needs up to 32 bytes for each. [`Steps::group`] needs less.
const MAX_ENGINE_GROUPS: usize = 1_000_000;

/// A regular expression that is compiled when it is used.
#[derive(Debug)]
pub(crate) struct Pattern {
    source: Str,
    shelf: Arc<Shelf>,
    /// The way to `compiled` without a look at the shelf.
    last: RwLock<Weak<Compiled>>,
}

/// Compiled patterns, but not all: those of many rules would need gigabytes.
#[derive(Debug)]
pub(crate) struct Shelf {
    /// The largest compiled size of one pattern, in bytes.
    size_limit: usize,
    /// The largest `bytes` when no search runs.
    max_bytes: usize,
    /// The sum of [`Compiled::bytes`], also of dropped patterns that a search still has.
    bytes: Arc<AtomicUsize>,
    kept: Mutex<Kept>,
}

#[derive(Debug, Default)]
struct Kept {
    compiled: HashMap<Str, Arc<Compiled>>,
    /// The first one is the next that [`Shelf::make_room`] looks at.
    order: VecDeque<Str>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shelf {
    pub fn new(size_limit: usize, max_bytes: usize) -> Arc<Shelf> {
        Arc::new(Shelf { size_limit, max_bytes, bytes: Arc::default(), kept: Mutex::default() })
    }

    fn get(&self, source: &Str) -> Option<Arc<Compiled>> {
        if let Some(compiled) = lock(&self.kept).compiled.get(source) {
            return Some(Arc::clone(compiled));
        }
        let new = Arc::new(Compiled::new(source, &self.bytes)?);
        let mut kept = lock(&self.kept);
        if let Some(compiled) = kept.compiled.get(source) {
            // Another thread was faster.
            return Some(Arc::clone(compiled));
        }
        kept.compiled.insert(source.clone(), Arc::clone(&new));
        kept.order.push_back(source.clone());
        Some(new)
    }

    /// Drops patterns that were not used for a while until the others fit. When there
    /// is none, the one of `source` goes, which has just grown.
    ///
    /// Many texts need the same rules in the same order. Without the oldest one, each
    /// would be gone right before its next use.
    fn make_room(&self, source: &Str) {
        let mut kept = lock(&self.kept);
        let mut over = self.bytes.load(Relaxed).saturating_sub(self.max_bytes);
        // The last one stays, whatever its size. Otherwise each search would compile
        // it again.
        while over > 0 && kept.order.len() > 1 {
            if kept.compiled[&kept.order[0]].is_used.swap(false, Relaxed) {
                kept.order.rotate_left(1);
                kept.order.retain(|other| other != source);
                kept.compiled.remove(source);
                return;
            }
            let old = kept.order.pop_front().and_then(|old| kept.compiled.remove(&old));
            over = over.saturating_sub(old.map_or(0, |old| old.bytes.load(Relaxed)));
        }
    }

    /// The memory for the states that a search has seen. A search can fill it
    /// whatever the size of the pattern, so it has to be small for a rule file with
    /// many rules.
    fn cache_size(&self) -> usize {
        self.size_limit >> 5
    }
}

/// The memory of finished searches, with the bytes that [`Compiled::bytes`] has for each.
type Unused<T> = Mutex<Vec<(T, usize)>>;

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
    /// The memory of searches with `regex`, each at the [`place`] of its thread. A
    /// search is slower with memory that another processor core has used.
    /// It is too large to move for each one.
    unused: [Unused<Box<meta::Cache>>; 8],
    steps: OnceLock<Option<Steps>>,
    /// Whether a search has used it since the last look of [`Shelf::make_room`].
    is_used: AtomicBool,
    /// About how much memory this needs, with the memory of searches.
    bytes: AtomicUsize,
    /// [`Shelf::bytes`].
    all_bytes: Arc<AtomicUsize>,
}

/// The place of this thread in [`Compiled::unused`].
fn place() -> usize {
    static THREADS: AtomicUsize = AtomicUsize::new(0);
    thread_local!(static PLACE: usize = THREADS.fetch_add(1, Relaxed) % 8);
    PLACE.with(|place| *place)
}

impl Pattern {
    pub fn new(source: Str, shelf: Arc<Shelf>) -> Pattern {
        Pattern { source, shelf, last: RwLock::default() }
    }

    /// Prepares the pattern. `owner` is the rule that an error names.
    pub fn get<'p>(&'p self, owner: &'p str) -> Result<Searcher<'p>, FindError> {
        let last = self.last.read().unwrap_or_else(PoisonError::into_inner).upgrade();
        let compiled = match last {
            Some(compiled) => compiled,
            None => {
                let compiled = self.shelf.get(&self.source).ok_or_else(|| too_large(owner))?;
                *self.last.write().unwrap_or_else(PoisonError::into_inner) =
                    Arc::downgrade(&compiled);
                compiled
            }
        };
        // Most of the time it is, and threads can share the value then.
        if !compiled.is_used.load(Relaxed) {
            compiled.is_used.store(true, Relaxed);
        }
        Ok(Searcher { pattern: self, compiled, owner, cache: RefCell::default() })
    }
}

impl Compiled {
    fn new(source: &str, all_bytes: &Arc<AtomicUsize>) -> Option<Compiled> {
        let ast = Parser::new().parse(source).ok()?;
        let mut translator = TranslatorBuilder::new().utf8(false).build();
        let hir = translator.translate(source, &ast).ok()?;
        let rare = Bytes::endless(&hir).except();
        let parts = rule_file::parts(&ast);
        let compiled = Compiled {
            parts,
            cost: cost(&hir),
            lines: (!has_endless_lines(&hir, false)).then(|| Bytes::NEWLINE.count(&hir)),
            rare,
            rare_count: rare.count(&hir),
            hir,
            regex: OnceLock::new(),
            unused: Default::default(),
            steps: OnceLock::new(),
            is_used: AtomicBool::new(true),
            bytes: AtomicUsize::new(0),
            all_bytes: Arc::clone(all_bytes),
        };
        // What the engine does not count is less than 32 KB for a small pattern.
        compiled.count(0, (32 << 10) + 64 * parts);
        Some(compiled)
    }

    /// Counts `after` bytes for something that had `before`.
    fn count(&self, before: usize, after: usize) {
        if before != after {
            // Both wrap around, so that this can also be less than 0.
            let more = after.wrapping_sub(before);
            self.bytes.fetch_add(more, Relaxed);
            self.all_bytes.fetch_add(more, Relaxed);
        }
    }

    /// Keeps the memory of a finished search for another one, if there is room.
    fn keep<T>(
        &self,
        shelf: &Shelf,
        unused: &Unused<T>,
        (memory, before): (T, usize),
        after: usize,
    ) {
        self.count(before, after);
        // The rest is for patterns, which take longer to make.
        if self.all_bytes.load(Relaxed) > shelf.max_bytes / 8 * 7 {
            return self.count(after, 0);
        }
        lock(unused).push((memory, after));
    }
}

impl Drop for Compiled {
    fn drop(&mut self) {
        self.all_bytes.fetch_sub(*self.bytes.get_mut(), Relaxed);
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
                // The NFA has states of its own for each sequence of bytes that is not
                // ASCII. A class such as `\pL` has hundreds. The few of `.` or `[^a]`
                // take little time.
                let wide = ranges.clone().filter(|range| !range.end().is_ascii());
                let sequences = wide.flat_map(|r| Utf8Sequences::new(r.start(), r.end()));
                self.all += times * sequences.skip(12).count() as i64;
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
                let times = times.saturating_mul(more.into()).min(1 << 32);
                // The NFA has states between the bytes for these, which take time too.
                // Around a class or a word they count with its bytes.
                if !matches!(repetition.sub.kind(), HirKind::Class(_) | HirKind::Literal(_)) {
                    self.all += 8 * times;
                }
                self.add(&repetition.sub, times);
            }
            HirKind::Capture(capture) => {
                self.all += 16 * times;
                self.add(&capture.sub, times);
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
    /// Is there after the first search of the engine.
    cache: RefCell<Option<(Box<meta::Cache>, usize)>>,
}

impl Drop for Searcher<'_> {
    fn drop(&mut self) {
        if let Some(cache) = self.cache.take() {
            let bytes = cache.0.memory_usage();
            let unused = &self.compiled.unused[place()];
            self.compiled.keep(&self.pattern.shelf, unused, cache, bytes);
        }
    }
}

impl Searcher<'_> {
    pub fn is_match(&self, text: &[u8], deadline: &Deadline) -> Result<bool, FindError> {
        count_work(text.len());
        if self.is_quick(text.len()) {
            return self.engine(|regex, cache| regex.is_match_with(cache, &Input::new(text)));
        }
        Ok(self.matches(text).next(deadline)?.is_some())
    }

    /// The matches in their order, which do not overlap.
    pub fn matches<'s, 't>(&'s self, text: &'t [u8]) -> Matches<'s, 't> {
        let way = Way::Windows(Window { end: 0, next: 0 });
        Matches { searcher: self, text, at: 0, later: Vec::new(), last_end: None, way }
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
        count_work(text.len());
        let numbers = if number == 0 { 1..=self.groups() } else { number..=number };
        // Each group takes more time.
        if self.engine_has_groups() && self.is_quick(text.len().saturating_mul(1 + self.groups())) {
            let groups = self.engine(|regex, cache| {
                let mut groups = regex.create_captures();
                regex.search_captures_with(cache, &Input::new(text), &mut groups);
                groups
            })?;
            let mut found = numbers.filter_map(|number| groups.get_group(number));
            return Ok(found.find(|group| !group.is_empty()).map(|group| group.range()));
        }
        let Some(whole) = self.matches(text).next(deadline)? else { return Ok(None) };
        self.steps()?.group(text, whole, numbers, deadline)
    }

    fn engine_has_groups(&self) -> bool {
        self.compiled.parts.saturating_mul(self.groups()) <= MAX_ENGINE_GROUPS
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
        let unused = lock(&steps.unused).pop();
        let mut cache = unused.map_or_else(
            || steps.quick.create_cache(),
            |(cache, bytes)| {
                self.compiled.count(bytes, 0);
                cache
            },
        );
        // It needs room for more states.
        if cache.memory_usage() > self.pattern.shelf.cache_size() / 2 {
            steps.quick.reset_cache(&mut cache);
        }
        Ok(Way::Quick(cache))
    }

    /// Runs a search of the engine.
    fn engine<T>(&self, run: impl FnOnce(&Regex, &mut meta::Cache) -> T) -> Result<T, FindError> {
        let regex = self.regex()?;
        let new = || {
            // With little room, the memory of another thread is better than more memory.
            let Shelf { bytes, max_bytes, .. } = &*self.pattern.shelf;
            let places = if bytes.load(Relaxed) > max_bytes / 2 { 8 } else { 1 };
            let mut unused = self.compiled.unused.iter().cycle().skip(place()).take(places);
            let found = unused.find_map(|unused| lock(unused).pop());
            found.unwrap_or_else(|| (Box::new(regex.create_cache()), 0))
        };
        let mut cache = self.cache.borrow_mut();
        Ok(run(regex, &mut cache.get_or_insert_with(new).0))
    }

    fn regex(&self) -> Result<&Regex, FindError> {
        let new = || {
            let shelf = &self.pattern.shelf;
            let captures =
                if self.engine_has_groups() { WhichCaptures::All } else { WhichCaptures::Implicit };
            let config = meta::Config::new()
                .utf8_empty(false)
                .which_captures(captures)
                .nfa_size_limit(Some(shelf.size_limit))
                .hybrid_cache_capacity(shelf.cache_size());
            let regex = meta::Builder::new().configure(config).build_from_hir(&self.compiled.hir);
            let regex = regex.ok()?;
            self.count_new(regex.memory_usage());
            Some(regex)
        };
        self.compiled.regex.get_or_init(new).as_ref().ok_or_else(|| too_large(self.owner))
    }

    fn steps(&self) -> Result<&Steps, FindError> {
        let new = || {
            let steps = Steps::new(&self.pattern.shelf, &self.compiled)?;
            // `quick` shares the NFAs.
            let nfas = [steps.forward.get_nfa(), steps.reverse.get_nfa()];
            self.count_new(nfas.map(NFA::memory_usage).iter().sum());
            Some(steps)
        };
        self.compiled.steps.get_or_init(new).as_ref().ok_or_else(|| too_large(self.owner))
    }

    fn count_new(&self, bytes: usize) {
        self.compiled.count(0, bytes);
        self.pattern.shelf.make_room(&self.pattern.source);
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
    /// More places to search from, none before `at`. See [`Matches::also_from`].
    later: Vec<usize>,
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
            // From a place up to its start, a search finds the same match.
            self.later.retain(|&at| at > found.start);
            if let Some(first) = self.later.iter_mut().min().filter(|first| **first < found.end) {
                std::mem::swap(first, &mut self.at);
            }
        }
        Ok(found)
    }

    /// Looks for matches from here too, a place behind the start of the last match. The
    /// search from the end of that match goes on as if there were no other one.
    pub fn also_from(&mut self, at: usize) {
        self.later.push(self.at.max(at));
        self.at = self.at.min(at);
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
                    match searcher.engine(|regex, cache| regex.search_with(cache, &input))? {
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
                let Searcher { pattern, compiled, .. } = self.searcher;
                let bytes = cache.memory_usage();
                compiled.keep(&pattern.shelf, &steps.unused, (cache, 0), bytes);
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
    unused: Unused<hybrid::regex::Cache>,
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
    fn new(shelf: &Shelf, compiled: &Compiled) -> Option<Steps> {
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
                .nfa_size_limit(Some(shelf.size_limit));
            let nfa = NFA::compiler().configure(config).build_from_hir(hir).ok()?;
            let config = DFA::config()
                .match_kind(kind)
                .prefilter(prefilter)
                .cache_capacity(shelf.cache_size())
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
            forward,
            reverse,
            prefilter,
            pace: (WORK / 10 / cost).clamp(1, 10_000),
        })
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
            count_work(1);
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
    use crate::clock::WORK;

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

    /// A search can read far ahead before it knows where a match ends, and has to read
    /// the same again for the next one.
    #[test]
    fn no_built_in_rule_reads_far_behind_its_matches() {
        let deadline = Deadline::after(Duration::MAX);
        let filter = crate::Filter::builtin();
        for rule in &filter.rules {
            let Some(pattern) = &rule.regex else { continue };
            let searcher = pattern.get(&rule.id).unwrap();
            let own = secret_filter_fake::fake(&rule.id, 1).text;
            let open = ["token=\"a ", "token: \"1 ", "token=`", "x://a:b", "key: "];
            for piece in iter::once(&*own).chain(open) {
                let piece = piece.replace('\n', " ") + " ";
                let work = |len: usize| {
                    let text = piece.repeat(len / piece.len() + 1);
                    let mut matches = searcher.matches(text.as_bytes());
                    matches.way = searcher.steps().unwrap().slowly();
                    WORK.set(0);
                    while matches.next(&deadline).unwrap().is_some() {}
                    WORK.get() as f64 / text.len() as f64
                };
                let (short, long) = (work(2_000), work(8_000));
                assert!(long < 1.5 * short + 1.0, "{}, {piece:?}: {short} {long}", rule.id);
            }
        }
    }

    #[test]
    fn a_shelf_compiles_only_what_does_not_fit() {
        let deadline = Deadline::after(Duration::MAX);
        let shelf = Shelf::new(1 << 24, 4 << 20);
        let patterns = |numbers: Range<usize>| -> Vec<_> {
            let source = |i| format!("[a-z]{{5}}{i}#").into();
            numbers.map(|i| Pattern::new(source(i), Arc::clone(&shelf))).collect()
        };
        // Uses each pattern for eight searches at once, and counts those it had to compile.
        let compiled = |patterns: &[Pattern]| {
            let mut compiled = 0;
            for pattern in patterns {
                compiled += usize::from(!lock(&shelf.kept).compiled.contains_key(&pattern.source));
                let searchers = [(); 8].map(|()| pattern.get("a").unwrap());
                let text = pattern.source.replace("[a-z]{5}", "aaaaaa");
                for searcher in &searchers {
                    let end = Some(1..text.len());
                    assert_eq!(searcher.matches(text.as_bytes()).next(&deadline), Ok(end));
                }
                drop(searchers);
                let kept = lock(&shelf.kept);
                let sum = kept.compiled.values().map(|kept| kept.bytes.load(Relaxed)).sum();
                let bytes = shelf.bytes.load(Relaxed);
                assert_eq!((bytes, kept.order.len()), (sum, kept.compiled.len()));
                assert!(bytes <= 4 << 20, "{bytes}");
            }
            compiled
        };
        let after_a_while = |patterns: &[Pattern]| (0..10).map(|_| compiled(patterns)).last();
        // They fit, but not with the memory of all searches.
        let fitting = patterns(0..90);
        assert_eq!(after_a_while(&fitting), Some(0));
        // Some 110 fit.
        let over = after_a_while(&patterns(100..250));
        assert!(over < Some(75), "{over:?}");
        // Patterns that nobody uses any more make room for others.
        assert_eq!(after_a_while(&fitting), Some(0));
    }

    #[test]
    fn every_way_to_search_finds_the_same() {
        let deadline = Deadline::after(Duration::MAX);
        let mut random = Random(1);
        let mut windows = 0;
        for _ in 0..4000 {
            let source = random.pattern(5);
            let pattern = Pattern::new(source.clone().into(), Shelf::new(1 << 24, 1 << 24));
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
