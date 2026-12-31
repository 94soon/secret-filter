//! Finds every random value that stands within reach of a secret name, not only the one
//! right behind it. A pattern cannot say "and each one after it".
//!
//! Two rules of `rules/nearby.toml` say what a name is. The rest is here:
//!
//! - `value-after-name`: the name with its colon or equals sign. All values in the next
//!   1,000 characters are secrets.
//! - `value-after-longer-name`: a name with other words up to its colon, such as
//!   `Password 2, for the new server:`. It can be the name of something else by its end, so
//!   the reach is 100 characters, and goes on from each value.

use std::ops::Range;
use std::sync::LazyLock;

use regex_automata::meta::Regex;

use crate::clock::Deadline;
use crate::find::FindError;

/// The ids of the two rules, in the order in which they search.
pub(crate) const RULES: [&str; 2] = ["value-after-name", "value-after-longer-name"];

/// Rules that say nothing about what comes after their value: the reach of a longer name
/// goes on behind it, as it does behind a value that no other rule finds.
pub(crate) const REACH_GOES_ON: [&str; 6] = [
    "assigned-option",
    "signature-value",
    "url-token",
    "url-user",
    "value-after-korean-or-japanese-name",
    "web-token-in-base64",
];

const REACH: usize = 1000;
const LONGER_NAME_REACH: usize = 100;

/// How many characters can stand between the word of a longer name and its colon.
const LONGER_NAME: usize = 60;

const SHORTEST: usize = 10;

/// The part of a long value that is enough to say what it is.
const READ: usize = 200;

/// How often small letters, capitals and digits have to take turns in a random value.
const TURNS: usize = 4;

/// Marks that a text puts around a value.
const BEFORE: &[u8] = b"*([{|";
const BEHIND: &[u8] = b"*)]}|.,;:!?";

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("the pattern is constant")
}

/// What has an id that is no secret, and the marks behind it: `Request`, `key id`.
const OBJECT: &str = r#"(?i)(?:(?:^|[^a-z])ids?|(?:key|token|secret|credential)[ _-]?ids?|(?:agent|commit|conversation|event|job|message|request|run|session|task|trace|turn|user|workspace)(?:[ _-]?ids?)?)["'`*_)\]]{0,4}[ \t]*"#;
static ENDS_WITH_OBJECT: LazyLock<Regex> = LazyLock::new(|| regex(&format!("{OBJECT}$")));
/// The same with what stands between a name and its value.
static OF_AN_OBJECT: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r#"{OBJECT}[:：= \t][ \t]*["'`*(\[{{|]{{0,4}}$"#)));
/// The words before `tokens` that a model reads, writes or is billed for.
static OF_A_MODEL: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        "(?i)(?:input|output|prompt|completion|reasoning|thinking|cached?|used|max|min|total|num|remaining|budget)[ _-]?$",
    )
});
static ADDRESS: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^[^0-9A-Za-z]*[a-z][a-z0-9+.-]{0,31}://[^@]*$"));
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)(?:^|[^0-9a-z])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?:[^0-9a-z]|$)")
});
static HEX_KEY: LazyLock<Regex> =
    LazyLock::new(|| regex("(?i)(?:^|[^0-9a-z])[0-9a-f]{32,}(?:[^0-9a-z]|$)"));
/// A word, a name in code (`updatedAt`, `toISOString`, `sha256Of`) or a number.
static PLAIN: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        "^(?:[a-z]{0,20}[0-9]{0,4}(?:(?:[A-Z][a-z]{1,15}|[A-Z]{2,6}[a-z]{2,15})[0-9]{0,4}){0,7}(?:[A-Z]{1,6}[0-9]{0,4})?|[A-Z]{1,20}[0-9]{0,4}|[0-9]{1,8})$",
    )
});

/// The name of a secret, or of something that has one.
pub(crate) struct Name {
    /// The byte behind its colon or equals sign.
    pub end: usize,
    /// Whether it is about tokens, which a model counts.
    pub is_token: bool,
}

/// The end of the longer name whose word is at `word`, or `None` when no colon follows in
/// its sentence, or when it is the name of an object or of a number of tokens.
pub(crate) fn longer_name(text: &[u8], word: Range<usize>) -> Option<Name> {
    let starts_with_token =
        text[word.clone()].get(..5).is_some_and(|start| start.eq_ignore_ascii_case(b"token"));
    let before = &text[word.start.saturating_sub(12)..word.start];
    if starts_with_token && OF_A_MODEL.is_match(before) {
        return None;
    }
    let mut at = word.end;
    for _ in 0..=LONGER_NAME {
        let (c, len) = character(text, at)?;
        let next = || character(text, at + len).map(|(next, _)| next);
        match c {
            ':' | '：' | '=' => {
                let is_object = ENDS_WITH_OBJECT.is_match(&text[word.start..at]);
                let name = Name { end: at + len, is_token: starts_with_token };
                return (!is_object).then_some(name);
            }
            '(' => {
                let mut inside = at + 1;
                for _ in 0..=LONGER_NAME {
                    match character(text, inside)? {
                        ('(' | '\n', _) => return None,
                        (')', _) => break,
                        (_, len) => inside += len,
                    }
                }
                if text.get(inside) != Some(&b')') || inside == at + 1 {
                    return None;
                }
                at = inside + 1;
            }
            '.' | '!' | '?' if next()?.is_whitespace() => return None,
            ')' | '。' | '\n' | '{' | '}' | '<' | '>' | '|' | ';' => return None,
            _ => at += len,
        }
    }
    None
}

/// The character at a place and its length. A byte that is no UTF-8 counts as one.
fn character(text: &[u8], at: usize) -> Option<(char, usize)> {
    let near = text.get(at..text.len().min(at + 4))?;
    let chunk = near.utf8_chunks().next()?;
    Some(
        chunk
            .valid()
            .chars()
            .next()
            .map_or((char::REPLACEMENT_CHARACTER, 1), |c| (c, c.len_utf8())),
    )
}

/// Places in the order of their start, each with the furthest end so far.
pub(crate) struct Places(Vec<(Range<usize>, usize)>);

impl Places {
    pub(crate) fn new(places: impl Iterator<Item = Range<usize>>) -> Self {
        let mut places: Vec<_> = places.map(|place| (place, 0)).collect();
        places.sort_unstable_by_key(|(place, _)| place.start);
        let mut furthest = 0;
        for (place, end) in &mut places {
            furthest = furthest.max(place.end);
            *end = furthest;
        }
        Self(places)
    }

    /// The furthest end of those that start before `at`.
    fn end_before(&self, at: usize) -> usize {
        let count = self.0.partition_point(|(place, _)| place.start < at);
        count.checked_sub(1).map_or(0, |i| self.0[i].1)
    }

    /// Whether one of them has all of `value`.
    pub(crate) fn hold(&self, value: &Range<usize>) -> bool {
        self.end_before(value.start + 1) >= value.end
    }

    /// Whether one of them has a part of `value`.
    pub(crate) fn touch(&self, value: &Range<usize>) -> bool {
        self.end_before(value.end) > value.start
    }
}

/// The places of the other findings.
pub(crate) struct Found {
    pub all: Places,
    /// Those that need no second finding for a value in them.
    pub kept: Places,
    /// Those behind which the reach of a longer name does not go on.
    pub last: Places,
}

/// Calls `report` with each value in reach of `names`, which are in the order of their
/// place. It says whether the value is one.
///
/// A finding can end what is joined to it or be a part of it, and no rule says which. So
/// each piece of a run from its start or the end of a finding to the start of a finding or
/// its end is looked at, also with findings inside. One more finding only adds pieces: it
/// never hides a value of the run that would be found without it.
pub(crate) fn values(
    text: &[u8],
    names: &[Name],
    found: &Found,
    is_longer: bool,
    deadline: &Deadline,
    mut report: impl FnMut(Range<usize>) -> Result<bool, FindError>,
) -> Result<(), FindError> {
    let mut names = names.iter().peekable();
    let mut places = found.all.0.iter().map(|(place, _)| place).peekable();
    // Those that reach into the run.
    let mut inside: Vec<&Range<usize>> = Vec::new();
    let (mut starts, mut ends) = (Vec::new(), Vec::new());
    // Where the reach begins, and whether the name before it counts tokens.
    let mut last: Option<(usize, bool)> = None;
    let limit = if is_longer { LONGER_NAME_REACH } else { REACH };
    // The first name can end inside a run.
    let mut at = names.peek().map_or(text.len(), |name| name.end);
    at -= text[..at].iter().rev().take_while(|b| is_value_character(b)).count();
    let mut count = 0;
    while let Some(run) = next_run(text, at) {
        count += 1;
        if count % 1000 == 0 {
            deadline.check()?;
        }
        at = run.end;
        // A name can end inside the run: `token=value`.
        while let Some(name) = names.next_if(|name| name.end <= run.start) {
            last = Some((name.end, name.is_token));
        }
        let mut start = match last {
            Some((from, _)) if in_reach(text, from, run.start, limit) => run.start,
            _ => run.end,
        };
        while let Some(name) = names.next_if(|name| name.end < run.end) {
            start = start.min(name.end);
            last = Some((name.end, name.is_token));
        }
        if start == run.end {
            continue;
        }
        while let Some(place) = places.next_if(|place| place.start < run.end) {
            inside.push(place);
        }
        inside.retain(|place| place.end > start);
        starts.clear();
        starts.push(start);
        starts.extend(inside.iter().map(|place| place.end).filter(|end| *end < run.end));
        starts.sort_unstable();
        starts.dedup();
        ends.clear();
        ends.extend(inside.iter().map(|place| place.start).filter(|end| *end > start));
        ends.push(run.end);
        ends.dedup();
        // To where the values so far go. What ends before is a part of one.
        let mut done = start;
        for &start in &starts {
            count += 1;
            if count % 1000 == 0 {
                deadline.check()?;
            }
            let mut left = ends.len();
            while left > 0 && ends[left - 1] > start {
                left -= 1;
                let end = ends[left];
                let value = without_marks(text, start..end);
                if value.len() < SHORTEST || !is_longer && end <= done {
                    break;
                }
                if !is_random(&text[value.clone()]) {
                    if value.len() > READ {
                        // The longer pieces read the same.
                        let is_short = |end: &usize| without_marks(text, start..*end).len() <= READ;
                        left = ends[..left].partition_point(|end| *end <= start || is_short(end));
                    }
                    continue;
                }
                let goes_on = is_longer && !found.last.touch(&value);
                if is_longer {
                    let Some((from, counts)) = last else { break };
                    if !in_reach(text, from, value.start, limit)
                        || counts && has_count(text.get(from..value.start).unwrap_or_default())
                    {
                        break;
                    }
                    if is_of_an_object(text, &value) && !found.all.touch(&value) {
                        continue;
                    }
                    if goes_on {
                        last = Some((value.end.max(from), counts));
                    }
                }
                if end > done && !found.kept.hold(&value) && !report(value)? {
                    continue;
                }
                done = done.max(end);
                if goes_on {
                    break;
                }
                // The rest is a part of it, but the reach can go on from there.
                left = ends[..left].partition_point(|end| !found.last.touch(&(start..*end)));
            }
        }
    }
    Ok(())
}

/// The next characters in a row that a value can have, if there are enough of them.
fn next_run(text: &[u8], mut at: usize) -> Option<Range<usize>> {
    loop {
        let start = at + text[at..].iter().position(is_value_character)?;
        let len = text[start..].iter().take_while(|b| is_value_character(b)).count();
        at = start + len;
        if len >= SHORTEST {
            return Some(start..at);
        }
    }
}

/// ASCII without spaces, quotes and what stands around a value.
fn is_value_character(b: &u8) -> bool {
    b.is_ascii_graphic() && !b"\"'`<>\\".contains(b)
}

/// Whether fewer than `limit` characters stand between two places.
fn in_reach(text: &[u8], from: usize, to: usize, limit: usize) -> bool {
    to <= from
        || to - from < 4 * limit
            && text[from..to].iter().filter(|b| **b & 0xc0 != 0x80).count() < limit
}

fn without_marks(text: &[u8], mut value: Range<usize>) -> Range<usize> {
    while value.start < value.end && BEFORE.contains(&text[value.start]) {
        value.start += 1;
    }
    while value.start < value.end && BEHIND.contains(&text[value.end - 1]) {
        value.end -= 1;
    }
    value
}

fn is_random(value: &[u8]) -> bool {
    let read = &value[..value.len().min(READ)];
    if ADDRESS.is_match(read) {
        return false;
    }
    UUID.is_match(read)
        // No word is as long, however few turns it has. A made-up one repeats its digits.
        || HEX_KEY.is_match(read) && (b'0'..=b'f').filter(|b| read.contains(b)).count() >= 8
        // More turns than several names in code have together.
        || read.len() >= 32 && turns(read) as f64 >= read.len() as f64 * 0.45
        || turns(read) >= TURNS
            && !read
                .split(|b| !b.is_ascii_alphanumeric())
                .filter(|part| !part.is_empty())
                .all(is_plain)
}

/// The words of a name in code are longer than a letter or two. So it takes fewer turns
/// than random characters of its length, and fewer still with a digit in it.
fn is_plain(part: &[u8]) -> bool {
    let rate = if part.iter().any(u8::is_ascii_digit) { 0.45 } else { 0.57 };
    turns(part) as f64 <= (TURNS as f64).max(part.len() as f64 * rate) && PLAIN.is_match(part)
}

fn turns(value: &[u8]) -> usize {
    let kind = |b: &u8| match b {
        b'a'..=b'z' => Some(0),
        b'A'..=b'Z' => Some(1),
        b'0'..=b'9' => Some(2),
        _ => None,
    };
    let mut turns = 0;
    let mut last = None;
    for kind in value.iter().map(kind) {
        // A mark between two parts of one kind divides them too.
        if kind.is_some() && kind != last {
            turns += 1;
        }
        last = kind;
    }
    turns.max(1) - 1
}

/// Whether a text says how many tokens there are: `1,234 in`, `~12k`. The number of an
/// item in a list counts nothing.
fn has_count(text: &[u8]) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut at = 0;
    while let Some(start) = text[at..].iter().position(u8::is_ascii_digit).map(|i| at + i) {
        let digits = text[start..].iter().take_while(|b| b.is_ascii_digit()).count();
        let len = text[start..].iter().take_while(|b| b"0123456789.,_".contains(b)).count();
        at = start + len;
        let is_inside = start > 0 && (is_word(text[start - 1]) || b".,".contains(&text[start - 1]));
        let is_item =
            digits <= 2 && matches!(text[start + digits..], [b'.' | b')', b' ' | b'\t', ..]);
        if is_inside || is_item {
            continue;
        }
        let unit = usize::from(text.get(at).is_some_and(|b| b"kKmM%".contains(b)));
        let ends = |at: usize| text.get(at).is_none_or(|b| !is_word(*b));
        if text[start..at].iter().any(|b| b".,".contains(b)) || ends(at) || ends(at + unit) {
            return true;
        }
    }
    false
}

/// Whether a value has a name of its own, which is that of no secret: `request id: value`.
/// The name can be a part of the value: `run_id=value`.
fn is_of_an_object(text: &[u8], value: &Range<usize>) -> bool {
    let own = text[value.clone()].iter().rposition(|b| b":=".contains(b));
    let end = own.map_or(value.start, |i| value.start + i + 1);
    let start = value.start.saturating_sub(40).max(end.saturating_sub(100));
    OF_AN_OBJECT.is_match(&text[start..end])
}
