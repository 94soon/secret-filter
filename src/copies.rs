//! Finds the other places of the values that were found, for
//! [`FindOptions::copies`](crate::FindOptions::copies). A command often prints a value a
//! second time without the name that gave it away.

use std::collections::HashSet;
use std::iter;
use std::ops::Range;

use memchr::{memchr, memchr_iter};

use crate::clock::Deadline;
use crate::find::{FindError, MAX_FINDINGS};

/// The place of a value, with the index of its hit.
pub(crate) type Value = (Range<usize>, usize);

/// The places of the values for which `is_new` is true, each with the index of the hit that
/// has the value. The first one counts when several have it. It stops after more than
/// [`MAX_FINDINGS`].
pub(crate) fn find(
    text: &[u8],
    given: &[Value],
    is_new: impl Fn(&Range<usize>) -> bool,
    deadline: &Deadline,
) -> Result<Vec<Value>, FindError> {
    let value = |place: &Range<usize>| &text[place.clone()];
    // Equal values keep their order.
    let mut values: Vec<_> = given.iter().map(|(place, hit)| (value(place), *hit)).collect();
    values.retain(|(value, _)| {
        is_distinct(value) || is_word(value) && value.len() >= 8 || is_short_mix(value)
    });
    values.sort_by_key(|(value, _)| *value);
    values.dedup_by_key(|(value, _)| *value);
    // A short word is too ordinary to look for, unless the two words behind it are there
    // again too: then it begins a value of several words. Two words are not enough, as
    // `token = await self` shows.
    let mut phrases = HashSet::new();
    let mut more = Vec::new();
    for (place, hit) in given {
        let Some(phrase) = phrase(text, place).filter(|_| is_word(value(place))) else { continue };
        if values.binary_search_by_key(&value(&phrase), |(value, _)| value).is_err() {
            more.push((value(&phrase), *hit));
            phrases.insert(phrase);
        }
    }
    values.append(&mut more);
    values.sort_by_key(|(value, _)| *value);
    values.dedup_by_key(|(value, _)| *value);
    if values.is_empty() {
        return Ok(Vec::new());
    }

    let wanted = wanted(&values);
    let search = Starts::new(&values, deadline)?;
    // The longest copy at a place covers the shorter ones there.
    let copies = search.longest(text).filter_map(|(start, mut number)| {
        let is_apart = starts_apart(text, start);
        loop {
            let (value, hit) = values[number];
            let range = start..start + value.len();
            let value = &wanted[number];
            let is_copy = value.is_rare || is_apart && ends_apart(text, range.end);
            number = match is_copy {
                true if !phrases.contains(&range) => return Some((range, hit)),
                // No rule took the other words where it found the first.
                true => value.shorter?,
                // This value is not rare, so none that it begins with is.
                false if !is_apart => return None,
                false => value.shorter_apart?,
            };
        }
    });
    let copies = copies.filter(|(place, _)| is_new(place)).take(MAX_FINDINGS + 1).collect();
    deadline.check()?;
    Ok(copies)
}

/// The place with the next two words, if there are any.
fn phrase(text: &[u8], place: &Range<usize>) -> Option<Range<usize>> {
    let mut end = place.end;
    for _ in 0..2 {
        let next = text[end..].strip_prefix(b" ")?;
        let len = next.iter().take_while(|b| b.is_ascii_alphabetic()).count();
        end += (len > 0).then_some(1 + len)?;
    }
    Some(place.start..end)
}

fn is_word(value: &[u8]) -> bool {
    value.iter().all(u8::is_ascii_alphabetic)
}

/// Whether a value is unlikely to be an ordinary word: eight bytes or more, and two of
/// letters, digits and other characters.
fn is_distinct(value: &[u8]) -> bool {
    let kinds = [
        value.iter().any(u8::is_ascii_alphabetic),
        value.iter().any(u8::is_ascii_digit),
        value.iter().any(|b| !b.is_ascii_alphanumeric()),
    ];
    value.len() >= 8 && kinds.iter().filter(|kind| **kind).count() >= 2
}

fn is_short_mix(value: &[u8]) -> bool {
    let has = |kind: fn(&u8) -> bool| value.iter().any(kind);
    value.len() >= 4 && has(u8::is_ascii_alphabetic) && has(u8::is_ascii_digit)
}

/// What decides whether a place of a value is a copy of it.
struct Wanted {
    /// It counts also inside of a longer name.
    is_rare: bool,
    /// The number of the longest other value that this one begins with.
    shorter: Option<usize>,
    /// The same, but only of those that end before the end of a name.
    shorter_apart: Option<usize>,
}

/// `values` is sorted and holds none twice.
fn wanted(values: &[(&[u8], usize)]) -> Vec<Wanted> {
    let mut all: Vec<Wanted> = Vec::with_capacity(values.len());
    for (number, (value, _)) in values.iter().enumerate() {
        let mut shorter = number.checked_sub(1);
        while let Some(other) = shorter.filter(|other| !value.starts_with(values[*other].0)) {
            shorter = all[other].shorter;
        }
        let shorter_apart = shorter.and_then(|other| {
            let is_apart = ends_apart(value, values[other].0.len());
            if is_apart { Some(other) } else { all[other].shorter_apart }
        });
        let is_rare = value.len() >= 6 && value.iter().any(u8::is_ascii_digit);
        all.push(Wanted { is_rare, shorter, shorter_apart });
    }
    all
}

fn in_name(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || b"_-".contains(b)
}

/// Whether no letter, digit, `_` or `-` stands behind the end of a value.
fn ends_apart(text: &[u8], end: usize) -> bool {
    !text.get(end).is_some_and(in_name)
}

/// Whether no letter, digit, `_` or `-` stands before the start of a value. A value of
/// words, such as `my-service`, is otherwise part of a longer name. The letter of an
/// escape like `\n` does not count, nor an option such as `-p`, nor the `-` of a default as
/// in `${NAME:-value}`.
fn starts_apart(text: &[u8], start: usize) -> bool {
    let before = &text[..start];
    match before {
        [.., b':', b'-'] => true,
        [.., b'\\', letter] | [.., b' ' | b'\t' | b'\n', b'-', letter] => {
            letter.is_ascii_alphabetic() || !in_name(letter)
        }
        [name @ .., b'-'] => {
            let is_part = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
            let start = name.iter().rposition(|b| !is_part(b));
            start.is_some_and(|at| name[..=at].ends_with(b"${") && at + 1 < name.len())
        }
        _ => !before.last().is_some_and(in_name),
    }
}

/// Finds the longest of many values that begins at each place of a text.
///
/// This is the search of Aho and Corasick, read from the end of the text to its start. The
/// crate `aho-corasick` can only tell all the values at a place. If they contain each
/// other, their number grows with the text, and the time with the product of both. Here
/// each place gives one value.
///
/// It holds the tree of all values, each read backwards, as a list of its nodes by their
/// distance from the root. So the children of a node stand side by side, and one of them is
/// found without a jump through the memory for each.
struct Starts {
    /// The byte that leads to each node.
    bytes: Vec<u8>,
    nodes: Vec<Node>,
}

#[derive(Default)]
struct Node {
    first_child: usize,
    children: usize,
    /// The longest other node whose bytes were also read last.
    back: usize,
    /// The longest value whose bytes were all read last.
    value: Option<usize>,
}

impl Starts {
    /// The number of a value is its place in `values`, which holds none twice.
    fn new(values: &[(&[u8], usize)], deadline: &Deadline) -> Result<Self, FindError> {
        let backwards = |(value, _): &(&[u8], usize)| value.iter().rev().copied().collect();
        let mut backwards: Vec<(Vec<u8>, usize)> = values.iter().map(backwards).zip(0..).collect();
        backwards.sort_unstable();

        let mut starts = Starts { bytes: vec![0], nodes: vec![Node::default()] };
        // For each node of one distance, the values that end with its bytes.
        let mut ends: Vec<Range<usize>> = iter::once(0..values.len()).collect();
        let mut distance = 0;
        let mut node = 0;
        while !ends.is_empty() {
            deadline.check()?;
            let mut next_ends = Vec::with_capacity(ends.len());
            for mut same in ends {
                let shortest = backwards.get(same.start);
                let whole = shortest.filter(|(value, _)| value.len() == distance);
                same.start += usize::from(whole.is_some());
                let back = starts.nodes[node].back;
                starts.nodes[node].value =
                    whole.map(|(_, number)| *number).or(starts.nodes[back].value);
                starts.nodes[node].first_child = starts.nodes.len();
                // One child for each different byte. The values are sorted by it.
                while !same.is_empty() {
                    let byte = backwards[same.start].0[distance];
                    let count =
                        same.clone().take_while(|at| backwards[*at].0[distance] == byte).count();
                    next_ends.push(same.start..same.start + count);
                    same.start += count;
                    // The root has no other node. All nodes nearer to it than the child are
                    // there with their children.
                    let back = if node == 0 { 0 } else { starts.next(back, byte) };
                    starts.bytes.push(byte);
                    starts.nodes.push(Node { back, ..Node::default() });
                    starts.nodes[node].children += 1;
                }
                node += 1;
            }
            ends = next_ends;
            distance += 1;
        }
        Ok(starts)
    }

    /// The places where a value begins, from the last to the first, each with the number of
    /// the longest one.
    fn longest(&self, text: &[u8]) -> impl Iterator<Item = (usize, usize)> {
        let mut at = 0;
        text.iter().enumerate().rev().filter_map(move |(place, byte)| {
            at = self.next(at, *byte);
            Some((place, self.nodes[at].value?))
        })
    }

    /// The node after one more byte.
    fn next(&self, mut at: usize, byte: u8) -> usize {
        loop {
            let node = &self.nodes[at];
            let children = &self.bytes[node.first_child..node.first_child + node.children];
            match memchr(byte, children) {
                Some(child) => return node.first_child + child,
                None if at == 0 => return 0,
                None => at = node.back,
            }
        }
    }
}

/// How many escapes in each other are read at most. `%2526` has two.
const MOST_ESCAPES: usize = 5;

/// About how many bytes before and behind a value are read with it, up to the end of a
/// line. A short text is searched in another way than a long one, which has to be prepared
/// first, so fewer bytes are slower.
const BYTES_AROUND: usize = 8 << 10;

/// The parts of found values that stand before a `&`.
///
/// A value behind a name has with it what follows a `&`, which can be the next parameter of
/// an address, as in `?token=VALUE&download`. A command can print `VALUE` a second time
/// without that. Only a search tells whether the part alone is a value, so there is a text
/// for it.
pub(crate) struct Parts {
    /// The lines around the parts with one more `&` behind each, because `&&` ends a value.
    /// So one search tells it for all, however many there are.
    pub text: Vec<u8>,
    /// Where the pieces of `text` begin, there and in the whole text.
    pieces: Vec<(usize, usize)>,
    /// The parts in their order, each once, with the hit of the first value that has it.
    places: Vec<Value>,
}

impl Parts {
    /// The first part of each of the values, or `None` when no value has a `&`.
    pub fn of(text: &[u8], values: &[Value]) -> Option<Parts> {
        let mut signs = Vec::new();
        let mut at = values.iter().map(|(value, _)| value.start).min()?;
        while at < text.len() {
            let len = sign_len(&text[at..], b'&', MOST_ESCAPES);
            if let Some(len) = len {
                signs.push(at..at + len);
            }
            at += len.unwrap_or(1);
        }
        // An encoded text was also read as it stands.
        let plain: Vec<_> = signs.iter().filter(|sign| text[sign.start] == b'&').cloned().collect();
        let mut parts = Vec::new();
        for signs in [signs, plain] {
            parts.extend(values.iter().filter_map(|(value, hit)| {
                let next = signs.partition_point(|sign| sign.start <= value.start);
                let sign = signs.get(next).filter(|sign| sign.start < value.end)?;
                Some((value.start..sign.start, sign.end, *hit))
            }));
        }
        parts.sort_by_key(|(part, ..)| (part.start, part.end));
        parts.dedup_by_key(|(part, ..)| part.clone());
        (!parts.is_empty()).then(|| Parts::set_apart(text, &parts))
    }

    /// `parts` has the place of each part, where the `&` behind it ends, and its hit.
    fn set_apart(text: &[u8], parts: &[(Range<usize>, usize, usize)]) -> Parts {
        let breaks: Vec<usize> = memchr_iter(b'\n', text).collect();
        let mut near: Vec<Range<usize>> = Vec::new();
        for (part, ..) in parts {
            let above = breaks.partition_point(|at| at + BYTES_AROUND < part.start);
            let below = breaks.partition_point(|at| *at < part.end + BYTES_AROUND);
            let start = above.checked_sub(1).map_or(0, |line| breaks[line] + 1);
            let end = breaks.get(below).map_or(text.len(), |at| at + 1);
            match near.last_mut() {
                Some(lines) if start <= lines.end => lines.end = lines.end.max(end),
                _ => near.push(start..end),
            }
        }
        let mut signs: Vec<usize> = parts.iter().map(|(_, end, _)| *end).collect();
        signs.sort_unstable();
        signs.dedup();
        let mut signs = signs.into_iter().peekable();
        let (mut apart, mut pieces) = (Vec::new(), Vec::new());
        for lines in near {
            let mut at = lines.start;
            while let Some(end) = signs.next_if(|end| *end <= lines.end) {
                pieces.push((apart.len(), at));
                apart.extend_from_slice(&text[at..end]);
                apart.push(b'&');
                at = end;
            }
            pieces.push((apart.len(), at));
            apart.extend_from_slice(&text[at..lines.end]);
        }
        let places = parts.iter().map(|(part, _, hit)| (part.clone(), *hit)).collect();
        Parts { text: apart, pieces, places }
    }

    /// The part at a place of `text`, if there is one.
    pub fn part_at(&self, found: Range<usize>) -> Option<Value> {
        let place = |at: usize| {
            let next = self.pieces.partition_point(|piece| piece.0 <= at);
            let (start, in_text) = self.pieces[next - 1];
            in_text + at - start
        };
        let place = (place(found.start), place(found.end));
        let part = self.places.binary_search_by_key(&place, |(part, _)| (part.start, part.end));
        Some(self.places[part.ok()?].clone())
    }
}

/// The length of `sign` at the start of the text: as it stands, or as an escape like
/// `%26`, `\u0026`, `\\u0026` or `U+0026 `. Escapes in each other are read too, as in
/// `%2526` and `%5Cu0026`, at most `escapes` deep.
fn sign_len(text: &[u8], sign: u8, escapes: usize) -> Option<usize> {
    let (mut read, mut len) = (*text.first()?, 1);
    for _ in 0..escapes {
        let rest = &text[len..];
        let (before, digits) = match read {
            _ if read == sign => break,
            b'%' => (0, 2),
            b'\\' => {
                let second = sign_len(rest, b'\\', escapes - 1).unwrap_or(0);
                matches!(rest.get(second), Some(b'u' | b'U')).then_some((second + 1, 4))?
            }
            b'U' if rest.first() == Some(&b'+') => (1, 4),
            _ => return None,
        };
        let code = rest.get(before..before + digits)?;
        let code = code
            .iter()
            .try_fold(0, |code, digit| Some((code << 4) | char::from(*digit).to_digit(16)?))?;
        len += before + digits;
        if read == b'U' {
            // The blank behind it belongs to it.
            match text.get(len) {
                Some(b' ' | b'\t' | b'\n' | b'\r' | b'\x0c') => len += 1,
                Some(_) => return None,
                None => {}
            }
        }
        read = u8::try_from(code).ok()?;
    }
    (read == sign).then_some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_is_read_as_it_stands_and_in_escapes_in_each_other() {
        for sign in [
            "&",
            "%26",
            "%2526",
            "%25252526",
            r"\u0026",
            r"\U0026",
            r"\\u0026",
            r"\u002526",
            r"\u005cu0026",
            r"\%5Cu0026",
            "%5Cu0026",
            "%5c%5CU0026",
            "%255C%255Cu0026",
            "U+0026 ",
            "%55+0026\n",
        ] {
            let len = sign_len(format!("{sign}26").as_bytes(), b'&', MOST_ESCAPES);
            assert_eq!(len, Some(sign.len()), "{sign}");
        }
        assert_eq!(sign_len(b"U+0026", b'&', MOST_ESCAPES), Some(6));
        for other in [
            "",
            "26",
            "%",
            "%2",
            "%27",
            "%é",
            r"\",
            r"\\",
            r"\x26",
            r"\u002",
            r"\u0126",
            r"\\\u0026",
            r"\&",
            "U+0026a",
            "U0026",
            "u+0026 ",
        ] {
            assert_eq!(sign_len(other.as_bytes(), b'&', MOST_ESCAPES), None, "{other}");
        }
    }
}
