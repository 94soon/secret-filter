//! Finds encoded values in a text and replaces them with what they encode.
//!
//! The recognized encodings, their precedence and their limits are those of
//! `detect/codec` in gitleaks 8.30.1 (MIT, Copyright (c) 2019 Zachary Rice, see
//! `THIRD_PARTY_NOTICES`).

use std::ops::Range;

/// The order is the precedence: of two neighbors that touch, the lower one is
/// decoded in this pass and the other one waits for the next.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
enum Encoding {
    Percent,
    Unicode,
    Hex,
    Base64,
}

/// One decoded value: its place in the text before the pass and after it.
#[derive(Debug, PartialEq)]
pub(crate) struct Segment {
    pub encoded: Range<usize>,
    pub decoded: Range<usize>,
}

/// What a pass has decoded, in order.
#[derive(Default)]
pub(crate) struct Segments {
    all: Vec<Segment>,
    /// The places of the bytes in the new text that were percent escapes. A percent
    /// segment begins with one.
    escapes: Vec<usize>,
}

/// Decodes the values in `text` once. Returns the new text and its segments, or `None`
/// when nothing could be decoded.
pub(crate) fn decode(text: &[u8]) -> Option<(Vec<u8>, Segments)> {
    let values = encoded_values(text);
    let mut out = Vec::new();
    let mut segments = Segments::default();
    let mut copied = 0;
    for (i, (encoding, range)) in values.iter().enumerate() {
        let yields_to = |other: Option<&(Encoding, Range<usize>)>| {
            other.is_some_and(|(e, r)| e < encoding && r.start <= range.end && range.start <= r.end)
        };
        if yields_to(i.checked_sub(1).and_then(|i| values.get(i))) || yields_to(values.get(i + 1)) {
            continue;
        }
        let value = &text[range.clone()];
        let decoded = match encoding {
            Encoding::Percent => percent(value),
            Encoding::Unicode => Some(unicode(value)),
            Encoding::Hex => hex(value),
            Encoding::Base64 => base64(value),
        };
        let Some(decoded) = decoded.filter(|d| !d.is_empty()) else { continue };
        out.extend_from_slice(&text[copied..range.start]);
        if *encoding == Encoding::Percent {
            let mut at = 0;
            for place in out.len()..out.len() + decoded.len() {
                let is_escape = value[at] == b'%' && hex_digits(&value[at + 1..], 2);
                if is_escape {
                    segments.escapes.push(place);
                }
                at += if is_escape { 3 } else { 1 };
            }
        }
        segments.all.push(Segment {
            encoded: range.clone(),
            decoded: out.len()..out.len() + decoded.len(),
        });
        out.extend_from_slice(&decoded);
        copied = range.end;
    }
    if segments.all.is_empty() {
        return None;
    }
    out.extend_from_slice(&text[copied..]);
    Some((out, segments))
}

impl Segments {
    /// Maps a range of the decoded text to the text before the pass. A bound inside a
    /// segment moves to the end of the whole encoded value, but a percent segment can be
    /// most of a line, so there it moves to the character alone.
    pub fn before(&self, range: Range<usize>) -> Range<usize> {
        let shifted = |last: Option<&Segment>, at: usize| {
            last.map_or(at, |last| at - last.decoded.end + last.encoded.end)
        };
        let i = self.all.partition_point(|s| s.decoded.end <= range.start);
        let start = match self.all.get(i) {
            Some(s) if s.decoded.start <= range.start => {
                self.in_percent(s, range.start).unwrap_or(s.encoded.start)
            }
            _ => shifted(self.all[..i].last(), range.start),
        };
        let i = self.all.partition_point(|s| s.decoded.end < range.end);
        let end = match self.all.get(i) {
            Some(s) if s.decoded.start < range.end => {
                self.in_percent(s, range.end).unwrap_or(s.encoded.end)
            }
            _ => shifted(self.all[..i].last(), range.end),
        };
        start..end
    }

    /// The place before the pass, if this is a percent segment.
    fn in_percent(&self, segment: &Segment, at: usize) -> Option<usize> {
        let first = self.escapes.binary_search(&segment.decoded.start).ok()?;
        let escapes = self.escapes[first..].partition_point(|&escape| escape < at);
        Some(segment.encoded.start + at - segment.decoded.start + 2 * escapes)
    }

    /// Whether a range of the decoded text overlaps or touches a segment.
    pub fn touches(&self, range: &Range<usize>) -> bool {
        let i = self.all.partition_point(|s| s.decoded.end < range.start);
        self.all.get(i).is_some_and(|s| s.decoded.start <= range.end)
    }
}

fn encoded_values(text: &[u8]) -> Vec<(Encoding, Range<usize>)> {
    let mut values = Vec::new();
    let mut at = 0;
    // The end of the run of base64 or hex characters that holds `at`.
    let (mut run_end, mut hex_end) = (0, 0);
    while at < text.len() {
        if !is_candidate(text[at]) {
            at += 1;
            continue;
        }
        let found = if text[at] == b'%' {
            percent_end(text, at).map(|end| (Encoding::Percent, end))
        } else if let Some(end) = unicode_end(text, at) {
            Some((Encoding::Unicode, end))
        } else if is_base64(text[at]) {
            if at >= run_end {
                run_end = at + text[at..].iter().take_while(|&&b| is_base64(b)).count();
            }
            if at >= hex_end && run_end - at >= 32 {
                hex_end =
                    at + text[at..run_end].iter().take_while(|b| b.is_ascii_hexdigit()).count();
            }
            if hex_end.saturating_sub(at) >= 32 {
                Some((Encoding::Hex, hex_end))
            } else if run_end - at >= 16 {
                let padding = text[run_end..].iter().take(2).take_while(|&&b| b == b'=').count();
                Some((Encoding::Base64, run_end + padding))
            } else {
                None
            }
        } else {
            None
        };
        match found {
            Some((encoding, end)) => {
                values.push((encoding, at..end));
                at = end;
            }
            None => at += 1,
        }
    }
    values
}

fn is_candidate(b: u8) -> bool {
    is_base64(b) || b == b'%' || b == b'\\'
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'+' | b'-')
}

fn hex_digits(text: &[u8], count: usize) -> bool {
    text.len() >= count && text[..count].iter().all(u8::is_ascii_hexdigit)
}

/// From a `%xx` to the last one on the same line.
fn percent_end(text: &[u8], at: usize) -> Option<usize> {
    if !hex_digits(&text[at + 1..], 2) {
        return None;
    }
    let line = &text[at..];
    let line = &line[..memchr::memchr(b'\n', line).unwrap_or(line.len())];
    let last = memchr::memrchr_iter(b'%', line).find(|&i| hex_digits(&line[i + 1..], 2))?;
    Some(at + last + 3)
}

/// A run of `U+0041 ` or of `\u0041`, also with two backslashes.
fn unicode_end(text: &[u8], at: usize) -> Option<usize> {
    let code_point = |at: usize| {
        let rest = text.get(at..)?.strip_prefix(b"U+")?;
        let ends = rest.get(4).is_none_or(|b| b" \t\n\r\x0c".contains(b));
        (hex_digits(rest, 4) && ends).then_some((at + 7).min(text.len()))
    };
    let escape = |at: usize| {
        let rest = text.get(at..)?.strip_prefix(b"\\")?;
        let slashes = if rest.first() == Some(&b'\\') { 2 } else { 1 };
        let rest = &text[at + slashes..];
        (matches!(rest.first(), Some(b'u' | b'U')) && hex_digits(&rest[1..], 4))
            .then_some(at + slashes + 5)
    };
    fn repeat(at: usize, next: impl Fn(usize) -> Option<usize>) -> Option<usize> {
        std::iter::successors(next(at), |&end| next(end)).last()
    }
    match text[at] {
        b'U' => repeat(at, code_point),
        b'\\' => repeat(at, escape),
        _ => None,
    }
}

fn is_printable(b: u8) -> bool {
    (0x09..0x7f).contains(&b)
}

fn hex_byte(pair: &[u8]) -> Option<u8> {
    let digit = |b: u8| char::from(b).to_digit(16);
    Some((digit(pair[0])? << 4 | digit(pair[1])?) as u8)
}

fn percent(value: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value;
    while let [first, tail @ ..] = rest {
        match (first, tail.get(..2).and_then(hex_byte)) {
            (b'%', Some(byte)) => {
                if !is_printable(byte) {
                    return None;
                }
                out.push(byte);
                rest = &tail[2..];
            }
            _ => {
                out.push(*first);
                rest = tail;
            }
        }
    }
    Some(out)
}

fn unicode(value: &[u8]) -> Vec<u8> {
    let mut out = String::new();
    let mut rest = value;
    while let Some(i) = rest.iter().position(|b| matches!(b, b'+' | b'u' | b'U')) {
        rest = &rest[i + 1..];
        if hex_digits(rest, 4) {
            let code =
                rest[..4].iter().fold(0, |n, &b| n << 4 | char::from(b).to_digit(16).unwrap());
            out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
            rest = &rest[4..];
        }
    }
    out.into_bytes()
}

fn hex(value: &[u8]) -> Option<Vec<u8>> {
    // Without a digit it is more likely a word than hex.
    if value.len() % 2 != 0 || !value.iter().any(u8::is_ascii_digit) {
        return None;
    }
    value.chunks(2).map(|pair| hex_byte(pair).filter(|&b| is_printable(b))).collect()
}

fn base64(value: &[u8]) -> Option<Vec<u8>> {
    // Without one of these it is more likely an identifier than base64.
    if !value.iter().any(|b| b.is_ascii_digit() || b"+/-_".contains(b)) {
        return None;
    }
    let unpadded = value.strip_suffix(b"==").or(value.strip_suffix(b"=")).unwrap_or(value);
    let standard = (value.len() % 4 == 0).then(|| base64_with(unpadded, b"+/")).flatten();
    standard.or_else(|| base64_with(value, b"-_"))
}

fn base64_with(value: &[u8], last_two: &[u8; 2]) -> Option<Vec<u8>> {
    if value.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() * 3 / 4);
    let (mut bits, mut count) = (0u32, 0);
    for &b in value {
        let digit = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            _ if b == last_two[0] => 62,
            _ if b == last_two[1] => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(digit);
        count += 6;
        if count >= 8 {
            count -= 8;
            let byte = (bits >> count) as u8;
            if !is_printable(byte) {
                return None;
            }
            out.push(byte);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn decoded(text: &str) -> String {
        let mut text = text.as_bytes().to_vec();
        while let Some((next, _)) = decode(&text) {
            text = next;
        }
        String::from_utf8(text).unwrap()
    }

    #[test]
    fn decodes_each_encoding() {
        assert_eq!(
            decoded("a bG92ZWx5IHBlb3BsZSwgYXJlIHlvdSB0aGVyZT8_ b"),
            "a lovely people, are you there?? b"
        );
        assert_eq!(
            decoded("6C6F76656C792070656F706C65206F66206561727468"),
            "lovely people of earth"
        );
        assert_eq!(decoded("x%3D%22q%24%21"), "x=\"q$!");
        assert_eq!(decoded("U+0061 U+0062 U+0063"), "abc");
        assert_eq!(decoded(r"\u0068\\u0069"), "hi");
        assert_eq!(decoded("a_long_name_that_is_not_encoded"), "a_long_name_that_is_not_encoded");
    }

    #[test]
    fn maps_ranges_back() {
        let (text, segments) = decode(br"id \u0041\u0042 end").unwrap();
        assert_eq!(text, b"id AB end");
        assert_eq!(segments.before(0..2), 0..2);
        assert_eq!(segments.before(3..4), 3..15);
        assert_eq!(segments.before(1..7), 1..17);
        assert_eq!(segments.before(6..9), 16..19);
        assert!(segments.touches(&(5..6)) && !segments.touches(&(6..9)));

        let (text, segments) = decode(b"id a%3Db%zz%26c d%3D end").unwrap();
        assert_eq!(text, b"id a=b%zz&c d= end");
        for (part, expected) in [
            ("id a", "id a"),
            ("a", "a"),
            ("a=", "a%3D"),
            ("=b", "%3Db"),
            ("b%zz", "b%zz"),
            ("&c", "%26c"),
            ("c d", "c d"),
            ("c d= e", "c d%3D e"),
            (" end", " end"),
        ] {
            let start = memchr::memmem::find(&text, part.as_bytes()).unwrap();
            let range = segments.before(start..start + part.len());
            assert_eq!(&"id a%3Db%zz%26c d%3D end"[range], expected);
        }
        assert!(segments.touches(&(5..6)));
    }

    /// The hand-written scan has to agree with the pattern gitleaks uses.
    #[test]
    fn scan_agrees_with_the_gitleaks_pattern() {
        let pattern = regex::bytes::Regex::new(concat!(
            r"(%[0-9A-Fa-f]{2}(?:(?s-u:[^\n])*%[0-9A-Fa-f]{2})?)",
            r"|((?:U\+[a-fA-F0-9]{4}(?:[\t\n\f\r ]|$))+|(?:\\{1,2}[uU][a-fA-F0-9]{4})+)",
            r"|([0-9A-Fa-f]{32,})|([0-9A-Za-z_/+-]{16,}={0,2})",
        ))
        .unwrap();
        let kinds = [Encoding::Percent, Encoding::Unicode, Encoding::Hex, Encoding::Base64];
        let parts = [
            "%41",
            "%4",
            "U+0041",
            "U+",
            " ",
            "\n",
            "\\",
            "\\u0041",
            "u0041",
            "=",
            "g-",
            "\u{ac00}",
            "0123456789abcdef",
            "Zz_/",
            "a",
            "%",
        ];
        let mut state = 7u32;
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..12 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                text += parts[(state >> 24) as usize % parts.len()];
            }
            let expected: Vec<_> = pattern
                .captures_iter(text.as_bytes())
                .map(|c| {
                    let kind = (0..4).find(|&k| c.get(k + 1).is_some()).unwrap();
                    (kinds[kind], c.get(0).unwrap().range())
                })
                .collect();
            assert_eq!(encoded_values(text.as_bytes()), expected, "{text:?}");
        }
    }
}
