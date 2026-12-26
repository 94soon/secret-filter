//! Rewrites a Go regular expression so that the `regex` crate reads it with
//! the same meaning.
//!
//! Go's `\b`, `\w`, `\d` and `\s` are ASCII only, a `{` that starts no
//! repetition is a literal, and a `[` or `&&` inside a class has no special
//! meaning. Everything else is written alike in both.

use std::iter::Peekable;
use std::str::Chars;

/// Returns `pattern` in the syntax of the `regex` crate.
///
/// An invalid pattern stays invalid: this function rewrites, and the compiler
/// of the `regex` crate judges.
pub(crate) fn from_go(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut rest = pattern.chars().peekable();
    while let Some(c) = rest.next() {
        match c {
            '\\' => match rest.next() {
                Some('b') => out.push_str(r"(?-u:\b)"),
                Some('B') => out.push_str(r"(?-u:\B)"),
                Some(escaped) => push_escape(&mut out, escaped),
                None => out.push('\\'),
            },
            '[' => push_class(&mut out, &mut rest),
            '{' if !starts_repetition(rest.clone()) => out.push_str(r"\{"),
            _ => out.push(c),
        }
    }
    out
}

/// Pushes the escape `\c`, which means the same inside and outside a class.
fn push_escape(out: &mut String, c: char) {
    match c {
        'w' => out.push_str("[0-9A-Za-z_]"),
        'W' => out.push_str("[^0-9A-Za-z_]"),
        'd' => out.push_str("[0-9]"),
        'D' => out.push_str("[^0-9]"),
        's' => out.push_str(r"[\t\n\f\r ]"),
        'S' => out.push_str(r"[^\t\n\f\r ]"),
        '<' | '>' => out.push(c),
        _ => out.extend(['\\', c]),
    }
}

/// Whether the text after a `{` reads `n}`, `n,}` or `n,m}`.
fn starts_repetition(rest: Peekable<Chars>) -> bool {
    let body: String = rest.take_while(|&c| c != '}').collect();
    let (min, max) = body.split_once(',').unwrap_or((&body, ""));
    !min.is_empty() && [min, max].iter().all(|n| n.bytes().all(|b| b.is_ascii_digit()))
}

/// Pushes the class whose `[` has just been read, up to and with its `]`.
fn push_class(out: &mut String, rest: &mut Peekable<Chars>) {
    out.push('[');
    if rest.next_if_eq(&'^').is_some() {
        out.push('^');
    }
    let mut first = true;
    while let Some(c) = rest.next() {
        match c {
            ']' if !first => {
                out.push(']');
                return;
            }
            // A POSIX class such as `[:alnum:]`.
            '[' if rest.peek() == Some(&':') => {
                out.push('[');
                for c in rest.by_ref() {
                    out.push(c);
                    if c == ']' {
                        break;
                    }
                }
            }
            _ => {
                push_class_char(out, c, rest);
                // `a-z` is a range, `a-]` ends the class after a literal `-`.
                let mut ahead = rest.clone();
                if ahead.next() == Some('-')
                    && ahead.next().is_some_and(|c| c != ']')
                    && !is_set(c, out)
                {
                    rest.next();
                    out.push('-');
                    if let Some(end) = rest.next() {
                        push_class_char(out, end, rest);
                    }
                }
            }
        }
        first = false;
    }
}

/// Whether the class member just pushed is a set such as `\w`, after which a
/// `-` is a literal.
fn is_set(c: char, out: &str) -> bool {
    c == '\\' && out.ends_with(']')
}

fn push_class_char(out: &mut String, c: char, rest: &mut Peekable<Chars>) {
    match c {
        '\\' => match rest.next() {
            // `\x{7F}` and `\p{Greek}` carry a body.
            Some(c @ ('x' | 'p' | 'P')) => {
                out.extend(['\\', c]);
                if rest.peek() == Some(&'{') {
                    for c in rest.by_ref() {
                        out.push(c);
                        if c == '}' {
                            break;
                        }
                    }
                } else {
                    let digits = if c == 'x' { 2 } else { 1 };
                    out.extend(rest.by_ref().take(digits));
                }
            }
            Some(c) => push_escape(out, c),
            None => out.push('\\'),
        },
        '[' | ']' | '-' | '&' | '~' | '^' => out.extend(['\\', c]),
        _ => out.push(c),
    }
}

#[cfg(test)]
mod tests {
    use super::from_go;
    use regex::bytes::Regex;

    #[track_caller]
    fn matches(pattern: &str, text: &str) -> Vec<String> {
        Regex::new(&from_go(pattern))
            .unwrap()
            .find_iter(text.as_bytes())
            .map(|m| String::from_utf8(m.as_bytes().to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn word_classes_are_ascii() {
        assert_eq!(matches(r"\b\w+\b", "값key1を"), ["key1"]);
        assert_eq!(matches(r"\d", "1१"), ["1"]);
        assert_eq!(matches(r"[^\s]+", "a\u{3000}b\u{b}c d"), ["a\u{3000}b\u{b}c", "d"]);
    }

    #[test]
    fn dot_and_negated_classes_take_whole_characters() {
        assert_eq!(matches("k.v", "k値v"), ["k値v"]);
        assert_eq!(matches("k[^a]v", "k값v"), ["k값v"]);
    }

    #[test]
    fn a_brace_without_a_count_is_a_literal() {
        assert_eq!(matches(r"${[a-z]+}", "x"), Vec::<String>::new());
        assert_eq!(matches(r"\${a{2}{b,}", "${aa{b,}"), ["${aa{b,}"]);
        assert_eq!(matches(r"a{,2}", "a{,2}"), ["a{,2}"]);
    }

    #[test]
    fn class_members_keep_their_go_meaning() {
        assert_eq!(matches(r"[\w-.]+", "a-b.c"), ["a-b.c"]);
        assert_eq!(matches(r"[a-c-]+", "a-d"), ["a-"]);
        assert_eq!(matches(r"[+--]+", "+,-."), ["+,-"]);
        assert_eq!(matches(r"[]a]+", "a]b"), ["a]"]);
        assert_eq!(matches(r"[[&&~~]+", "[&~x"), ["[&~"]);
        assert_eq!(matches(r"[[:alpha:]_]+", "a_1"), ["a_"]);
        assert_eq!(matches(r"[\x60'\x{41}-C]+", "`'ABCD"), ["`'ABC"]);
    }
}
