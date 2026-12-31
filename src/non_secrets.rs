//! Tells sentences, paths, commit ids and checksums from secrets, for
//! [`FindOptions::skip_non_secrets`](crate::FindOptions::skip_non_secrets).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

use memchr::{memchr, memrchr};
use regex_automata::meta::Regex;

use crate::clock::count_work;

/// How many lines below a value may hold the real one.
const LINES_BELOW: usize = 2;

/// How much of the text beside a value is read to tell its place in a sentence. A long
/// line can hold thousands of names, and each would read all of it.
const PLACE_BYTES: usize = 1024;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("the pattern is constant")
}

/// What can stand in the place of a value. Folders and names are made of words, because
/// longer ones can be random letters.
static WORDS: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?x)^(?:
            (?:~|\.{1,2})?(?:/(?:v[0-9]{1,2}|id_ed25519|\.?[A-Za-z]{1,15}(?:[._-](?:[A-Za-z]{1,15}|[0-9]{1,2})){0,4})){2,8}
            | (?:GET|PUT|POST|PATCH|DELETE|HEAD)\x20
              (?:/(?:v[0-9]{1,2}|\{[A-Za-z_]{1,15}\}|:?[A-Za-z]{1,15}(?:[_-][A-Za-z]{1,15}){0,4})){2,8}
            | _?(?:present|unknown)_?
        )$",
    )
});
/// The end of a quoted value, or of its line.
static ENDS: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"^(?:["'`)\]]|[ \t]*[.,;]?[ \t]*\r?(?:\n|$))"#));
/// The first word of a sentence about a secret, or the ticket it is about.
static FIRST: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"^(?:must|should|shall|might|cannot|will|would|needs|when|[A-Z0-9]{1,5}[A-Z]-[0-9]{1,6}[^\x00-\x7F]{0,4})$",
    )
});
/// A name in quotes, as in JSON.
static QUOTED: LazyLock<Regex> = LazyLock::new(|| regex(r#"["'`][ \t]*:[ \t]*$"#));
static MORE_WORDS: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^[ \t]+\p{L}+[ \t]+(?:\p{L}|[0-9]{1,4}[ \t])"));
/// `setClientSecret: PROJ-42` and a sentence in a script that puts no space there.
static TICKET: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"[a-z0-9]Secret`?[ \t]*:[ \t]*[A-Z0-9]{1,9}[A-Z]-[0-9]{1,6}[^\x00-\x7F]{5,}$")
});
/// The words after a status that no passphrase has.
static SENTENCE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"^[ \t]+(?:[a-z]{1,15}[ \t]+){0,6}(?:is|are|was|be|not|the|of|to|in|on|or|an?|by|for|has)[ \t\r\n]",
    )
});
/// The parameters of an arrow function that gives an object back.
static PARAMETERS: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?:\(([^()]*)\)|([\p{L}\p{N}_$]+))[ \t]*=>[ \t]*\([ \t]*\{[^(){}]*$"));
/// The start of a file. Behind `=`, other words between slashes can be a value.
static ROOT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"^(?:[^/]|/(?:run|etc|var|home|Users|opt|srv|tmp|mnt|secrets|usr)/)"));
static ASSIGNS: LazyLock<Regex> = LazyLock::new(|| regex(r#"=[ \t]*\\?["'`]?$"#));
/// A line of a log that names a secret behind its level: `error: api_key: `.
static STATUS: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"(?i)(?:^|[^A-Za-z0-9_-])(?:error|warning|fatal|info|debug|note):[ \t]*[A-Z0-9_.-]{1,60}[ \t]*:[ \t]*["'`]?$"#,
    )
});
/// What it says then: a word, a time, or a sentence.
static SAYS: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?x)^(?:
            [A-Za-z]?[a-z]{1,15}(?:-[a-z]{1,15})?
            | (?:[0-9]{4}-[0-9]{2}-[0-9]{2}T?)?(?:[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?
            | [A-Za-z]{2,15}(?:\x20(?:[A-Za-z]{1,15}|[0-9]{1,4})){2,}
        )$",
    )
});
/// What looks like a value for `VALUE`: a time, or the number of a version.
static TIME: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?Z?|(?-u:\b)v[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}(?-u:\b)",
    )
});
static COMMIT: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\.$"));
static NAMES_COMMIT: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)[ \t](?:commit|sha|rev|revision|merge|head|tree)[ \t]*:[ \t]{1,3}$")
});
/// A word that can be a value.
static VALUE: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"[A-Za-z]{16}|[a-z][A-Z]{2}|[a-z][A-Z][a-z][A-Z]|[A-Za-z][0-9]|[0-9][A-Za-z]|[0-9]{5}|[A-Za-z0-9][@#$%^&*!+][A-Za-z0-9]",
    )
});
/// Capital and small letters mixed as in no word, and as in no two joined ones.
static MIXED: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"[a-z][A-Z]{2}|[A-Z]{2}[a-z]|[A-Z][a-z][A-Z]|[a-z][A-Z](?:[^A-Za-z]|$)")
});
/// Joined words, and letters that nobody can say.
static JOINED: LazyLock<Regex> = LazyLock::new(|| regex("[a-z][A-Z]"));
static UNSPOKEN: LazyLock<Regex> = LazyLock::new(|| regex("(?i)[b-df-hj-np-tv-xz]{5}"));

/// Where the words of a text are that look like a value. It reads each part of the text
/// once, however many names stand in front of it.
#[derive(Default)]
pub(crate) struct Values {
    /// By the place where the reading started: the end of the line, and the last word.
    read: BTreeMap<usize, (usize, Option<usize>)>,
    /// The words in the line of a name that was found, each once.
    beside: Vec<Range<usize>>,
    /// Up to where the words are in `beside`.
    taken: usize,
}

impl Values {
    /// The words that stand behind the last name, if a sentence about it goes on there.
    /// The name can belong to one of them.
    pub fn take_beside(&mut self) -> Vec<Range<usize>> {
        std::mem::take(&mut self.beside)
    }

    /// Whether one stands behind `at` in its line, or in the `LINES_BELOW` next ones.
    /// `takes` keeps those of its line for `take_beside`.
    fn are_behind(&mut self, text: &[u8], mut at: usize, takes: bool) -> bool {
        for below in 0..=LINES_BELOW {
            let before = self.read.range(..=at).next_back();
            let known = before.map(|(_, line)| *line).filter(|(end, _)| at <= *end);
            let (end, last) = known.unwrap_or_else(|| {
                let end = memchr(b'\n', &text[at..]).map_or(text.len(), |n| at + n);
                count_work(end - at);
                let line = without_times(&text[at..end]);
                let last = VALUE.find_iter(&*line).last().map(|word| at + word.start());
                self.read.insert(at, (end, last));
                (end, last)
            });
            if last.is_some_and(|last| last >= at) {
                if takes && below == 0 && self.taken < end {
                    self.beside = words(&without_times(&text[at..end]), at);
                    self.taken = end;
                }
                return true;
            }
            if end == text.len() {
                return false;
            }
            at = end + 1;
        }
        false
    }
}

fn without_times(line: &[u8]) -> Cow<'_, [u8]> {
    let mut line = Cow::Borrowed(line);
    let times: Vec<_> = TIME.find_iter(&*line).map(|time| time.range()).collect();
    for time in times {
        line.to_mut()[time].fill(b' ');
    }
    line
}

/// The whole words of a line that look like a value. The line begins at `start`.
fn words(line: &[u8], start: usize) -> Vec<Range<usize>> {
    let is_end = |b: &u8| b.is_ascii_whitespace() || b"\"'`,;|&<>(){}[]\\".contains(b);
    let mut words: Vec<Range<usize>> = Vec::new();
    let mut done = 0;
    for value in VALUE.find_iter(line) {
        if value.start() < done {
            continue;
        }
        let first = line[done..value.start()].iter().rposition(is_end);
        let first = first.map_or(done, |at| done + at + 1);
        let last = line[value.end()..].iter().position(is_end);
        done = last.map_or(line.len(), |at| value.end() + at);
        words.push(start + first..start + done);
    }
    words
}

/// What stands before a value in its line, or the last part of that.
fn before<'t>(text: &'t [u8], value: &Range<usize>) -> &'t [u8] {
    let near = &text[value.start.saturating_sub(PLACE_BYTES)..value.start];
    &near[memrchr(b'\n', near).map_or(0, |at| at + 1)..]
}

/// Whether a value is the id of a commit at the end of a sentence that says so.
pub(crate) fn is_commit(text: &[u8], value: &Range<usize>) -> bool {
    COMMIT.is_match(&text[value.clone()]) && NAMES_COMMIT.is_match(before(text, value))
}

/// Whether what stands behind the name of a secret is a sentence or a path.
///
/// It is only that if nothing near it looks like a value, because the name can belong to
/// that one.
pub(crate) fn says_no_value(text: &[u8], place: &Range<usize>, values: &mut Values) -> bool {
    let value = &text[place.clone()];
    let before = before(text, place);
    let after = &text[place.end..text.len().min(place.end + PLACE_BYTES)];
    let says = SAYS.is_match(value) && STATUS.is_match(before);
    let goes_on = FIRST.is_match(value)
        && before.trim_ascii_end().ends_with(b":")
        && MORE_WORDS.is_match(after);
    let is_ticket = || TICKET.is_match(&text[place.start - before.len()..place.end]);
    let is_sentence = || goes_on || says && SENTENCE.is_match(after) || is_ticket();
    // With a number, a path in quotes or of random letters can be the value.
    let is_random = |part| MIXED.is_match(part) || JOINED.is_match(part) && UNSPOKEN.is_match(part);
    let can_be_value = || {
        value.iter().any(u8::is_ascii_digit)
            && !value.ends_with(b"/id_ed25519")
            && (matches!(before.last(), Some(b'"' | b'\''))
                || value.split(|b| *b == b'/').any(is_random))
    };
    // Words behind an open path can be a password with blanks.
    let is_alone = || {
        let is_file = ROOT.is_match(value) || !ASSIGNS.is_match(before);
        (WORDS.is_match(value) && is_file && !can_be_value() || says) && ENDS.is_match(after)
    };
    let takes = goes_on && value != b"cannot" && !QUOTED.is_match(before);
    (is_alone() || is_sentence()) && !values.are_behind(text, place.end, takes)
}

/// Whether a value is a parameter of the arrow function around it, or a member of one, as
/// in `(password) => ({ password: password })`. No pattern can compare two words. In
/// quotes it is a text.
pub(crate) fn is_parameter(text: &[u8], place: &Range<usize>) -> bool {
    let before = before(text, place);
    if matches!(before.last(), Some(b'"' | b'\'' | b'`')) {
        return false;
    }
    let name = text[place.clone()].split(|b| *b == b'.').next();
    let mut groups = PARAMETERS.create_captures();
    PARAMETERS.captures(before, &mut groups);
    let parameters = groups.get_group(1).or(groups.get_group(2));
    parameters.is_some_and(|parameters| {
        let mut parameters = before[parameters].split(|b| *b == b',');
        parameters.any(|parameter| Some(parameter.trim_ascii()) == name)
    })
}

/// Lock files, and where the checksum stands in a line of each: the first group of the
/// pattern.
const CHECKSUMS: [(&str, &str); 5] = [
    ("go.sum", r"^[^ \t]+[ \t]+[^ \t]+[ \t]+(h1:[A-Za-z0-9+/]{43}=)[ \t\r]*$"),
    ("package-lock.json", r#"(?:^|[{,])[ \t]*"integrity"[ \t]*:[ \t]*"(SRI)""#),
    (
        "yarn.lock",
        r"^[ \t]+(?:integrity|checksum:)[ \t]*(SRI|(?:[0-9a-z]+/)?(?:[0-9a-f]{64}|[0-9a-f]{128}))[ \t\r]*$",
    ),
    ("Cargo.lock", r#"^checksum[ \t]*=[ \t]*"([0-9a-f]{64})"[ \t\r]*$"#),
    ("uv.lock", r#"[{,][ \t]*hash[ \t]*=[ \t]*"(sha256:[0-9a-f]{64})""#),
];

const SRI: &str = "(?:sha1-[A-Za-z0-9+/]{27}=|sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)";

static CHECKSUM: LazyLock<Vec<Regex>> =
    LazyLock::new(|| CHECKSUMS.iter().map(|(_, sum)| regex(&sum.replace("SRI", SRI))).collect());

/// The checksums in the text of a lock file. It keeps those of the last line, because a
/// lock file can be a single one, and nothing may read it for each value.
pub(crate) struct Checksums<'t> {
    pattern: &'static Regex,
    text: &'t [u8],
    line: Range<usize>,
    places: Vec<Range<usize>>,
}

impl<'t> Checksums<'t> {
    /// `None` when `path` names no lock file.
    pub fn of(path: &str, text: &'t [u8]) -> Option<Self> {
        let name = path.rsplit('/').next()?;
        let pattern = &CHECKSUM[CHECKSUMS.iter().position(|row| row.0 == name)?];
        let mut checksums = Checksums { pattern, text, line: 0..0, places: Vec::new() };
        checksums.read_line(0);
        Some(checksums)
    }

    fn read_line(&mut self, at: usize) {
        let from = memrchr(b'\n', &self.text[..at]).map_or(0, |at| at + 1);
        let to = memchr(b'\n', &self.text[at..]).map_or(self.text.len(), |n| at + n);
        count_work(to - from);
        let found = self.pattern.captures_iter(&self.text[from..to]);
        let places = found.filter_map(|line| line.get_group(1));
        self.places = places.map(|sum| from + sum.start..from + sum.end).collect();
        self.line = from..to;
    }

    /// Whether all of `place` belongs to a checksum, which is on one line.
    pub fn hold(&mut self, place: &Range<usize>) -> bool {
        if !(self.line.start..=self.line.end).contains(&place.start) {
            self.read_line(place.start);
        }
        let next = self.places.partition_point(|sum| sum.end < place.end);
        self.places.get(next).is_some_and(|sum| sum.start <= place.start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock;

    #[test]
    fn only_the_checksum_of_each_lock_file_counts() {
        let base64 = |len: usize| "Ab1+".repeat(len / 4 + 1)[..len].to_owned();
        let hex = |len: usize| "0a1b".repeat(len / 4);
        for (path, line, sum) in [
            ("a/go.sum", "example.com/a v1.0.0 SUM", format!("h1:{}=", base64(43))),
            ("package-lock.json", "  \"integrity\": \"SUM\",", format!("sha1-{}=", base64(27))),
            ("package-lock.json", "{\"integrity\":\"SUM\"}", format!("sha512-{}==", base64(86))),
            ("package-lock.json", "\"integrity\":\"SUM\"", format!("sha256-{}=", base64(43))),
            ("package-lock.json", "\"integrity\":\"SUM\"", format!("sha384-{}", base64(64))),
            ("yarn.lock", "  integrity SUM", format!("sha256-{}=", base64(43))),
            ("yarn.lock", "  integrity SUM\r", format!("sha384-{}", base64(64))),
            ("yarn.lock", "  integrity SUM", format!("sha1-{}=", base64(27))),
            ("yarn.lock", "  integrity SUM", format!("sha512-{}==", base64(86))),
            ("yarn.lock", "  checksum: 10c0/SUM", hex(128)),
            ("yarn.lock", "  checksum: SUM", hex(64)),
            ("Cargo.lock", "checksum = \"SUM\"", hex(64)),
            ("uv.lock", "sdist = { url = \"x\", hash = \"SUM\" }", format!("sha256:{}", hex(64))),
        ] {
            let is_checksum = |line: &str, sum: &str| {
                let text = format!("first line\n{line}\nlast line").replace("SUM", sum);
                let start = text.find(sum).unwrap();
                let mut checksums = Checksums::of(path, text.as_bytes()).unwrap();
                let end = start + sum.len();
                assert!(!checksums.hold(&(0..end)), "more than the checksum: {text}");
                checksums.hold(&(start..end)) && checksums.hold(&(start + 3..end - 2))
            };
            assert!(is_checksum(line, &sum), "{path}: {line}");
            assert!(!is_checksum(line, &format!("{sum}a")), "{path}: {line}");
            assert!(!is_checksum("token=SUM", &sum), "{path}");
            if !line.contains('{') {
                assert!(!is_checksum(&format!("x {line}"), &sum), "{path}: x {line}");
            }
            if !line.contains(['{', ':']) {
                assert!(!is_checksum(&format!("{line} x"), &sum), "{path}: {line} x");
            }
        }
        assert!(Checksums::of("a/go.sum.txt", b"").is_none());
    }

    #[test]
    fn a_lock_file_of_one_line_is_read_once() {
        let field = format!("\"integrity\":\"sha512-{}==\",", "a1".repeat(43));
        let first = field.find("sha512").unwrap();
        let text = field.repeat(1_000);
        clock::WORK.set(0);
        let mut checksums = Checksums::of("package-lock.json", text.as_bytes()).unwrap();
        for at in (first..text.len()).step_by(field.len()) {
            assert!(checksums.hold(&(at..at + field.len() - first - 2)));
        }
        assert_eq!(clock::WORK.get(), text.len());
    }
}
