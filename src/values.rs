use std::collections::HashSet;
use std::fmt;

use memchr::memmem;

use crate::names::may_name_secret;

/// A shorter value stands in too many texts by accident.
const MIN_CHARS: usize = 8;

/// Variables whose values stand in many texts. A secret with the same value cannot be
/// told apart from them.
const ORDINARY_NAMES: [&str; 6] = ["HOME", "USER", "LOGNAME", "HOSTNAME", "SHELL", "PWD"];

/// Lowercase words, one in each line.
const COMMON_WORDS: [&str; 2] =
    [include_str!("../words/english.txt"), include_str!("../words/technical.txt")];

/// The value of a secret variable. See [`secret_values`].
///
/// Do not log it. Only the [`Debug`](fmt::Debug) output is without the value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SecretValue<'a> {
    /// The name of the variable.
    pub name: &'a str,
    /// The value, without the white space around it.
    pub value: &'a str,
}

/// Shows the name, but not the value.
impl fmt::Debug for SecretValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("SecretValue").field("name", &self.name).finish_non_exhaustive()
    }
}

/// Picks the variables whose exact values are worth a search.
///
/// Pass the names and values of variables, such as those of an environment that the
/// caller has read. The result has each variable whose name says that it is a secret and
/// whose value is too rare to stand in a text by accident, in the order they came in.
///
/// Pass the values to [`FindOptions::literals`](crate::FindOptions::literals) to find
/// them wherever they stand, also without their name.
/// [`Found::literals`](crate::Found::literals) then leads from a finding back to the
/// name. When several variables have the same value, it leads to all of them.
///
/// The name has to be one of [`is_secret_name`](crate::is_secret_name), or have `_KEY` or
/// `_PASS` as its word. `PUBLIC_KEY` is left out. That function lists what can follow the
/// word. A name with `-`, `.` or `/` does not count.
///
/// These values are left out, because they are no secret or stand in many texts:
///
/// - A value with less than eight characters, or with only one or two different ones,
///   such as `--------`.
/// - A path that starts with `/`, `~/`, `./` or `../`. A value that starts with `/` and
///   has a `+` or `=` counts as Base64.
/// - An address without a user or password, and a reference such as
///   `op://vault/item/field`. This includes the address of a webhook, although it may be
///   a secret.
/// - A date of eight digits, such as `20260131`.
/// - A common English or technical word, in any case, and a common default value such as
///   `changeme` or `minioadmin`. A longer value that contains one is kept.
/// - What `HOME`, `USER`, `LOGNAME`, `HOSTNAME`, `SHELL` or `PWD` has as its value in
///   the same list.
///
/// The search finds a value only as a whole and in the same case. It does not find a
/// value that the text escapes, such as one with a `"` in JSON or a `&` in HTML. It finds
/// one in Base64 only from 16 characters of the encoded text on, and the `=` at the end
/// do not count. The README lists all limits.
///
/// The result holds the secrets themselves. The [`Debug`](fmt::Debug) output of a
/// [`SecretValue`] leaves the value out, but do not log its field `value`.
///
/// # Examples
///
/// ```
/// use secret_filter::{Filter, FindOptions, secret_values};
///
/// # let fake = secret_filter_fake::fake("strong-password", secret_filter_fake::seed());
/// # let password = fake.value();
/// let secrets =
///     secret_values([("USER", "app"), ("API_TOKEN", "disabled"), ("DB_PASSWORD", password)]);
/// let literals: Vec<&str> = secrets.iter().map(|secret| secret.value).collect();
///
/// let filter = Filter::builtin();
/// let text = format!("connected as app with {password}");
/// let found = filter.find(&text, &FindOptions { literals: &literals, ..Default::default() })?;
///
/// let names: Vec<&str> = found[0].literals.iter().map(|&i| secrets[i].name).collect();
/// assert_eq!(names, ["DB_PASSWORD"]);
/// assert_eq!(filter.mask(&text, &found, |_| "[hidden]"), "connected as app with [hidden]");
/// # Ok::<(), secret_filter::FindError>(())
/// ```
pub fn secret_values<'a>(
    variables: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<SecretValue<'a>> {
    let mut variables: Vec<_> = variables
        .into_iter()
        .map(|(name, value)| SecretValue { name, value: value.trim() })
        .collect();
    let ordinary: HashSet<&str> = variables
        .iter()
        .filter(|variable| ORDINARY_NAMES.contains(&variable.name))
        .map(|variable| variable.value)
        .collect();
    variables.retain(|&SecretValue { name, value }| {
        may_name_secret(name) && is_rare(value) && !ordinary.contains(value)
    });
    variables
}

fn is_rare(value: &str) -> bool {
    value.chars().count() >= MIN_CHARS
        && value.chars().collect::<HashSet<_>>().len() > 2
        && !is_path(value)
        && !is_plain_address(value)
        && !is_date(value)
        && !is_common_word(value)
}

fn is_path(value: &str) -> bool {
    ["~/", "./", "../"].iter().any(|start| value.starts_with(start))
        // One of 64 random values in Base64 starts with a slash too.
        || value.starts_with('/') && !value.contains(['+', '='])
}

/// Whether the value is an address, or a reference like `op://vault/item`, without a
/// login in it.
fn is_plain_address(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else { return false };
    let is_scheme = |b: u8| b.is_ascii_alphanumeric() || b"+.-".contains(&b);
    let server = rest.split(['/', '?', '#']).next().unwrap_or_default();
    scheme.bytes().all(is_scheme) && !server.contains('@')
}

/// Whether the value is a day of the years 1900 to 2099, written as `YYYYMMDD`.
fn is_date(value: &str) -> bool {
    let has_digits = value.len() == 8 && value.bytes().all(|b| b.is_ascii_digit());
    let number: u32 = value.parse().unwrap_or(0);
    has_digits
        && (1900..2100).contains(&(number / 10_000))
        && (1..=12).contains(&(number / 100 % 100))
        && (1..=31).contains(&(number % 100))
}

fn is_common_word(value: &str) -> bool {
    let line = format!("\n{}\n", value.to_ascii_lowercase());
    COMMON_WORDS.iter().any(|words| memmem::find(words.as_bytes(), line.as_bytes()).is_some())
}
