//! The interface between secret-filter and `index.ts`. Only `index.ts` may call
//! it.
//!
//! The host writes an argument to memory from [`alloc`] and passes its address
//! and length. The function takes the memory over. A result is JSON, or plain
//! text for [`mask`], and stays readable until the next call. A function that
//! can fail returns whether it worked. After a failure the result is an [`Error`].
#![cfg(target_family = "wasm")]

use std::cell::{Cell, RefCell};
use std::ptr;
use std::time::Duration;

use secret_filter::{
    Class, Filter, FindError, FindOptions, Found, Origin, RuleFileIssue, SecretFileNames,
};
use serde::{Deserialize, Serialize};

#[link(wasm_import_module = "secret_filter")]
unsafe extern "C" {
    /// Asks for the replacement of the finding in the result. The host answers
    /// with [`set_replacement`] before it returns.
    safe fn replace();
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Options {
    path: Option<String>,
    literals: Vec<String>,
    honor_allow_comments: bool,
    nearby: bool,
    skip_non_secrets: Option<String>,
    copies: bool,
    time_limit_ms: Option<u32>,
}

/// A [`Found`] whose range counts UTF-16 code units, like a string of
/// JavaScript.
#[derive(Serialize, Deserialize)]
struct Item {
    rule: String,
    name: String,
    class: String,
    origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vendor: Option<String>,
    start: usize,
    end: usize,
    line: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    literals: Vec<usize>,
}

#[derive(Serialize)]
struct Secret<'a> {
    name: &'a str,
    value: &'a str,
}

/// The answer about a path that is the name of a secret file.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileName<'a> {
    id: &'a str,
    pattern: &'a str,
    is_sample: bool,
    even_committed: bool,
}

#[derive(Serialize)]
struct Error {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    issues: Vec<Issue>,
}

#[derive(Serialize)]
struct Issue {
    line: usize,
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Time {
    rule: String,
    time_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
}

thread_local! {
    static RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static REPLACEMENT: Cell<String> = const { Cell::new(String::new()) };
}

#[unsafe(no_mangle)]
extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0_u8; len].into_boxed_slice()).cast()
}

/// Takes over memory from [`alloc`].
fn take(at: *mut u8, len: usize) -> Vec<u8> {
    // SAFETY: the host passes what `alloc(len)` returned, once.
    unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(at, len)) }.into_vec()
}

fn take_text(at: *mut u8, len: usize) -> String {
    String::from_utf8(take(at, len)).expect("TextEncoder writes UTF-8")
}

#[unsafe(no_mangle)]
extern "C" fn result_at() -> *const u8 {
    RESULT.with_borrow(|result| result.as_ptr())
}

#[unsafe(no_mangle)]
extern "C" fn result_len() -> usize {
    RESULT.with_borrow(Vec::len)
}

fn set_result(value: &impl Serialize) {
    RESULT.set(serde_json::to_vec(value).expect("the value has no maps"));
}

fn fail(code: &'static str, message: &impl ToString) {
    set_result(&Error { code, message: message.to_string(), issues: Vec::new() });
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Config {
    One(String),
    Layers(Vec<String>),
    #[serde(rename_all = "camelCase")]
    RuleFile {
        rule_file: String,
    },
}

/// Creates a filter from a [`Config`]. An empty text means the built-in rules.
/// Returns null on failure.
#[unsafe(no_mangle)]
extern "C" fn filter_new(at: *mut u8, len: usize) -> *mut Filter {
    let config = serde_json::from_slice(&take(at, len)).expect("index.ts checks the types");
    let filter = match config {
        Config::One(text) if text.is_empty() => Ok(Filter::builtin()),
        Config::One(text) => Filter::with_config(&text).map_err(|e| fail("CONFIG", &e)),
        Config::Layers(texts) => {
            Filter::with_configs(&texts.iter().map(String::as_str).collect::<Vec<_>>())
                .map_err(|e| fail("CONFIG", &e))
        }
        Config::RuleFile { rule_file } => Filter::from_rule_file(&rule_file).map_err(|e| {
            let issue = |i: &RuleFileIssue| Issue { line: i.line, message: i.message.clone() };
            set_result(&Error {
                code: "RULE_FILE",
                message: e.to_string(),
                issues: e.issues().iter().map(issue).collect(),
            });
        }),
    };
    filter.map_or(ptr::null_mut(), |filter| Box::into_raw(Box::new(filter)))
}

#[unsafe(no_mangle)]
extern "C" fn filter_free(filter: *mut Filter) {
    // SAFETY: the host passes what `filter_new` returned, once.
    drop(unsafe { Box::from_raw(filter) });
}

/// Takes a list of names with their values. The result is a list of [`Secret`]. This
/// cannot fail.
#[unsafe(no_mangle)]
extern "C" fn secret_values(at: *mut u8, len: usize) {
    let variables: Vec<(String, String)> =
        serde_json::from_slice(&take(at, len)).expect("index.ts checks the types");
    let variables = variables.iter().map(|(name, value)| (&**name, &**value));
    let secrets = secret_filter::secret_values(variables);
    let secrets: Vec<Secret> =
        secrets.into_iter().map(|s| Secret { name: s.name, value: s.value }).collect();
    set_result(&secrets);
}

/// The result is a [`FileName`] or null. This cannot fail.
#[unsafe(no_mangle)]
extern "C" fn judge_file_name(at: *mut u8, len: usize) {
    thread_local! {
        static NAMES: SecretFileNames = SecretFileNames::builtin();
    }
    NAMES.with(|names| {
        set_result(&names.judge(take(at, len)).map(|found| FileName {
            id: &found.entry.id,
            pattern: &found.entry.pattern,
            is_sample: found.is_sample,
            even_committed: found.even_committed,
        }));
    });
}

/// The result is `true` or `false`.
#[unsafe(no_mangle)]
extern "C" fn excludes_path(filter: *const Filter, at: *mut u8, len: usize) -> bool {
    // SAFETY: the host passes a filter that it has not freed.
    let filter = unsafe { &*filter };
    match filter.excludes_path(&take_text(at, len)) {
        Ok(excluded) => {
            set_result(&excluded);
            true
        }
        Err(e) => {
            fail(code_of(&e), &e);
            false
        }
    }
}

fn code_of(error: &FindError) -> &'static str {
    match error {
        FindError::InputTooLarge => "INPUT_TOO_LARGE",
        FindError::TimeLimit => "TIME_LIMIT",
        FindError::TooManyFindings => "TOO_MANY_FINDINGS",
        FindError::EmptyLiteral => "EMPTY_LITERAL",
        _ => "RULE_TOO_LARGE",
    }
}

#[unsafe(no_mangle)]
extern "C" fn find(
    filter: *const Filter,
    text_at: *mut u8,
    text_len: usize,
    options_at: *mut u8,
    options_len: usize,
) -> bool {
    // SAFETY: the host passes a filter that it has not freed.
    let filter = unsafe { &*filter };
    let text = take_text(text_at, text_len);
    match with_options(&take(options_at, options_len), |options| filter.find(&text, options)) {
        Ok(found) => {
            set_result(&to_utf16(&text, &found));
            true
        }
        Err(e) => {
            fail(code_of(&e), &e);
            false
        }
    }
}

/// The result is a list of [`Time`]. This cannot fail.
#[unsafe(no_mangle)]
extern "C" fn time_rules(
    filter: *const Filter,
    text_at: *mut u8,
    text_len: usize,
    options_at: *mut u8,
    options_len: usize,
) {
    // SAFETY: the host passes a filter that it has not freed.
    let filter = unsafe { &*filter };
    let text = take_text(text_at, text_len);
    let times =
        with_options(&take(options_at, options_len), |options| filter.time_rules(&text, options));
    let times: Vec<Time> = times
        .into_iter()
        .map(|item| Time {
            rule: item.rule.into(),
            time_ms: item.time.as_secs_f64() * 1000.0,
            error: item.error.as_ref().map(code_of),
        })
        .collect();
    set_result(&times);
}

fn with_options<T>(json: &[u8], run: impl FnOnce(&FindOptions) -> T) -> T {
    let given: Options = serde_json::from_slice(json).expect("index.ts checks the types");
    let literals: Vec<&str> = given.literals.iter().map(String::as_str).collect();
    let mut options = FindOptions {
        path: given.path.as_deref(),
        literals: &literals,
        honor_allow_comments: given.honor_allow_comments,
        nearby: given.nearby,
        skip_non_secrets: given.skip_non_secrets.as_deref(),
        copies: given.copies,
        ..Default::default()
    };
    if let Some(limit) = given.time_limit_ms {
        options.time_limit = Duration::from_millis(limit.into());
    }
    run(&options)
}

#[unsafe(no_mangle)]
extern "C" fn mask(
    filter: *const Filter,
    text_at: *mut u8,
    text_len: usize,
    found_at: *mut u8,
    found_len: usize,
) -> bool {
    // SAFETY: the host passes a filter that it has not freed.
    let filter = unsafe { &*filter };
    let text = take_text(text_at, text_len);
    let items: Vec<Item> =
        serde_json::from_slice(&take(found_at, found_len)).expect("index.ts checks the types");
    let Some(found) = to_utf8(&text, items) else {
        fail("RANGE", &"a finding does not belong to the text");
        return false;
    };
    // The findings come in the order of their place.
    let mut unit = units_before(&text);
    let masked = filter.mask(&text, &found, |item| {
        set_result(&to_item(item, unit(item.start), unit(item.end)));
        replace();
        REPLACEMENT.take()
    });
    RESULT.set(masked.into_bytes());
    true
}

#[unsafe(no_mangle)]
extern "C" fn set_replacement(at: *mut u8, len: usize) {
    REPLACEMENT.set(take_text(at, len));
}

fn to_utf16(text: &str, found: &[Found]) -> Vec<Item> {
    let mut places: Vec<usize> = found.iter().flat_map(|item| [item.start, item.end]).collect();
    places.sort_unstable();
    places.dedup();
    let units: Vec<usize> = places.iter().copied().map(units_before(text)).collect();
    let unit = |place| units[places.binary_search(&place).expect("every place is listed")];
    found.iter().map(|item| to_item(item, unit(item.start), unit(item.end))).collect()
}

/// Counts the UTF-16 code units before a place. Each place has to be behind the last
/// one, so that all of them together take one way through the text.
fn units_before(text: &str) -> impl FnMut(usize) -> usize {
    let (mut units, mut at) = (0, 0);
    move |place| {
        units += text[at..place].encode_utf16().count();
        at = place;
        units
    }
}

fn to_item(item: &Found, start: usize, end: usize) -> Item {
    Item {
        rule: item.rule.to_string(),
        name: item.name.to_string(),
        class: match item.class {
            Class::Key => "key",
            Class::Assigned => "assigned",
            Class::Guess => "guess",
            Class::Personal => "personal",
        }
        .to_owned(),
        origin: match item.origin {
            Origin::Gitleaks => "gitleaks",
            Origin::SecretFilter => "secret-filter",
            Origin::Config => "config",
            Origin::RuleFile => "rule-file",
            Origin::Literal => "literal",
        }
        .to_owned(),
        vendor: item.vendor.as_deref().map(str::to_owned),
        start,
        end,
        line: item.line,
        literals: item.literals.clone(),
    }
}

/// Returns `None` when a range is not in the text or splits a character.
fn to_utf8(text: &str, items: Vec<Item>) -> Option<Vec<Found>> {
    let mut places: Vec<usize> = items.iter().flat_map(|item| [item.start, item.end]).collect();
    places.sort_unstable();
    places.dedup();
    let mut bytes = Vec::with_capacity(places.len());
    let mut units = 0;
    let mut chars = text.char_indices();
    for &place in &places {
        while units < place {
            units += chars.next()?.1.len_utf16();
        }
        if units > place {
            return None;
        }
        bytes.push(chars.offset());
    }
    let byte = |place| bytes[places.binary_search(&place).expect("every place is listed")];
    items
        .into_iter()
        .map(|item| {
            let class = match item.class.as_str() {
                "key" => Class::Key,
                "assigned" => Class::Assigned,
                "personal" => Class::Personal,
                _ => Class::Guess,
            };
            let origin = match item.origin.as_str() {
                "gitleaks" => Origin::Gitleaks,
                "secret-filter" => Origin::SecretFilter,
                "rule-file" => Origin::RuleFile,
                "literal" => Origin::Literal,
                _ => Origin::Config,
            };
            let (start, end) = (byte(item.start), byte(item.end));
            (start <= end).then(|| Found {
                rule: item.rule.into(),
                name: item.name.into(),
                class,
                origin,
                vendor: item.vendor.map(Into::into),
                start,
                end,
                line: item.line,
                literals: item.literals,
            })
        })
        .collect()
}
