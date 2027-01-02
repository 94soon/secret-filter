//! The interface between secret-filter and `secret_filter/__init__.py`. Only that
//! module may use it.
//!
//! A place in a text counts the characters of Python, which are code points.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;
use std::time::Duration;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;
use secret_filter::{Class, FindError, FindOptions, Found, Origin, SecretFileNames};

/// A text with U+FFFD for each surrogate, which UTF-8 cannot hold. It has as many
/// characters as the one of Python.
struct Text(String);

impl<'py> FromPyObject<'_, 'py> for Text {
    type Error = PyErr;

    fn extract(object: Borrowed<'_, 'py, PyAny>) -> PyResult<Self> {
        let text = object.cast::<PyString>()?;
        if let Ok(text) = text.to_str() {
            return Ok(Text(text.to_owned()));
        }
        let units: Vec<u8> =
            text.call_method1("encode", ("utf-32-le", "surrogatepass"))?.extract()?;
        let chars = units.chunks_exact(4).map(|unit| {
            let code = u32::from_le_bytes(unit.try_into().expect("a chunk has four bytes"));
            char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
        });
        Ok(Text(chars.collect()))
    }
}

/// The keys of the options in `__init__.py`.
#[derive(FromPyObject)]
#[pyo3(from_item_all)]
struct Options {
    path: Option<Text>,
    literals: Vec<Text>,
    honor_allow_comments: bool,
    nearby: bool,
    skip_non_secrets: Option<Text>,
    copies: bool,
    time_limit: f64,
}

impl Options {
    fn run<T>(&self, run: impl FnOnce(&FindOptions) -> T) -> PyResult<T> {
        let time_limit = Duration::try_from_secs_f64(self.time_limit)
            .map_err(|_| PyValueError::new_err("the time limit is not a number of seconds"))?;
        let literals: Vec<&str> = self.literals.iter().map(|literal| &*literal.0).collect();
        Ok(run(&FindOptions {
            path: self.path.as_ref().map(|path| &*path.0),
            literals: &literals,
            honor_allow_comments: self.honor_allow_comments,
            nearby: self.nearby,
            skip_non_secrets: self.skip_non_secrets.as_ref().map(|path| &*path.0),
            copies: self.copies,
            time_limit,
        }))
    }
}

/// The fields of `Found` in `__init__.py`, in their order.
type Item = (String, String, String, String, Option<String>, usize, usize, usize, Vec<usize>);

#[derive(FromPyObject)]
enum Config {
    One(Text),
    Layers(Vec<Text>),
}

#[pyclass(frozen)]
struct Filter(secret_filter::Filter);

#[pymethods]
impl Filter {
    #[new]
    fn new(py: Python, config: Config) -> PyResult<Self> {
        guarded(py, || {
            let filter = match config {
                Config::One(text) if text.0.is_empty() => Ok(secret_filter::Filter::builtin()),
                Config::One(text) => secret_filter::Filter::with_config(&text.0),
                Config::Layers(texts) => secret_filter::Filter::with_configs(
                    &texts.iter().map(|text| &*text.0).collect::<Vec<_>>(),
                ),
            };
            filter.map(Filter).map_err(|e| error(py, "CONFIG", &e, Vec::new()))
        })
    }

    #[staticmethod]
    fn from_rule_file(py: Python, rule_file: Text) -> PyResult<Self> {
        guarded(py, || {
            secret_filter::Filter::from_rule_file(&rule_file.0).map(Filter).map_err(|e| {
                let issues = e.issues().iter().map(|i| (i.line, i.message.clone())).collect();
                error(py, "RULE_FILE", &e, issues)
            })
        })
    }

    fn excludes_path(&self, py: Python, path: Text) -> PyResult<bool> {
        guarded(py, || self.0.excludes_path(&path.0).map_err(|e| find_error(py, &e)))
    }

    fn find(&self, py: Python, text: Text, options: Options) -> PyResult<Vec<Item>> {
        guarded(py, || {
            // Other threads of Python run meanwhile.
            let found = py.detach(|| options.run(|options| self.0.find(&text.0, options)))?;
            Ok(to_chars(&text.0, &found.map_err(|e| find_error(py, &e))?))
        })
    }

    /// Returns the rule, the seconds and the code of the error for each rule.
    fn time_rules(
        &self,
        py: Python,
        text: Text,
        options: Options,
    ) -> PyResult<Vec<(String, f64, Option<&'static str>)>> {
        guarded(py, || {
            let times = py.detach(|| options.run(|options| self.0.time_rules(&text.0, options)))?;
            let times = times.into_iter().map(|item| {
                (item.rule.into(), item.time.as_secs_f64(), item.error.as_ref().map(code_of))
            });
            Ok(times.collect())
        })
    }

    /// `replacement` gets the same fields as [`Filter::find`] returns.
    fn mask(
        &self,
        py: Python,
        text: Text,
        found: Vec<Item>,
        replacement: &Bound<PyAny>,
    ) -> PyResult<String> {
        guarded(py, || {
            let text = text.0;
            let found = to_bytes(&text, found).ok_or_else(|| {
                error(py, "RANGE", &"a finding does not belong to the text", Vec::new())
            })?;
            let mut result = Ok(());
            // The findings come in the order of their place.
            let mut chars = chars_before(&text);
            let masked = self.0.mask(&text, &found, |item| {
                if result.is_err() {
                    return String::new();
                }
                let item = to_item(item, chars(item.start), chars(item.end));
                let made = replacement.call1((item,)).and_then(|made| made.extract::<Text>());
                made.map(|made| made.0).unwrap_or_else(|e| {
                    result = Err(e);
                    String::new()
                })
            });
            result.map(|()| masked)
        })
    }
}

/// Returns the name and the value of each secret.
#[pyfunction]
fn secret_values(py: Python, variables: Vec<(Text, Text)>) -> PyResult<Vec<(String, String)>> {
    guarded(py, || {
        let variables = variables.iter().map(|(name, value)| (&*name.0, &*value.0));
        let secrets = secret_filter::secret_values(variables).into_iter();
        Ok(secrets.map(|secret| (secret.name.to_owned(), secret.value.to_owned())).collect())
    })
}

/// The fields of `FileNameMatch` in `__init__.py`, in their order.
type Match = (String, String, bool, bool);

#[pyfunction]
fn judge_file_name(py: Python, path: Text) -> PyResult<Option<Match>> {
    static NAMES: LazyLock<SecretFileNames> = LazyLock::new(SecretFileNames::builtin);
    guarded(py, || {
        Ok(NAMES.judge(path.0).map(|found| {
            let entry = found.entry;
            (entry.id.to_string(), entry.pattern.to_string(), found.is_sample, found.even_committed)
        }))
    })
}

#[pymodule]
fn _native(module: &Bound<PyModule>) -> PyResult<()> {
    module.add_class::<Filter>()?;
    module.add_function(wrap_pyfunction!(secret_values, module)?)?;
    module.add_function(wrap_pyfunction!(judge_file_name, module)?)
}

/// Runs the body of each call. A panic would be no `Exception` in Python, so that a program
/// could take it for something else than a text that was not checked.
fn guarded<T>(py: Python, run: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    catch_unwind(AssertUnwindSafe(run))
        .unwrap_or_else(|_| Err(error(py, "CRASH", &"the filter stopped unexpectedly", Vec::new())))
}

/// Makes a `SecretFilterError`, with the line and the message of each issue.
fn error(py: Python, code: &str, message: &impl ToString, issues: Vec<(usize, String)>) -> PyErr {
    let make = || {
        let module = py.import("secret_filter")?;
        let issue = module.getattr("RuleFileIssue")?;
        let issues: Vec<_> =
            issues.into_iter().map(|fields| issue.call1(fields)).collect::<PyResult<_>>()?;
        module.getattr("SecretFilterError")?.call1((code, message.to_string(), issues))
    };
    make().map_or_else(|e| e, PyErr::from_value)
}

fn find_error(py: Python, e: &FindError) -> PyErr {
    error(py, code_of(e), e, Vec::new())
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

fn to_chars(text: &str, found: &[Found]) -> Vec<Item> {
    let places = places(found.iter().map(|item| (item.start, item.end)));
    let chars: Vec<usize> = places.iter().copied().map(chars_before(text)).collect();
    let char = |place| chars[places.binary_search(&place).expect("every place is listed")];
    found.iter().map(|item| to_item(item, char(item.start), char(item.end))).collect()
}

/// Lists each place once, in order.
fn places(ranges: impl Iterator<Item = (usize, usize)>) -> Vec<usize> {
    let mut places: Vec<usize> = ranges.flat_map(|(start, end)| [start, end]).collect();
    places.sort_unstable();
    places.dedup();
    places
}

/// Counts the characters before a place. Each place has to be behind the last one, so
/// that all of them together take one way through the text.
fn chars_before(text: &str) -> impl FnMut(usize) -> usize {
    let (mut chars, mut at) = (0, 0);
    move |place| {
        chars += text[at..place].chars().count();
        at = place;
        chars
    }
}

const CLASSES: [(&str, Class); 4] = [
    ("key", Class::Key),
    ("assigned", Class::Assigned),
    ("guess", Class::Guess),
    ("personal", Class::Personal),
];

const ORIGINS: [(&str, Origin); 5] = [
    ("gitleaks", Origin::Gitleaks),
    ("secret-filter", Origin::SecretFilter),
    ("config", Origin::Config),
    ("rule-file", Origin::RuleFile),
    ("literal", Origin::Literal),
];

fn name_of<T: Copy + PartialEq>(names: &[(&str, T)], value: T) -> String {
    names.iter().find(|(_, other)| *other == value).expect("every value is listed").0.to_owned()
}

fn to_item(item: &Found, start: usize, end: usize) -> Item {
    (
        item.rule.to_string(),
        item.name.to_string(),
        name_of(&CLASSES, item.class),
        name_of(&ORIGINS, item.origin),
        item.vendor.as_deref().map(str::to_owned),
        start,
        end,
        item.line,
        item.literals.clone(),
    )
}

/// Returns `None` when a range is not in the text, or a class or an origin has no such
/// name.
fn to_bytes(text: &str, items: Vec<Item>) -> Option<Vec<Found>> {
    let places = places(items.iter().map(|item| (item.5, item.6)));
    let mut bytes = Vec::with_capacity(places.len());
    let mut ends = text.char_indices().map(|(at, _)| at).chain([text.len()]).enumerate();
    for &place in &places {
        bytes.push(ends.find(|(chars, _)| *chars == place)?.1);
    }
    let byte = |place| bytes[places.binary_search(&place).expect("every place is listed")];
    let item = |(rule, name, class, origin, vendor, start, end, line, literals): Item| {
        (start <= end).then_some(Found {
            rule: rule.into(),
            name: name.into(),
            class: CLASSES.iter().find(|(name, _)| *name == class)?.1,
            origin: ORIGINS.iter().find(|(name, _)| *name == origin)?.1,
            vendor: vendor.map(Into::into),
            start: byte(start),
            end: byte(end),
            line,
            literals,
        })
    };
    items.into_iter().map(item).collect()
}
