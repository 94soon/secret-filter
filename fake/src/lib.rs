//! Makes fake secrets for tests, so that no file has to hold one.
//!
//! [`fake`] takes the name of a rule of secret-filter and a seed. It returns a
//! value of the same shape as the real key, inside the text that the rule needs
//! around it:
//!
//! ```
//! use secret_filter_fake::{fake, seed};
//!
//! let key = fake("github-pat", seed());
//! assert!(key.value().starts_with("ghp_"));
//! assert!(key.text.contains(key.value()));
//! ```
//!
//! The same name and seed make the same text in Rust, in TypeScript and in the
//! shell, as long as the version of secret-filter stays the same.
//!
//! [`seed`] returns another number in each run and prints it. `cargo test` shows
//! that line when the test fails. Set the environment variable `FAKE_SEED` to the
//! number to get the values of that run again.
//!
//! The texts are made from the rule files alone, without the code that searches.
//! When the search loses a rule, a test with a fake for this rule fails.

#[path = "../../src/config.rs"]
#[allow(dead_code)]
mod config;
#[path = "../../rules/fill.rs"]
mod fill;
mod maker;
#[path = "../../src/syntax.rs"]
mod syntax;
#[path = "../../src/words.rs"]
mod words;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::{LazyLock, OnceLock};

use config::{Origin, Rules};
use maker::{Maker, Random, Shape};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Classes {
    whole_match: Vec<String>,
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    let mut rules = Rules::default();
    let nearby = fill::fill(include_str!("../../rules/nearby.toml"));
    for file in [include_str!("../../rules/gitleaks.toml"), &own_rules(), &nearby] {
        // The origin makes no difference to a fake.
        rules.extend(file, Origin::SecretFilter).expect("build.rs reads the same files");
    }
    let classes: Classes =
        toml::from_str(include_str!("../../rules/classes.toml")).expect("build.rs reads it too");
    for rule in &mut rules.rules {
        rule.whole_match = classes.whole_match.iter().any(|id| *id == rule.id);
    }
    rules
});
static SHAPES: LazyLock<BTreeMap<String, Shape>> =
    LazyLock::new(|| toml::from_str(include_str!("../shapes.toml")).expect("the file is tested"));

/// A made-up secret and the text it stands in. The secret is ASCII.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Fake {
    /// The name that [`fake`] got.
    pub name: String,
    /// The seed that [`fake`] got.
    pub seed: u32,
    /// A text in which the rule finds the value. Put it on a line of its own.
    pub text: String,
    /// The first byte of the value in `text`.
    pub start: usize,
    /// The byte after the value. It equals `start` when the rule judges only the
    /// path.
    pub end: usize,
    /// The path that the text needs, for a rule that searches certain files only.
    pub path: Option<String>,
}

impl Fake {
    /// The secret alone, for a test that brings its own text.
    pub fn value(&self) -> &str {
        &self.text[self.start..self.end]
    }
}

/// Shows how to make the value again, but not the value.
impl fmt::Debug for Fake {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "fake({:?}, {})", self.name, self.seed)
    }
}

/// Makes the fake for the name of a rule or a shape. See [`rules`] and
/// [`shapes`].
///
/// For a second value of the same rule, take another seed, such as `seed() + 1`.
///
/// # Panics
///
/// Panics when there is no rule and no shape with this name.
#[track_caller]
pub fn fake(name: &str, seed: u32) -> Fake {
    let Some(maker) = maker(name) else { panic!("no rule or shape has the name {name:?}") };
    let Some(made) = maker.make(&mut Random::new(name, seed)) else {
        panic!("{name} needs an entry in fake/shapes.toml");
    };
    Fake {
        name: name.to_owned(),
        seed,
        text: made.text,
        start: made.value.start,
        end: made.value.end,
        path: made.path,
    }
}

fn maker(name: &str) -> Option<&'static Maker> {
    static MAKERS: LazyLock<HashMap<&str, OnceLock<Maker>>> =
        LazyLock::new(|| rules().chain(shapes()).map(|name| (name, OnceLock::new())).collect());

    Some(MAKERS.get(name)?.get_or_init(|| {
        // The pattern of these two is for the name alone, so it cannot judge a value.
        let has_value = !["value-after-name", "value-after-longer-name"].contains(&name);
        let rule = RULES.rules.iter().find(|rule| has_value && rule.id == name);
        Maker::new(SHAPES.get(name), rule, &RULES.allowlists)
    }))
}

/// The text of `rules/own.toml` with the words for secrets in place. gitleaks can load
/// it.
pub fn own_rules() -> String {
    fill::fill(include_str!("../../rules/own.toml"))
}

/// The names of all rules that secret-filter searches with.
pub fn rules() -> impl Iterator<Item = &'static str> {
    RULES.rules.iter().map(|rule| &*rule.id)
}

/// The names of values that have no rule of their own, such as `password`. Their
/// text is the value alone. A test puts it behind a name such as `DB_PASSWORD=`.
pub fn shapes() -> impl Iterator<Item = &'static str> {
    SHAPES.keys().map(String::as_str).filter(|name| !rules().any(|rule| rule == *name))
}

/// The seed of this run: the one in the environment variable `FAKE_SEED`, or a
/// new one, which is then printed to standard error.
///
/// Call it in each test. The test runner of Rust shows the line only for the
/// test that asked for the seed.
///
/// # Panics
///
/// Panics when `FAKE_SEED` is not a number from 0 to 4294967295.
pub fn seed() -> u32 {
    // Half of the range, so that a test can add to it.
    static NEW: LazyLock<u32> =
        LazyLock::new(|| RandomState::new().build_hasher().finish() as u32 >> 1);

    if let Some(given) = std::env::var_os("FAKE_SEED") {
        // `parse` alone takes a plus sign too.
        let digits = given.to_str().filter(|given| given.bytes().all(|b| b.is_ascii_digit()));
        let given = digits.and_then(|digits| digits.parse().ok());
        return given.expect("FAKE_SEED has to be a number from 0 to 4294967295");
    }
    eprintln!("Set FAKE_SEED={} to get the same fake secrets again.", *NEW);
    *NEW
}
