//! Finds and masks secrets in text.
//!
//! The rules are the default rules of [gitleaks] 8.30.1 and a few of our own.
//! A result says where a secret is and which rule found it, never the secret.
//!
//! ```
//! use secret_filter::{Class, Filter, FindOptions};
//!
//! # let fake = secret_filter_fake::fake("password", secret_filter_fake::seed());
//! # let password = fake.value();
//! let filter = Filter::builtin();
//! let text = format!("clone https://deploy:{password}@git.example.com/app.git");
//!
//! let found = filter.find(&text, &FindOptions::default())?;
//! assert_eq!(found[0].class, Class::Key);
//!
//! let masked = filter.mask(&text, &found, |_| "[hidden]");
//! assert_eq!(masked, "clone https://deploy:[hidden]@git.example.com/app.git");
//! # Ok::<(), secret_filter::FindError>(())
//! ```
//!
//! What to do with a finding is up to the caller. Pick the [`Class`]es that fit
//! the place: a program that blocks a command may want only [`Class::Key`], and
//! one that masks a log may want all of them.
//!
//! An organization can add rules for its own keys and for personal data in a rule
//! file. See [`Filter::from_rule_file`].
//!
//! A program that knows the secrets of its environment can also search for these exact
//! values. [`secret_values`] picks those that are worth it.
//!
//! [`SecretFileNames`] tells whether a path is the name of a secret file, such as `.env`.
//!
//! [gitleaks]: https://github.com/gitleaks/gitleaks

mod behind_names;
mod clock;
mod config;
mod copies;
mod decode;
mod file_names;
mod filter;
mod find;
mod mask;
mod names;
mod non_secrets;
mod rule_file;
mod search;
mod syntax;
mod values;
mod words;

pub use config::{Class, ConfigError, Origin};
pub use file_names::{FileNameEntry, FileNameListError, FileNameMatch, SecretFileNames};
pub use filter::{AllowedCommit, Filter};
pub use find::{FindError, FindOptions, Found, MAX_FINDINGS, MAX_INPUT_BYTES, RuleTime};
pub use names::is_secret_name;
pub use rule_file::{RuleFileError, RuleFileIssue};
pub use values::{SecretValue, secret_values};

/// Examples of rule files, with what [`Filter::from_rule_file`] answers and what
/// the filter finds.
///
/// A program that uses rule files can read them in its own tests. The text is
/// TOML, and the comment at its start explains the fields.
pub const RULE_FILE_EXAMPLES: &str = include_str!("../rule-files/examples.toml");

/// The licenses of the work this crate contains. A program that embeds the crate
/// has to ship this text.
pub const THIRD_PARTY_NOTICES: &str = include_str!("../THIRD_PARTY_NOTICES");
