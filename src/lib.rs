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
//! [gitleaks]: https://github.com/gitleaks/gitleaks

mod clock;
mod config;
mod decode;
mod filter;
mod find;
mod mask;
mod syntax;

pub use config::{Class, ConfigError, Origin};
pub use filter::{AllowedCommit, Filter};
pub use find::{FindError, FindOptions, Found, MAX_FINDINGS, MAX_INPUT_BYTES};

/// The licenses of the work this crate contains. A program that embeds the crate
/// has to ship this text.
pub const THIRD_PARTY_NOTICES: &str = include_str!("../THIRD_PARTY_NOTICES");
