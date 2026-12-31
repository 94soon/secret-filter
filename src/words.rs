//! The words that make a name the name of a secret.
//!
//! These are the only lists of them. The rule files take their words from here when the
//! crate is built, see `rules/fill.rs`.

/// The words that also a sentence uses for a secret. A `_` inside of a word can be
/// another separator or be left out.
pub(crate) const SPOKEN_WORDS: &[&str] =
    &["password", "secret", "token", "api_key", "access_key", "private_key", "credential"];

/// The words that only the names in code and in a configuration have.
pub(crate) const WRITTEN_WORDS: &[&str] = &[
    "passwd",
    "passphrase",
    "db_pass",
    "secret_key",
    "session_key",
    "signing_key",
    "encryption_key",
    "bearer",
    "webhook",
    "_pat",
    "_pwd",
];

/// What can follow such a word, behind an underscore. A number can too.
pub(crate) const QUALIFIERS: &[&str] = &[
    "id",
    "ids",
    "value",
    "val",
    "hash",
    "b64",
    "base64",
    "hex",
    "enc",
    "encrypted",
    "encoded",
    "raw",
    "str",
    "string",
    "pem",
    "cert",
    "json",
    "prod",
    "production",
    "dev",
    "development",
    "staging",
    "stage",
    "test",
    "local",
    "old",
    "new",
    "current",
    "primary",
    "secondary",
    "backup",
    "main",
    "default",
];
