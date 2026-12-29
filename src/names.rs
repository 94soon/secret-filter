//! The words that make the name of a variable the name of a secret.

/// What a name can end in. The patterns in `rules/own.toml` have the same words.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "dbpass",
    "db_pass",
    "secret",
    "token",
    "secretkey",
    "secret_key",
    "sessionkey",
    "session_key",
    "apikey",
    "api_key",
    "accesskey",
    "access_key",
    "privatekey",
    "private_key",
    "signingkey",
    "signing_key",
    "encryptionkey",
    "encryption_key",
    "credential",
    "bearer",
    "webhook",
    "_pat",
    "_pwd",
];

/// What can follow such a word, behind an underscore. A number can too.
const QUALIFIERS: &[&str] = &[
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

/// Whether the name of a variable says that its value is a secret.
///
/// The name has to end in a word for a secret, such as `PASSWORD`, `SECRET`, `TOKEN`,
/// `API_KEY` or `CREDENTIAL`. The case does not matter. Only these can follow the word:
///
/// - The `s` of a plural, as in `API_KEYS`. `MAX_TOKENS` counts for this reason too.
/// - A number, with or without an underscore, as in `API_KEY2` and `API_KEY_2`.
/// - One or more of these endings, each behind an underscore: `ID`, `IDS`, `VALUE`,
///   `VAL`, `HASH`, `B64`, `BASE64`, `HEX`, `ENC`, `ENCRYPTED`, `ENCODED`, `RAW`, `STR`,
///   `STRING`, `PEM`, `CERT`, `JSON`, `PROD`, `PRODUCTION`, `DEV`, `DEVELOPMENT`,
///   `STAGING`, `STAGE`, `TEST`, `LOCAL`, `OLD`, `NEW`, `CURRENT`, `PRIMARY`,
///   `SECONDARY`, `BACKUP`, `MAIN` and `DEFAULT`.
///
/// A name with other characters than ASCII letters, digits and `_`, such as `-`, `.` or
/// `/`, does not count.
///
/// # Examples
///
/// ```
/// use secret_filter::is_secret_name;
///
/// assert!(is_secret_name("GITHUB_TOKEN"));
/// assert!(is_secret_name("api_key_old"));
/// assert!(is_secret_name("DB_CREDENTIALS2"));
/// assert!(!is_secret_name("TOKEN_FILE"));
/// ```
pub fn is_secret_name(name: impl AsRef<[u8]>) -> bool {
    ends_in_word(name.as_ref(), |start| {
        SECRET_WORDS.iter().any(|word| start.ends_with(word.as_bytes()))
    })
}

/// Whether the value of a variable is worth a comparison by its name. A name such as
/// `STRIPE_KEY` or `SMTP_PASS` says less than those of [`is_secret_name`], but the
/// value still has to be a rare one.
pub(crate) fn may_name_secret(name: &str) -> bool {
    is_secret_name(name)
        || ends_in_word(name.as_bytes(), |start| {
            start.ends_with(b"_pass") || start.ends_with(b"_key") && !start.ends_with(b"public_key")
        })
}

/// Asks about the lowercase name, and about what is left of it without the qualifiers
/// at its end. Each time, a number and the `s` of a plural do not count.
fn ends_in_word(name: &[u8], is_match: impl Fn(&[u8]) -> bool) -> bool {
    if !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return false;
    }
    let name = name.to_ascii_lowercase();
    let mut start = &name[..];
    loop {
        let digits = start.iter().rev().take_while(|b| b.is_ascii_digit()).count();
        let word = &start[..start.len() - digits];
        if is_match(word) || word.strip_suffix(b"s").is_some_and(&is_match) {
            return true;
        }
        let Some(at) = start.iter().rposition(|b| *b == b'_') else { return false };
        let last = &start[at + 1..];
        let is_number = !last.is_empty() && last.iter().all(u8::is_ascii_digit);
        if !is_number && !QUALIFIERS.iter().any(|word| word.as_bytes() == last) {
            return false;
        }
        start = &start[..at];
    }
}
