//! Tells whether a path is the name of a secret file.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::Error;

const BUILTIN: &str = include_str!("../secret-files/names.toml");

/// The names of secret files, such as `.env`, `*.pem` and `.aws/credentials`.
///
/// It answers one question: is this path the name of a secret file? It looks at the
/// path alone. It does not read commands, the disk, git or settings, and it blocks
/// nothing. Which paths to ask about, and what follows from an answer, is up to the
/// caller.
///
/// # Examples
///
/// ```
/// use secret_filter::SecretFileNames;
///
/// let names = SecretFileNames::builtin();
///
/// let found = names.judge("deploy/.env.production").unwrap();
/// assert_eq!(found.entry.id, "dotenv");
/// assert!(!found.is_sample);
///
/// assert!(names.judge(".env.example").unwrap().is_sample);
/// assert!(names.judge("src/main.rs").is_none());
/// ```
///
/// A caller can add entries of its own, or start with [`SecretFileNames::new`] to
/// replace the built-in ones:
///
/// ```
/// use secret_filter::{FileNameEntry, SecretFileNames};
///
/// let mut names = SecretFileNames::builtin();
/// names.extend(FileNameEntry::read_list(
///     r#"
///     [[names]]
///     id = "acme-vault"
///     pattern = "*.acme-vault"
///     "#,
/// )?);
/// assert_eq!(names.judge("backup/main.acme-vault").unwrap().entry.id, "acme-vault");
/// # Ok::<(), secret_filter::FileNameListError>(())
/// ```
#[derive(Clone, Debug)]
pub struct SecretFileNames {
    names: Vec<Name>,
    case_sensitive: bool,
}

/// An entry with its patterns for a whole path that starts with a `/`.
#[derive(Clone, Debug)]
struct Name {
    entry: FileNameEntry,
    /// The entry is the path, or the end of it.
    at_end: String,
    /// The entry is a folder above the path.
    above: String,
}

/// An entry of [`SecretFileNames`]. Make one with [`FileNameEntry::new`] or read a list
/// with [`FileNameEntry::read_list`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct FileNameEntry {
    /// The name of the entry, to decide by.
    ///
    /// The id of a built-in entry never changes, and a new entry gets a new id. A
    /// program that treats some entries differently can thus tell when an answer has an
    /// id that it does not know yet.
    ///
    /// Give your own entries ids that no built-in one has, for example with a prefix.
    /// [`SecretFileNames`] does not check this, and two entries with the same id look the
    /// same in an answer.
    pub id: Cow<'static, str>,
    /// The name of a file, or the last folders of its path with the name, as in
    /// `.aws/credentials`.
    ///
    /// `*` stands for any text, also for one with a `/`. `?` stands for one character
    /// other than `/`. Every other character stands for itself, and so does a `[`.
    pub pattern: Cow<'static, str>,
    /// The names that the entry does not fit although `pattern` does, such as `*.pub*`
    /// for `id_rsa*`. It is a pattern for the last name of the path, without folders.
    #[serde(default)]
    pub except: Option<Cow<'static, str>>,
    /// Whether samples and source modules with a fitting name hold no secret, such as
    /// `.env.example` and `env.d.ts`. See [`FileNameMatch::is_sample`].
    #[serde(default)]
    pub has_samples: bool,
    /// Whether the file counts as secret even when it is committed to a repository.
    /// See [`FileNameMatch::even_committed`].
    #[serde(default)]
    pub even_committed: bool,
}

/// What [`SecretFileNames::judge`] says about a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FileNameMatch<'a> {
    /// The first entry of the list that fits the path. One for which the path is no
    /// sample goes before one for which it is.
    pub entry: &'a FileNameEntry,
    /// Whether this is only the name of a sample or of a source module, so that the file
    /// should hold no secret.
    ///
    /// A sample has a word such as `example`, `sample` or `template` in its name, in
    /// lower case, as in `.env.example` and `sample.env`. A source module has the
    /// extension of a programming language, as in `env.d.ts` and `prod.env.js`.
    pub is_sample: bool,
    /// Whether one of the fitting entries counts as secret even when the file is
    /// committed.
    ///
    /// A committed `tests/server.pem` is often a file for tests, and a program may
    /// decide to let it pass. A committed `.aws/credentials` is a mistake.
    pub even_committed: bool,
}

/// The reason why a list of file names was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileNameListError(toml::de::Error);

impl fmt::Display for FileNameListError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "invalid list of file names: {}", self.0)
    }
}

impl std::error::Error for FileNameListError {}

impl FileNameEntry {
    /// An entry without samples that does not count once the file is committed. Set the
    /// other fields to change that.
    pub fn new(id: impl Into<Cow<'static, str>>, pattern: impl Into<Cow<'static, str>>) -> Self {
        let (id, pattern) = (id.into(), pattern.into());
        FileNameEntry { id, pattern, except: None, has_samples: false, even_committed: false }
    }

    /// Reads a list of entries from TOML. Pass the result to [`SecretFileNames::new`]
    /// or to [`SecretFileNames::extend`].
    ///
    /// Each `[[names]]` table is an entry and has the fields of this type. `id` and
    /// `pattern` are required.
    ///
    /// # Errors
    ///
    /// When the text is not valid TOML, when a field is missing, unknown or of the wrong
    /// type, when a pattern is empty, and when two entries have the same id.
    pub fn read_list(toml: &str) -> Result<Vec<Self>, FileNameListError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct List {
            names: Vec<FileNameEntry>,
        }

        let List { names } = toml::from_str(toml).map_err(FileNameListError)?;
        let mut ids = HashSet::new();
        for FileNameEntry { id, pattern, .. } in &names {
            let problem = if pattern.is_empty() {
                "has an empty pattern"
            } else if !ids.insert(id) {
                "is there twice"
            } else {
                continue;
            };
            let message = format!("the entry `{id}` {problem}");
            return Err(FileNameListError(toml::de::Error::custom(message)));
        }
        Ok(names)
    }
}

impl SecretFileNames {
    /// The built-in names.
    pub fn builtin() -> Self {
        Self::new(FileNameEntry::read_list(BUILTIN).expect("the tests read the built-in list"))
    }

    /// Only these names, without the built-in ones.
    pub fn new(entries: impl IntoIterator<Item = FileNameEntry>) -> Self {
        let mut names = SecretFileNames { names: Vec::new(), case_sensitive: false };
        names.extend(entries);
        names
    }

    /// Sets whether the case of ASCII letters matters. By default it does not, because
    /// `.ENV` and `.env` are the same file on most disks of macOS and Windows.
    pub fn case_sensitive(mut self, yes: bool) -> Self {
        self.case_sensitive = yes;
        self
    }

    /// The entries in the order in which they are tried.
    pub fn entries(&self) -> impl Iterator<Item = &FileNameEntry> {
        self.names.iter().map(|name| &name.entry)
    }

    /// Tells whether `path` is the name of a secret file, or lies below a folder with
    /// such a name. Returns `None` when no entry fits.
    ///
    /// The path has `/` between its folders. It is taken as it is written: a `~`, a `..`
    /// or a link is not resolved, and `*` and `?` in it are ordinary characters. An entry
    /// with a folder, such as `.aws/credentials`, fits only when the path has that folder
    /// too, so pass the whole path when you know it.
    ///
    /// A sample has an answer too. Look at [`FileNameMatch::is_sample`] before you treat
    /// the file as secret.
    pub fn judge(&self, path: impl AsRef<[u8]>) -> Option<FileNameMatch<'_>> {
        let path = [b"/", path.as_ref()].concat();
        let last_name = path.rsplit(|b| *b == b'/').next().unwrap_or_default();
        let is_sample = is_template(last_name) || is_source_module(last_name);
        let fits = |pattern: &str, text| fits(pattern.as_bytes(), text, self.case_sensitive);
        let matches = self.names.iter().filter_map(|Name { entry, at_end, above }| {
            if entry.except.as_ref().is_some_and(|except| fits(except, last_name)) {
                return None;
            }
            let is_below = fits(above, &path);
            (is_below || fits(at_end, &path)).then_some(FileNameMatch {
                entry,
                is_sample: is_sample && entry.has_samples && !is_below,
                even_committed: entry.even_committed,
            })
        });
        matches.reduce(|first, next| FileNameMatch {
            even_committed: first.even_committed || next.even_committed,
            ..if first.is_sample && !next.is_sample { next } else { first }
        })
    }
}

/// Adds entries behind those that are there. An id that is there already is not refused,
/// see [`FileNameEntry::id`].
impl Extend<FileNameEntry> for SecretFileNames {
    fn extend<T: IntoIterator<Item = FileNameEntry>>(&mut self, entries: T) {
        self.names.extend(entries.into_iter().map(|entry| Name {
            at_end: format!("*/{}", entry.pattern),
            above: format!("*/{}/*", entry.pattern),
            entry,
        }));
    }
}

/// Whether all of `text` fits a pattern of [`FileNameEntry::pattern`].
fn fits(pattern: &[u8], text: &[u8], case_sensitive: bool) -> bool {
    let is_same = |a: u8, b: u8| if case_sensitive { a == b } else { a.eq_ignore_ascii_case(&b) };
    // The place behind the last star, and the one in the text up to which it stands.
    let (mut p, mut t, mut star) = (0, 0, None);
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                p += 1;
                star = Some((p, t));
            }
            Some(&b) if is_same(b, text[t]) => {
                p += 1;
                t += 1;
            }
            Some(b'?') if text[t] != b'/' => {
                p += 1;
                // The other bytes of a character in UTF-8 start with the bits 10.
                t += 1 + text[t + 1..].iter().take_while(|b| **b & 0xc0 == 0x80).count();
            }
            _ => {
                let Some((behind, until)) = &mut star else { return false };
                *until += 1;
                (p, t) = (*behind, *until);
            }
        }
    }
    pattern[p..].iter().all(|b| *b == b'*')
}

/// Whether a name is one such as `.env.example`, `sample.env` or `.npmrc.template`.
fn is_template(name: &[u8]) -> bool {
    const FIRST_WORDS: [&str; 3] = ["example", "sample", "template"];
    const LAST_WORDS: [&str; 6] = ["example", "sample", "template", "dist", "tpl", "tmpl"];
    // What can stand before the last word and the `.`, `_` or `-` between them.
    const STEMS: [&str; 15] = [
        "",
        ".env",
        ".env.*",
        "env",
        "env.*",
        ".envrc",
        ".envrc.*",
        "envrc",
        "envrc.*",
        "*.env",
        "*.envrc",
        ".flaskenv",
        ".flaskenv.*",
        ".dev.vars",
        ".dev.vars.*",
    ];
    // The same for the files whose copies are in the list.
    const COPIED: [&str; 9] = [
        ".npmrc",
        ".pypirc",
        ".netrc",
        "id_rsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        ".yarnrc",
        ".yarnrc.yml",
    ];

    let undotted = name.strip_prefix(b".").unwrap_or(name);
    let mut rests = FIRST_WORDS.iter().filter_map(|word| undotted.strip_prefix(word.as_bytes()));
    if rests.any(|rest| matches!(rest, b".env" | b".envrc")) {
        return true;
    }
    let stem = LAST_WORDS.iter().find_map(|word| name.strip_suffix(word.as_bytes()));
    let Some([stem @ .., b'.' | b'_' | b'-']) = stem else {
        return false;
    };
    STEMS.iter().chain(&COPIED).any(|known| fits(known.as_bytes(), stem, true))
}

/// Whether a name is one such as `env.ts`, `env.d.ts` or `prod.env.js`.
fn is_source_module(name: &[u8]) -> bool {
    const EXTENSIONS: [&str; 14] = [
        "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "rb", "go", "rs", "java", "kt", "kts",
        "swift",
    ];

    let last_dot = |name: &[u8]| name.iter().rposition(|b| *b == b'.');
    let Some(dot) = last_dot(name) else {
        return false;
    };
    let (stem, extension) = (&name[..dot], &name[dot + 1..]);
    // Something has to stand before the dot: `.env.js` is an environment file.
    let is_env = |stem: &[u8]| {
        ["env", "envrc", "?*.env", "?*.envrc"].iter().any(|p| fits(p.as_bytes(), stem, true))
    };
    let shorter = &stem[..last_dot(stem).unwrap_or(stem.len())];
    EXTENSIONS.iter().any(|known| known.as_bytes() == extension)
        && (is_env(stem) || is_env(shorter))
}
