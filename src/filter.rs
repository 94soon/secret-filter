use std::borrow::Cow;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::bytes::Regex;

use crate::config::{self, Class, ConfigError, List, Rules, Str, Target};
use crate::find::FindError;

mod builtin {
    use crate::config::{Allowlist, Class, Rule, Target};
    use std::borrow::Cow;

    include!(concat!(env!("OUT_DIR"), "/rules.rs"));
}

/// A set of rules that finds and masks secrets.
///
/// A rule is prepared the first time one of its words occurs in a text, and
/// stays prepared as long as the filter lives. Create one filter and keep it. It
/// can be shared between threads.
#[derive(Debug)]
pub struct Filter {
    pub(crate) rules: Vec<Rule>,
    /// Allowlists that apply to every rule.
    pub(crate) allowlists: Vec<Allowlist>,
    keywords: AhoCorasick,
    /// The rule of every pattern in `keywords`.
    keyword_rules: Vec<usize>,
    allowed_commits: Vec<AllowedCommit>,
}

/// A commit that a rule configuration excludes. See
/// [`Filter::allowed_commits`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedCommit {
    /// The rule that skips the commit, or `None` for every rule.
    pub rule: Option<Str>,
    /// The commit id in lowercase.
    pub commit: Str,
}

#[derive(Debug)]
pub(crate) struct Rule {
    pub id: Str,
    pub description: Str,
    pub class: Class,
    pub regex: Option<Pattern>,
    pub path: Option<Pattern>,
    pub entropy: f64,
    pub secret_group: usize,
    pub allowlists: Vec<Allowlist>,
    pub required: Vec<Required>,
    pub skip_report: bool,
    has_keywords: bool,
}

#[derive(Debug)]
pub(crate) struct Required {
    pub rule: usize,
    pub within_lines: Option<usize>,
    pub within_columns: Option<usize>,
}

#[derive(Debug)]
pub(crate) struct Allowlist {
    pub all: bool,
    pub target: Target,
    pub paths: Option<Pattern>,
    pub regexes: Option<Pattern>,
    pub stopwords: Option<Stopwords>,
    pub has_commits: bool,
}

/// A regular expression that is compiled when it is first used.
#[derive(Debug)]
pub(crate) struct Pattern {
    source: Str,
    regex: OnceLock<Option<Regex>>,
}

impl Pattern {
    fn new(source: Str) -> Pattern {
        Pattern { source, regex: OnceLock::new() }
    }

    pub fn get(&self, owner: &str) -> Result<&Regex, FindError> {
        self.regex
            .get_or_init(|| config::compile(&self.source).ok())
            .as_ref()
            .ok_or_else(|| FindError::RuleTooLarge(owner.to_owned().into()))
    }
}

/// Lowercase words that are searched for without regard to ASCII case.
#[derive(Debug)]
pub(crate) struct Stopwords {
    words: List<Str>,
    automaton: OnceLock<AhoCorasick>,
}

impl Stopwords {
    pub fn is_match(&self, text: &[u8]) -> bool {
        self.automaton.get_or_init(|| word_automaton(self.words.iter())).is_match(text)
    }
}

fn word_automaton<'a>(words: impl Iterator<Item = &'a Str>) -> AhoCorasick {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(words.map(|word| word.as_bytes()))
        .expect("the words of a configuration are far below the limits of the automaton")
}

impl Filter {
    /// Creates a filter with the built-in rules.
    pub fn builtin() -> Filter {
        Filter::new(Filter::builtin_rules())
    }

    /// Creates a filter with the built-in rules and those of a gitleaks
    /// configuration.
    ///
    /// The format is that of gitleaks 8.30.1, plus `class` for a rule:
    /// `"key"` (the default), `"assigned"` or `"guess"`. A rule with the id of a
    /// built-in rule changes that rule, and `extend.disabledRules` removes
    /// built-in rules. The built-in rules are always there, whatever
    /// `extend.useDefault` says.
    ///
    /// # Errors
    ///
    /// Fails for text that is not TOML, an unknown field, a regular expression
    /// that does not parse, and `extend.path` or `extend.url`, because this crate
    /// opens no files.
    ///
    /// # Examples
    ///
    /// ```
    /// use secret_filter::{Filter, FindOptions};
    ///
    /// let filter = Filter::with_config(
    ///     r#"
    ///     [[rules]]
    ///     id = "ticket"
    ///     regex = '''\bticket-[0-9]{4}\b'''
    ///     keywords = ["ticket-"]
    ///     "#,
    /// )?;
    /// let found = filter.find("see ticket-1234", &FindOptions::default())?;
    /// assert_eq!((found[0].start, found[0].end), (4, 15));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_config(toml: &str) -> Result<Filter, ConfigError> {
        let mut rules = Filter::builtin_rules();
        rules.extend(toml)?;
        Ok(Filter::new(rules))
    }

    /// The commits that the configuration excludes.
    ///
    /// A text has no commit, so [`Filter::find`] does not use them. A caller that
    /// searches a repository can skip these commits.
    pub fn allowed_commits(&self) -> &[AllowedCommit] {
        &self.allowed_commits
    }

    fn builtin_rules() -> Rules {
        Rules { rules: builtin::RULES.to_vec(), allowlists: builtin::ALLOWLISTS.to_vec() }
    }

    fn new(rules: Rules) -> Filter {
        let index_of = |id: &str| rules.rules.iter().position(|rule| rule.id == id);
        let mut keyword_rules = Vec::new();
        let mut allowed_commits = Vec::new();
        let mut note_commits =
            |rule: Option<&Str>, lists: &[config::Allowlist]| {
                for list in lists.iter().filter(|list| !list.all) {
                    allowed_commits.extend(list.commits.iter().map(|commit| AllowedCommit {
                        rule: rule.cloned(),
                        commit: commit.clone(),
                    }));
                }
            };
        note_commits(None, &rules.allowlists);
        for (index, rule) in rules.rules.iter().enumerate() {
            keyword_rules.extend(rule.keywords.iter().map(|_| index));
            note_commits(Some(&rule.id), &rule.allowlists);
        }
        let keywords = word_automaton(rules.rules.iter().flat_map(|rule| rule.keywords.iter()));
        let compiled = rules
            .rules
            .iter()
            .map(|rule| Rule {
                id: rule.id.clone(),
                description: rule.description.clone(),
                class: rule.class,
                regex: rule.regex.clone().map(Pattern::new),
                path: rule.path.clone().map(Pattern::new),
                entropy: rule.entropy,
                secret_group: rule.secret_group,
                allowlists: prepare(&rule.allowlists),
                required: rule
                    .required
                    .iter()
                    .map(|required| Required {
                        rule: index_of(&required.id).expect("the configuration was validated"),
                        within_lines: required.within_lines,
                        within_columns: required.within_columns,
                    })
                    .collect(),
                skip_report: rule.skip_report,
                // The search for keywords ignores the case of ASCII letters only.
                // A rule with other letters is tried on every text.
                has_keywords: !rule.keywords.is_empty()
                    && rule.keywords.iter().all(|word| word.is_ascii()),
            })
            .collect();
        Filter {
            rules: compiled,
            allowlists: prepare(&rules.allowlists),
            keywords,
            keyword_rules,
            allowed_commits,
        }
    }

    /// The rules that can match `text`: those with a word in it, and those
    /// without words.
    pub(crate) fn candidates(&self, text: &[u8]) -> Vec<usize> {
        let mut candidate: Vec<bool> = self.rules.iter().map(|rule| !rule.has_keywords).collect();
        for word in self.keywords.find_overlapping_iter(text) {
            candidate[self.keyword_rules[word.pattern()]] = true;
        }
        (0..candidate.len()).filter(|&index| candidate[index]).collect()
    }
}

fn prepare(lists: &[config::Allowlist]) -> Vec<Allowlist> {
    lists
        .iter()
        .map(|list| Allowlist {
            all: list.all,
            target: list.target,
            paths: list.paths.clone().map(Pattern::new),
            regexes: list.regexes.clone().map(Pattern::new),
            stopwords: (!list.stopwords.is_empty()).then(|| Stopwords {
                words: match &list.stopwords {
                    Cow::Borrowed(words) => Cow::Borrowed(*words),
                    Cow::Owned(words) => Cow::Owned(words.clone()),
                },
                automaton: OnceLock::new(),
            }),
            has_commits: !list.commits.is_empty(),
        })
        .collect()
}
