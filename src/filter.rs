use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};

use crate::clock::Deadline;
use crate::config::{self, Class, ConfigError, List, Origin, Rules, Str, Target};
use crate::find::FindError;
use crate::rule_file::{self, RuleFileError};
use crate::search::{Pattern, Shelf};

/// The largest compiled pattern of a rule file, in bytes. The reader refuses
/// patterns long before they reach it, by their number of parts.
const RULE_FILE_PATTERN_LIMIT: usize = 4 << 20;

/// How much memory the compiled patterns of a rule file can keep, in bytes.
const RULE_FILE_MEMORY: usize = 128 << 20;

/// The same for the built-in rules and a configuration. All built-in rules need far
/// less.
const MEMORY: usize = 512 << 20;

pub(crate) mod builtin {
    use crate::config::{Allowlist, Class, Origin, Rule, Target};
    use std::borrow::Cow;

    include!(concat!(env!("OUT_DIR"), "/rules.rs"));
}

/// A set of rules that finds and masks secrets.
///
/// A rule is prepared the first time one of its words occurs in a text, and then
/// kept for the next one. A filter with very many rules keeps only some of them.
/// Create one filter and keep it. It can be shared between threads.
#[derive(Debug)]
pub struct Filter {
    pub(crate) rules: Vec<Rule>,
    /// Allowlists that apply to every rule.
    pub(crate) allowlists: Vec<Allowlist>,
    keywords: AhoCorasick,
    /// The rules of every pattern in `keywords`.
    keyword_rules: Vec<Vec<usize>>,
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
    pub origin: Origin,
    pub vendor: Option<Str>,
    pub regex: Option<Pattern>,
    pub path: Option<Pattern>,
    pub entropy: f64,
    pub secret_group: usize,
    pub whole_match: bool,
    pub allowlists: Vec<Allowlist>,
    pub required: Vec<Required>,
    pub skip_report: bool,
    pub nearby: bool,
    pub own_allowlists_only: bool,
    has_keywords: bool,
}

impl Rule {
    /// Whether it is one of `rules/own.toml` for the value right behind a name. The value of
    /// a key has a shape of its own instead.
    pub fn is_for_named_value(&self) -> bool {
        self.origin == Origin::SecretFilter && self.class != Class::Key && !self.nearby
    }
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
        // As for the literals: a DFA can take quadratic time to build.
        .kind(Some(AhoCorasickKind::ContiguousNFA))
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
    /// `"key"` (the default), `"assigned"` or `"guess"`. `extend.disabledRules`
    /// removes built-in rules. The others are always there, whatever
    /// `extend.useDefault` says.
    ///
    /// A rule with the id of a built-in rule changes that rule. What it does not set,
    /// such as the minimum entropy, stays, and its keywords and allowlists are added to
    /// the built-in ones. Give a rule of your own an id of its own.
    ///
    /// When a value that [`nearby`](crate::FindOptions::nearby) finds behind a name has more
    /// than 200 characters and another finding inside, an allowlist is compared with its first
    /// 200 characters only.
    ///
    /// # Errors
    ///
    /// Fails for text that is not TOML, an unknown field, a regular expression
    /// that does not parse or has a repetition above 1000, and `extend.path` or
    /// `extend.url`, because this crate opens no files. It also fails when the copies
    /// of allowlists for their `targetRules`, or those of a rule id for the commits of
    /// its rules, need more than 64 MiB.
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
        rules.extend(toml, Origin::Config)?;
        Ok(Filter::new(rules))
    }

    /// Creates a filter from gitleaks configurations that are laid over each
    /// other.
    ///
    /// The first text is the innermost one. Each later text changes what the ones
    /// before it say, as a file does in gitleaks 8.30.1 with the file that its
    /// `extend.path` names. The caller opens the files and decides the order, so
    /// `extend.path` itself has no effect here.
    ///
    /// The result is that of gitleaks:
    ///
    /// - For a rule with the same id, a later text replaces the description, the
    ///   regular expression, the path, the entropy and the group that it sets.
    ///   Keywords and allowlists add up. `required` and `skipReport` stay those
    ///   of the earlier text.
    /// - `extend.disabledRules` removes rules of the texts before it.
    /// - Allowlists for every rule add up. Those with `targetRules` count only in
    ///   the last text.
    /// - `extend.useDefault` puts the built-in rules of this crate below the first
    ///   text. Without it there are no built-in rules, unlike with
    ///   [`Filter::with_config`]. Like gitleaks, this ignores it in the first of
    ///   three texts.
    ///
    /// Without any text, the filter has the built-in rules.
    ///
    /// # Errors
    ///
    /// Fails like [`Filter::with_config`], also for a repetition above 1000 and
    /// copies above 64 MiB, but not for `extend.path` and `extend.url`. It also
    /// fails for more than three texts, which is as far as gitleaks goes, for a text
    /// with both `extend.path` and `extend.useDefault`, and for a rule that requires
    /// one which is not in the same text.
    ///
    /// # Examples
    ///
    /// ```
    /// use secret_filter::{Filter, FindOptions};
    ///
    /// let base = r#"
    ///     [[rules]]
    ///     id = "ticket"
    ///     regex = '''\bticket-[0-9]{4}\b'''
    /// "#;
    /// let user = r#"
    ///     [extend]
    ///     path = "base.toml"
    ///
    ///     [[rules]]
    ///     id = "ticket"
    ///     regex = '''\bticket-[0-9]{6}\b'''
    /// "#;
    /// let filter = Filter::with_configs(&[base, user])?;
    /// let found = filter.find("ticket-1234 ticket-123456", &FindOptions::default())?;
    /// assert_eq!((found.len(), found[0].start), (1, 12));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_configs(tomls: &[&str]) -> Result<Filter, ConfigError> {
        if tomls.is_empty() {
            return Ok(Filter::builtin());
        }
        Ok(Filter::new(Rules::layered(tomls, Filter::builtin_rules)?))
    }

    /// Creates a filter with the rules of a rule file, and no others.
    ///
    /// A rule file holds the rules of an organization, such as the shape of its
    /// own keys and customer numbers. Use this filter next to
    /// [`Filter::builtin`]: search with both and join the findings. The rule file
    /// can only add findings then. Whatever its rules are called, find or cost,
    /// the built-in filter gives the same answer.
    ///
    /// The [README] explains the format. Its rules look like those of gitleaks,
    /// with these differences:
    ///
    /// - The file starts with `version = 1`.
    /// - A rule can have the class `"personal"` for data that is no secret.
    /// - Everything that this format does not know is an error, and so is a regular
    ///   expression that matches an empty text.
    /// - An allowlist belongs to one rule. The allowlists that gitleaks has for
    ///   every rule do not apply.
    ///
    /// A finding has the origin [`Origin::RuleFile`]. Its `name` is the
    /// `description` of the rule, or the id of a rule without one.
    ///
    /// The README also lists the limits for the size of a file and of a regular
    /// expression. No rule within them is too large for a search. How long a rule
    /// takes depends on its regular expression and on the text. Measure the rules
    /// with [`Filter::time_rules`] before you accept a file.
    ///
    /// [README]: https://github.com/94soon/secret-filter#rule-files
    ///
    /// # Errors
    ///
    /// The error lists what is wrong with the file, with the lines, up to 100
    /// issues. For text that is not TOML it lists only what breaks the syntax.
    ///
    /// # Examples
    ///
    /// ```
    /// use secret_filter::{Class, Filter, FindOptions};
    ///
    /// let builtin = Filter::builtin();
    /// let company = Filter::from_rule_file(
    ///     r#"
    ///     version = 1
    ///
    ///     [[rules]]
    ///     id = "customer-number"
    ///     description = "Customer number"
    ///     regex = '''\bCUST-[0-9]{6}\b'''
    ///     keywords = ["cust-"]
    ///     class = "personal"
    ///     "#,
    /// )?;
    ///
    /// let text = "refund CUST-123456";
    /// let options = FindOptions::default();
    /// let mut found = builtin.find(text, &options)?;
    /// found.extend(company.find(text, &options)?);
    ///
    /// assert_eq!(found[0].class, Class::Personal);
    /// let masked = builtin.mask(text, &found, |item| format!("[{}]", item.name));
    /// assert_eq!(masked, "refund [Customer number]");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_rule_file(toml: &str) -> Result<Filter, RuleFileError> {
        let shelf = Shelf::new(RULE_FILE_PATTERN_LIMIT, RULE_FILE_MEMORY);
        Ok(Filter::with_shelf(rule_file::read(toml)?, &shelf))
    }

    /// Whether the configuration excludes a file or a folder as a whole.
    ///
    /// This asks the allowlists that apply to every rule, as gitleaks does while
    /// it walks through a folder. It does not go below a folder that is excluded.
    /// Pass the path as the walk names it, with `/` between folders and none at
    /// the end.
    ///
    /// An allowlist with `condition = "AND"` and something else beside the paths
    /// excludes no path as a whole: whether it applies depends on the text.
    /// [`Filter::find`] with [`FindOptions::path`](crate::FindOptions::path)
    /// decides the same way. This differs from `gitleaks dir` 8.30.1, which skips
    /// such a path without a look at the condition.
    ///
    /// # Errors
    ///
    /// Fails when the regular expression of an allowlist is too large to compile.
    ///
    /// # Examples
    ///
    /// ```
    /// let filter = secret_filter::Filter::builtin();
    /// assert!(filter.excludes_path("web/node_modules")?);
    /// assert!(!filter.excludes_path("web/src")?);
    /// # Ok::<(), secret_filter::FindError>(())
    /// ```
    pub fn excludes_path(&self, path: &str) -> Result<bool, FindError> {
        let deadline = Deadline::after(Duration::MAX);
        Ok(!path.is_empty() && exclude(&self.allowlists, path, "allowlists", &deadline)?)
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
        Filter::with_shelf(rules, &Shelf::new(config::PATTERN_LIMIT, MEMORY))
    }

    fn with_shelf(rules: Rules, shelf: &Arc<Shelf>) -> Filter {
        let pattern = |source: &Str| Pattern::new(source.clone(), Arc::clone(shelf));
        let index: HashMap<&str, usize> =
            rules.rules.iter().enumerate().map(|(i, rule)| (&*rule.id, i)).collect();
        // Many rules can share a keyword, so it is searched for only once.
        let mut words: HashMap<&str, usize> = HashMap::new();
        let mut keywords = Vec::new();
        let mut keyword_rules: Vec<Vec<usize>> = Vec::new();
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
            for word in rule.keywords.iter() {
                let i = *words.entry(word).or_insert(keywords.len());
                if i == keywords.len() {
                    keywords.push(word);
                    keyword_rules.push(Vec::new());
                }
                keyword_rules[i].push(index);
            }
            note_commits(Some(&rule.id), &rule.allowlists);
        }
        let keywords = word_automaton(keywords.into_iter());
        let compiled = rules
            .rules
            .iter()
            .map(|rule| Rule {
                id: rule.id.clone(),
                description: rule.description.clone(),
                class: rule.class,
                origin: rule.origin,
                vendor: rule.vendor.clone(),
                regex: rule.regex.as_ref().map(pattern),
                path: rule.path.as_ref().map(pattern),
                entropy: rule.entropy,
                secret_group: rule.secret_group,
                whole_match: rule.whole_match,
                allowlists: prepare(&rule.allowlists, pattern),
                required: rule
                    .required
                    .iter()
                    .map(|required| Required {
                        rule: *index.get(&*required.id).expect("the configuration was validated"),
                        within_lines: required.within_lines,
                        within_columns: required.within_columns,
                    })
                    .collect(),
                skip_report: rule.skip_report,
                nearby: rule.nearby,
                own_allowlists_only: rule.own_allowlists_only,
                // The search for keywords ignores the case of ASCII letters only.
                // A rule with other letters is tried on every text.
                has_keywords: !rule.keywords.is_empty()
                    && rule.keywords.iter().all(|word| word.is_ascii()),
            })
            .collect();
        Filter {
            rules: compiled,
            allowlists: prepare(&rules.allowlists, pattern),
            keywords,
            keyword_rules,
            allowed_commits,
        }
    }

    /// The rules that can match `text`: those with a word in it, and those
    /// without words.
    pub(crate) fn candidates(
        &self,
        text: &[u8],
        deadline: &Deadline,
    ) -> Result<Vec<usize>, FindError> {
        let mut candidate: Vec<bool> = self.rules.iter().map(|rule| !rule.has_keywords).collect();
        let mut seen = vec![false; self.keyword_rules.len()];
        for (count, word) in self.keywords.find_overlapping_iter(text).enumerate() {
            // Reading the clock costs more than finding a word.
            if count % 1000 == 0 {
                deadline.check()?;
            }
            if !std::mem::replace(&mut seen[word.pattern()], true) {
                for &rule in &self.keyword_rules[word.pattern()] {
                    candidate[rule] = true;
                }
            }
        }
        Ok((0..candidate.len()).filter(|&index| candidate[index]).collect())
    }
}

/// Whether one of the allowlists excludes the path, whatever the text says.
pub(crate) fn exclude(
    lists: &[Allowlist],
    path: &str,
    owner: &str,
    deadline: &Deadline,
) -> Result<bool, FindError> {
    for list in lists {
        let only_path = list.regexes.is_none() && list.stopwords.is_none() && !list.has_commits;
        if (!list.all || only_path) && list.has_path(path, owner, deadline)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The vendor whose keys begin as `value` does.
pub(crate) fn vendor_of(value: &[u8]) -> Option<&'static str> {
    let prefixes = builtin::VENDOR_PREFIXES.iter();
    prefixes.copied().find(|(prefix, _)| value.starts_with(prefix.as_bytes())).map(|(_, name)| name)
}

impl Allowlist {
    pub fn has_path(
        &self,
        path: &str,
        owner: &str,
        deadline: &Deadline,
    ) -> Result<bool, FindError> {
        let Some(pattern) = &self.paths else { return Ok(false) };
        pattern.get(owner)?.is_match(path.as_bytes(), deadline)
    }
}

fn prepare(lists: &[config::Allowlist], pattern: impl Fn(&Str) -> Pattern) -> Vec<Allowlist> {
    lists
        .iter()
        .map(|list| Allowlist {
            all: list.all,
            target: list.target,
            paths: list.paths.as_ref().map(&pattern),
            regexes: list.regexes.as_ref().map(&pattern),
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Filter;

    #[test]
    fn a_fake_can_be_made_for_exactly_the_built_in_rules() {
        let filter = Filter::builtin();
        let used: BTreeSet<&str> = filter.rules.iter().map(|rule| &*rule.id).collect();
        let made: BTreeSet<&str> = secret_filter_fake::rules().collect();
        assert_eq!(made, used);
    }
}
