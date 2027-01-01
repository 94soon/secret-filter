# secret-filter

Finds secrets in text and masks them. A Rust crate, and the same code in packages
for TypeScript and Python.

**Status:** early development. The interface can still change. See the
[releases](https://github.com/94soon/secret-filter/releases).

It searches with the default rules of [gitleaks](https://github.com/gitleaks/gitleaks)
8.30.1, unchanged, and with [rules of its own](rules/own.toml) for passwords and
tokens behind a telling name. There is no process to start and nothing that stays
in the background: a rule is prepared when one of its words occurs in a text.

## Rust

```rust
use secret_filter::{Class, Filter, FindOptions};

let filter = Filter::builtin();
let text = format!("clone https://deploy:{password}@git.example.com/app.git");

let found = filter.find(&text, &FindOptions::default())?;
assert_eq!(found[0].class, Class::Key);

let masked = filter.mask(&text, &found, |_| "[hidden]");
assert_eq!(masked, "clone https://deploy:[hidden]@git.example.com/app.git");
```

The crate needs Rust 1.85 or later. It is not on crates.io. Depend on the tag of
a release; `Cargo.lock` then holds its commit:

```toml
[dependencies]
secret-filter = { git = "https://github.com/94soon/secret-filter", tag = "v0.12.0" }
```

## TypeScript

```ts
import { Filter } from "@94soon/secret-filter";

const filter = new Filter();
const found = filter.find(text);
const masked = filter.mask(text, found, (item) => `[${item.rule}]`);
```

The package runs in Bun and in Node:

```sh
npm install @94soon/secret-filter
bun add @94soon/secret-filter
```

The same file is on the GitHub release and is never replaced. To download it and
check that the release workflow built it on the main branch of this repository:

```sh
curl -LO https://github.com/94soon/secret-filter/releases/download/v0.12.0/94soon-secret-filter-0.12.0.tgz
gh attestation verify 94soon-secret-filter-0.12.0.tgz --repo 94soon/secret-filter \
  --signer-workflow 94soon/secret-filter/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

GitHub Packages has it too, but every download there needs a token.

## Python

```python
from secret_filter import Filter

filter = Filter()
found = filter.find(text)
masked = filter.mask(text, found, lambda item: f"[{item.rule}]")
```

The package needs Python 3.11 or later:

```sh
pip install secret-filter
```

There are wheels for Linux with glibc 2.17 or later and for macOS, each for x64 and arm64.
On any other platform, `pip` builds the package from its source. Install Rust first, on
Alpine with `apk add cargo`. The same files are on the GitHub release and are never
replaced. `gh attestation verify` checks them like the one for TypeScript.

The names are those of Rust, and the options are keyword arguments:
`filter.find(text, nearby=True, time_limit=2.5)`. A place counts the characters of the
string, so a finding is `text[item.start:item.end]`. A class and an origin are strings such
as `"key"` and `"rule-file"`, and the class is in the field `class_`. A text that was not
checked raises `SecretFilterError`. Threads can share a filter, and a search lets other
threads run. The option `now` of TypeScript is not there: the package has a clock of its
own for `time_limit`.

## What a finding says

A finding holds the id and the name of the rule, a class, the origin of the rule,
the vendor whose key it is, the range and the line.
It never holds the secret, so it can be logged. The vendor is a name such as `GitHub`,
and is missing where nothing says it, as for a password. The class says how sure the
rule is:

| Class | What it means | Example |
|---|---|---|
| `Key` | The shape alone gives it away. | a token with the prefix of a vendor, a private key, a login in a URL |
| `Assigned` | The value of a setting with a telling name. | `DB_PASSWORD=...`, `"token": "..."` |
| `Guess` | A telling name nearby, or a value that looks random. | what the rule `generic-api-key` of gitleaks finds |
| `Personal` | No secret, but personal data. | a customer number, for which a [rule file](#rule-files) has a rule |

The caller chooses what to do with each class. Blocking a command may call for
`Key` only, masking a log for all of them.

The origin says whose rule it is: `Gitleaks`, `SecretFilter`, `Config` for the
caller's configuration, `RuleFile` for a [rule file](#rule-files), or `Literal`
for a value the caller asked for. A built-in rule that the configuration changes
under the same id counts as `Config`. Rules of several origins can find one value.
To decide by origin, look at all results of `find`: `mask` hands over only the most
certain of those that overlap.

A check that could not be finished is an error and never an empty result. This
happens when the input is larger than 32 MiB, when the search takes longer than
its time limit (10 seconds unless you change it), and when there are more than
100,000 findings.

`Filter::with_config` adds rules in the configuration format of gitleaks, with
`class` as the only addition. A rule with the id of a built-in rule changes that rule.
What it does not set, such as the minimum entropy, stays, and its keywords and
allowlists are added to the built-in ones. Give a rule of your own an id of its own.

`Filter::with_configs` lays up to three such texts over each other, the innermost
first, with the result that gitleaks gives for files that extend each other by
`path`. The caller reads the files. Here the built-in rules are there only if a
text sets `useDefault`. `Filter::excludes_path` tells whether a file or a folder
is excluded as a whole, for a program that walks through folders. In TypeScript
these are `new Filter([base, user])` and `filter.excludesPath(path)`, and in Python
`Filter([base, user])` and `filter.excludes_path(path)`.

## Options of a search

These options are off unless the caller sets them.

### Look further around a name

`nearby` looks further around the name of a secret: in the lines below it, behind other
words, in brackets and in the headers of a request. It also knows the Korean and Japanese
names of a password, an API key and an access token. It finds more secrets, and more
values that are none. Use it for text that is masked, and leave it off where a finding
stops somebody's work.

```rust
let options = FindOptions { nearby: true, ..Default::default() };
let found = filter.find("password:\n  hunter2-staging", &options)?;
```

The rules behind it are in [`rules/nearby.toml`](rules/nearby.toml). A configuration
can remove one of them with `extend.disabledRules`, like every built-in rule. When
a value behind a name has more than 200 characters and another finding inside, an
allowlist of a configuration is compared with its first 200 characters only.

### Leave out what is no secret

`skip_non_secrets` leaves out what a person sees to be no secret:

- a sentence behind a name, as in `client secret: must be rotated monthly`, and what a line
  of a log says of a secret, as in `error: api_key: not-found`
- the path of a file, as in `API_TOKEN=/run/secrets/api-token`
- a parameter of the function around it, and the id of a commit
- a checksum in `Cargo.lock`, `go.sum`, `package-lock.json`, `uv.lock` or `yarn.lock`

Its value is the path of the text. A text without a path has an empty string there, which
turns the option on as well: `Some("")`, `skipNonSecrets: ""` in TypeScript, and
`skip_non_secrets=""` in Python. Only the checksums depend on the path. An allowlist can exclude a whole file by
`path`, but not by this one, so a token in a lock file is still found:

```rust
let options = FindOptions { skip_non_secrets: Some("app/Cargo.lock"), ..Default::default() };
```

A sentence, a path or the id of a commit stays when a word near it looks like a value. A
literal stays in any case.

### Find each place of a value

A command often prints a secret a second time without the name that gave it away. `copies`
finds the value there too. The new finding has the rule, the class and the origin of the
most certain one of the value. A short or ordinary word is not looked for.

It looks in the text of the same call. A program that searches a long text in parts can pass
the values found in one part as `literals` with the others.

With `nearby` too, a place that its rules have found already gets no second finding. So the
copy of a value of the class `key` can be `assigned` or `guess` there. Keep that in mind
when you choose findings by their class.

## Known values

The rules find a password by its shape or by the name in front of it. A program that
knows the value itself can find it anywhere, also when a text has nothing but the
value. `secret_values` takes the names and values of variables and picks those that
are worth such a search. The package does not read an environment. The caller passes
the variables:

```rust
let variables: Vec<(String, String)> = std::env::vars().collect();
let secrets = secret_values(variables.iter().map(|(name, value)| (&**name, &**value)));
let literals: Vec<&str> = secrets.iter().map(|secret| secret.value).collect();

let found = filter.find(text, &FindOptions { literals: &literals, ..Default::default() })?;
for item in &found {
    for &i in &item.literals {
        println!("line {} shows the value of {}", item.line, secrets[i].name);
    }
}
```

```ts
const secrets = Filter.secretValues(process.env);
const literals = secrets.map((secret) => secret.value);

for (const item of filter.find(text, { literals })) {
  for (const i of item.literals ?? []) {
    console.log(`line ${item.line} shows the value of ${secrets[i].name}`);
  }
}
```

```python
import os

from secret_filter import secret_values

secrets = secret_values(os.environ)
for item in filter.find(text, literals=[secret.value for secret in secrets]):
    for i in item.literals:
        print(f"line {item.line} shows the value of {secrets[i].name}")
```

When several variables have the same value, the finding has the indices of all of
them. `std::env::vars` panics when a value is not Unicode. Use `vars_os` if that can
happen.

The result holds the secrets themselves. Do not log a `SecretValue`. Its `Debug` output in
Rust and its `repr` in Python leave the value out, but in TypeScript it is an ordinary
object.

A variable is picked when its name ends in a word such as `PASSWORD`, `SECRET`,
`TOKEN`, `CREDENTIAL`, `_KEY` or `_PASS`, in any case. `PUBLIC_KEY` does not count. Only
these can follow the word:

- The `s` of a plural, as in `API_KEYS`.
- A number, as in `API_KEY2` and `API_KEY_2`.
- One or more of these endings, each behind an underscore: `ID`, `IDS`, `VALUE`, `VAL`,
  `HASH`, `B64`, `BASE64`, `HEX`, `ENC`, `ENCRYPTED`, `ENCODED`, `RAW`, `STR`, `STRING`,
  `PEM`, `CERT`, `JSON`, `PROD`, `PRODUCTION`, `DEV`, `DEVELOPMENT`, `STAGING`, `STAGE`,
  `TEST`, `LOCAL`, `OLD`, `NEW`, `CURRENT`, `PRIMARY`, `SECONDARY`, `BACKUP`, `MAIN` and
  `DEFAULT`.

A name with `-`, `.`, `/` or another character that is no ASCII letter, digit or `_` does
not count. In Rust, `is_secret_name` answers for a name alone. It does not count `_KEY` and
`_PASS`, because the value has to help there.

The value must not be one of these:

| Left out | Example |
|---|---|
| Less than eight characters, or only one or two different ones | `true`, `--------` |
| A path. A value that starts with `/` and has a `+` or `=` counts as Base64. | `~/keys/deploy.pem` |
| An address without a user or password, and a reference to a store. The address of a webhook is left out too, although it may be a secret. | `https://example.com`, `op://vault/item` |
| A date of eight digits | `20260131` |
| A common word or the default value of a common tool, in any case. A longer value that contains one is kept. | `disabled`, `changeme`, `minioadmin` |
| The value that `HOME`, `USER`, `LOGNAME`, `HOSTNAME`, `SHELL` or `PWD` has in the same list | |

The search has these limits:

- It finds a value only as a whole and in the same case. It does not find a value that
  is cut off, split over two lines, spaced out or written in capitals.
- It finds a value in Base64 only from 16 characters of the encoded text on, and the `=`
  at the end do not count. It finds one in hexadecimal digits only from 32 on. It also
  decodes percent and Unicode escapes.
- It does not find a value that the text escapes in another way. Examples are a `"` or a
  backslash in JSON, a `&` in HTML, and what a shell writes with backslashes.
- It does not know a value that is left out above, that has a name without such a
  word, such as `DATABASE_URL`, or that no variable holds. The rules can still find it.

CI searches about 64 MB of public documentation and source code for 9,000 random
values of nine kinds, and for all words of the lists. None may be found there.

## Names of secret files

`SecretFileNames` tells whether a path is the name of a secret file, such as `.env`,
`server.pem` or `.aws/credentials`:

```rust
let names = SecretFileNames::builtin();
if let Some(found) = names.judge("deploy/.env.production") {
    println!("{} {}", found.entry.id, found.is_sample); // dotenv false
}
```

```ts
const found = Filter.judgeFileName("deploy/.env.production");
if (found) console.log(found.id, found.isSample); // dotenv false
```

```python
from secret_filter import judge_file_name

match = judge_file_name("deploy/.env.production")
if match:
    print(match.id, match.is_sample)  # dotenv False
```

It looks at the path alone. It does not read commands, the disk, git or settings, and it
blocks nothing. Your program decides which paths to ask about and what to do with an
answer. Pass the whole path when you know it, because some entries have a folder in them,
such as `.aws/credentials`. A file below a folder with such a name counts too.

There is no answer for a path that no entry fits. Otherwise the answer says the following.
Python has `id` and `pattern` too, and the other names of Rust.

| Rust | TypeScript | What it means |
|---|---|---|
| `entry.id` | `id` | The entry that fits. Decide by it when you treat some entries differently. An id never changes, and a new entry gets a new one. |
| `entry.pattern` | `pattern` | What the entry looks like, to show to a person. |
| `is_sample` | `isSample` | The name is one of a sample or a source module, such as `.env.example` or `env.d.ts`. The file should hold no secret. |
| `even_committed` | `evenCommitted` | The file counts as secret even when it is committed to a repository. A committed `tests/server.pem` is often a file for tests, a committed `.aws/credentials` is a mistake. |

`even_committed` is false in all entries for copies, such as `npmrc-copy` for `.npmrc.bak`
and `aws-credentials-copy` for `.aws/credentials.bak`.

The built-in entries are in [`secret-files/names.toml`](secret-files/names.toml). A Rust
program can go through them with `entries`, and bring its own in the same format:

```toml
[[names]]
id = "acme-vault"
pattern = "*.acme-vault"
```

```rust
let entries = FileNameEntry::read_list(&toml)?;
let only_these = SecretFileNames::new(entries.clone());

let mut names = SecretFileNames::builtin();
names.extend(entries);
```

Each entry has these fields:

| Field | What it means |
|---|---|
| `id` | The name of the entry. Required, and used only once in the list. |
| `pattern` | The name of a file, or the last folders of its path with the name. `*` stands for any text, also with a `/` in it, and `?` for one character other than `/`. Required. |
| `except` | The names that the entry does not fit although `pattern` does, such as `*.pub*` for `id_rsa*`. It is a pattern for the last name of the path, without folders. |
| `has_samples` | `true` if a sample or a source module with a fitting name holds no secret. Only then can `is_sample` be true. |
| `even_committed` | `true` if the file counts as secret even when it is committed. |

The case of ASCII letters in a path does not matter, unless you call
`case_sensitive(true)`. A list that cannot be read is an error.

`extend` does not refuse an id that is already there. Give your entries ids that no built-in
entry has, for example with a prefix, so that an answer shows which entry fits.

## Rule files

A rule file holds the rules of an organization: the shape of its own keys, and
personal data such as customer numbers. Every program that uses this package
reads the same file in the same way.

```toml
version = 1

[[rules]]
id = "acme-deploy-key"
description = "Deploy key of Acme"
regex = '''\bacme_live_[0-9a-z]{32}\b'''
keywords = ["acme_live_"]

[[rules]]
id = "acme-customer-number"
description = "Customer number"
regex = '''\bCUST-[0-9]{6}\b'''
keywords = ["cust-"]
class = "personal"

  # Numbers of the documentation.
  [[rules.allowlists]]
  regexes = ['''^CUST-0+$''']
```

The file becomes a filter of its own. Search with the built-in filter and with
this one, and join the findings:

```rust
let builtin = Filter::builtin();
let company = Filter::from_rule_file(&toml)?;

let mut found = builtin.find(text, &options)?;
match company.find(text, &options) {
    Ok(more) => found.extend(more),
    Err(e) => eprintln!("not checked with the rule file: {e}"),
}
let masked = builtin.mask(text, &found, |item| format!("[{}]", item.name));
```

```ts
const builtin = new Filter();
const company = new Filter({ ruleFile: toml });

const found = builtin.find(text);
try {
  found.push(...company.find(text));
} catch (error) {
  console.error("not checked with the rule file:", error);
}
const masked = builtin.mask(text, found, (item) => `[${item.name}]`);
```

```python
from secret_filter import Filter, SecretFilterError

builtin = Filter()
company = Filter.from_rule_file(toml)

found = builtin.find(text)
try:
    found += company.find(text)
except SecretFilterError as error:
    print("not checked with the rule file:", error)
masked = builtin.mask(text, found, lambda item: f"[{item.name}]")
```

A rule file can only add findings. It cannot change or switch off a built-in
rule, and a rule may have the id of a built-in one: both apply. Where a secret and
personal data overlap, `mask` treats the place as a secret.

The examples handle an error of the second search on its own, so that the findings
of the built-in rules are not lost. Such an error does not mean that the rule file
found nothing. The text may still hold what its rules look for, so decide whether
your program can go on with it.

### Fields

`version = 1` is required. Each `[[rules]]` entry has these fields:

| Field | What it means |
|---|---|
| `id` | The name of the rule. Required, and used only once in the file. One line of visible text without control characters, which include those that turn the direction of the text. |
| `regex` | What to find, in the [syntax of Go](https://pkg.go.dev/regexp/syntax). Required. It must not match an empty text. |
| `description` | What the rule finds, in one line of text like that of `id`. A finding has it as its `name`. Without it, the name is the `id`. |
| `class` | `"key"` (the default), `"assigned"`, `"guess"` or `"personal"`. |
| `keywords` | The rule is tried only on a text with one of these words. The case of ASCII letters does not matter. This saves time. |
| `secretGroup` | The number of the group in `regex` that is the value. Without it, the first group that is not empty counts, or the whole match if there is none. |
| `entropy` | Only a value with a higher Shannon entropy, in bits per character, is found. |
| `allowlists` | What this rule does not report. |

Each `[[rules.allowlists]]` entry has at least one of the first three fields:

| Field | What it means |
|---|---|
| `regexes` | Regular expressions. One of them has to match. None may match an empty text, because it would match every value. |
| `stopwords` | Words. The value has to contain one of them, in any case. |
| `paths` | Regular expressions for the path of the text, if the caller passes one. None may match an empty text. |
| `regexTarget` | What `regexes` look at: `"secret"` for the value (the default), `"match"` for the whole match, or `"line"`. |
| `condition` | `"OR"` (the default) if one of the first three fields is enough, `"AND"` if all that are there have to agree. |
| `description` | A note for the reader of the file. |

Everything else is an error, so that a typing mistake does not go unnoticed. The
error lists all of them at once, each with its line: `RuleFileError::issues` in
Rust, and `issues` of the `SecretFilterError` in TypeScript and Python. If the file
is not valid TOML, only the places that break the syntax are listed.

### Limits

A file above one of these limits is refused with an error. Several thousand ordinary
rules fit, for example 9,000 with about 40 parts each.

| What | Limit |
|---|---|
| The file | 1 MiB |
| One regular expression | 500 parts |
| All regular expressions together | 400,000 parts |

An error lists the first 100 issues at most.

The parts of a regular expression are its characters, classes and assertions, with
every repetition written out: `\bacme_[0-9a-z]{32}\b` has 39. A Unicode class such
as `\pL` counts as 80, and a group that captures adds 20. The `regexes` of one
allowlist count as one regular expression, and so do its `paths`.

The time to read a file grows with the number of its rules.

Give each rule keywords. A regular expression is prepared for the search only when
one of its keywords is in a text, so the number of rules hardly changes the time of
a search. A filter keeps the prepared ones for the next text, up to about 128 MiB. Above
that it drops some that were not used for a while, or does not keep the one it has just
prepared. It prepares them again when it needs them.

### Check a file before you accept it

A regular expression within the limits can still be slow, mostly one that starts
with a common letter and repeats a large part many times, such as `a.{0,400}#`.
`time_rules` searches a text with each rule alone, so that you can refuse the file
and name the rule:

```rust
for item in company.time_rules(sample, &options) {
    if item.error.is_some() || item.time > limit {
        println!("the rule {} is too slow or finds too much", item.rule);
    }
}
```

```ts
const refused = company.timeRules(sample).filter((item) => item.error || item.timeMs > limit);
```

```python
refused = [item for item in company.time_rules(sample) if item.error or item.seconds > limit]
```

The time depends on the text as much as on the rule. Take a sample as long as the
texts you will search, with many places where a match could begin: many `a` for the
rule above. An allowlist takes time only where its rule finds something. A search
with all rules can take the sum of the times. The search for the keywords comes on
top and is not measured. To see what a rule finds, search the sample with `find`.

The time limit also ends the search of a single rule. In our tests a call ended within
about 0.4 seconds after its limit, in Rust and in WebAssembly, for texts up to
1 MB with the slowest rules that we tried. Most of that is the time to prepare a very
large regular expression, which cannot be stopped. An ordinary rule takes about 1 ms
for 40 KB. A slow rule that matches often looks for a match many times, and a text
with encoded parts is searched again after each decoding. Then `find` can take up to
the time limit, even for 40 KB.

### Test your program

[rule-files/examples.toml](rule-files/examples.toml) has rule files with the
answers they lead to. Your tests can read it too. In Rust it is the constant
`secret_filter::RULE_FILE_EXAMPLES`, and in TypeScript it is
`@94soon/secret-filter/rule-file-examples.json`.

## What it does not do

- It does not find every secret. A result without findings is no proof that a
  text is clean.
- It also finds values that are not secret, mostly in the class `Guess`.
- It does not check whether a key is valid, and it does not use the network.
- It does not read files, folders, archives or git history, and it ignores
  `.gitleaksignore`. The caller passes the text and, if there is one, the path.
- It does not know formats such as JSON. A text is searched as it is, and also
  after decoding Base64, hexadecimal, percent and Unicode escapes.

It differs from gitleaks in a few places. The allowlists with
`regexTarget = "line"` see the whole line of a match. The rules of this package for a
value behind a name read an unquoted value on behind a `&`, up to the next field of a
form, and find the value behind the last of several names. A rule about the path alone
also reports an empty file. While it walks through folders, gitleaks skips the
paths of an allowlist even if its `condition = "AND"` asks for something in the
text too, and `excludes_path` does not. A `gitleaks:allow` comment counts only if the caller
asks for it. CI compares both on the examples in the source of gitleaks and
fails when gitleaks finds something that is missing here without a written
reason.

## Fake secrets for tests

A test of code that masks secrets needs a secret. Do not write one into a file, not
even a fake one, or every secret scan has to learn an exception for it. Let the test
make it. A fake has the shape of the real key and comes with the text that the rule
needs around it. All rules have one.

In Rust, add the crate `secret-filter-fake` for the tests alone:

```toml
[dev-dependencies]
secret-filter-fake = { git = "https://github.com/94soon/secret-filter", tag = "v0.12.0" }
```

```rust
use secret_filter_fake::{fake, seed};

#[test]
fn hides_a_token_of_github() {
    let key = fake("github-pat", seed());
    assert!(!my_log_line(&key.text).contains(key.value()));
}
```

In TypeScript, import from `@94soon/secret-filter/fake`. The package has it already,
and a program that does not import it does not load it:

```ts
import { fake } from "@94soon/secret-filter/fake";

test("hides a token of GitHub", () => {
  const key = fake("github-pat");
  expect(myLogLine(key.text)).not.toContain(key.value);
});
```

In a shell script, and in a test in Python, call the program `secret-filter-fake`:

```sh
cargo install --git https://github.com/94soon/secret-filter --tag v0.12.0 --locked secret-filter-fake

FAKE_SEED=$(secret-filter-fake seed)
export FAKE_SEED
text=$(secret-filter-fake text github-pat)     # the value with the text around it
value=$(secret-filter-fake value github-pat)   # the value alone
```

Each run makes other values. It prints its seed, and a failing test shows it:

```text
Set FAKE_SEED=1187046325 to get the same fake secrets again.
```

Set this environment variable to repeat the run. The same name and seed make the
same text in all three languages, as long as the version stays the same.

Besides the rules there are a few shapes for values that only their surroundings
make a secret, such as `password` and `passphrase`. `secret-filter-fake list` prints
all names. Some rules search certain files only. Their fakes also have a `path`,
which the search needs. `pkcs12-file` judges nothing but the path, so its text and
its value are empty.

## Versions

Versions follow [SemVer](https://semver.org). A pull request writes what it changes
under "Unreleased" in the [changelog](CHANGELOG.md), below the heading for its kind,
and the highest step among these entries gives the next version:

| Change | Heading | From 1.0.0 | Before 1.0.0 |
|---|---|---|---|
| Something that was found is no longer found, or a call that worked changes | `### Breaking` | major | minor |
| More is found, fewer texts are masked by mistake, or there is a new call | `### Improved` | minor | minor |
| Anything else that a user notices | `### Other` | patch | patch |

No entry leads from 0.x to 1.0.0. A change that no user notices needs no entry.

CI lists for each pull request which findings are new, lost, weaker (a smaller
range or a less certain class) or moved compared with main. A lost or weaker one
fails unless the pull request adds an entry under `### Breaking`. Such an entry
stays there until it is released, also when its change is taken back; its text may
say so. CI also fails when a pull request sets a version itself.

CI also runs the tests of the crate `guard` in the newest release of
[agent-guard](https://github.com/94soon/agent-guard), prereleases included, with the
secret-filter of the pull request. When a change breaks one of them on purpose, write
its name and the reason in `tools/expected/agent-guard-broken-tests.txt`. A release
that cannot be downloaded or built fails with other words, and no reason helps there.
As long as that release has a list of secret file names of its own, CI also fails when
`secret-files/names.toml` differs from it.

This check also holds back a release, because *Release* waits for the job `CI` on the
merge. When a release of agent-guard is broken by itself and cannot wait for a newer
one, open a pull request that takes `agent-guard` out of the `needs` of that job, and
one `success` out of the line that counts them.

To release, merge the pull request of the branch `release-pr`. The workflow
*Release PR* keeps it open while there are unreleased entries, and renews it with
each merge. It sets the version and does nothing else; to change the text of an
entry, change it on main.

The merge starts the workflow *Release*. It waits for CI on main, builds and tests
the packages, attests them, publishes the release with its tag, and copies the files to
npm, to GitHub Packages and to PyPI. npm and PyPI trust this workflow file, so there is no
token to renew. Any other merge releases nothing.

The trusted publisher on PyPI has the owner `94soon`, the repository `secret-filter`, the
workflow `release.yml` and the environment name `pypi`. The job *PyPI* runs in the GitHub
environment of that name, which only the branch `main` may use.

CI builds and tests the wheels for Linux. *Release* does so for macOS too, before it
publishes anything, and also in a pull request that changes `python/` or the release.

When a step fails, choose *Re-run failed jobs* in that run: it finishes what is
missing, or says why it cannot. On PyPI it adds only the files that are not there yet, and
it stops when PyPI has another file than the release. The job *Verify npm* also fails when
npm still reviews the version after an hour; run it again later.

If a file in `.github/workflows` has changed on main since the merge, start *Release*
on main with the same version instead: GitHub does not let the older run make the
release any more. This works until main has the next unreleased entry; after that,
leave the version out and merge the next release pull request.

If the merge did not match the entries on main, because another one came in between,
nothing is released: revert it, and the pull request comes again.

## Build

```sh
cargo test --workspace --release       # the crate and the texts in cases/
sh wasm/build.sh                       # the TypeScript package in wasm/dist (needs bun install)
(cd python && maturin build --release) # the Python package in target/wheels (needs maturin)
sh scripts/test-python-package.sh target/wheels/*.whl
sh scripts/texts.sh /tmp/texts         # more texts (needs the tools, go, curl and jq)
sh scripts/compare.sh /tmp/texts gitleaks
sh scripts/public-texts.sh /tmp/public # public texts for the search for known values (needs curl)
target/release/secret-filter-tools accidents /tmp/public
sh scripts/agent-guard-tests.sh ../agent-guard # its tests with this checkout (needs jq)
sh scripts/agent-guard-names.sh ../agent-guard # its list of secret file names and the one here
```

Build the tools first with `cargo build --release -p secret-filter-tools`. They
serve only these scripts.

A new name of a secret file needs an entry in `secret-files/names.toml` with an id of its own,
and a path in `secret-files/examples.toml`. The workflow *Mutants* changes the code that judges
the names and fails when no test notices.

A new secret shape needs a rule in `rules/own.toml` and a text in `cases/`. Write
`{{ fake NAME }}` where the secret stands. The tests put the fake with this name
there and expect that exactly this place is found. When more has to be found than
the fake, such as the quotes around it, put the whole place between `«` and `»`.
`rules/gitleaks.toml` changes only through the pull request of the workflow
*gitleaks rules*.

`secret-filter-fake` follows the pattern of a rule. When it makes no text that the
rule finds, a test fails, and the rule needs an entry in `fake/shapes.toml`. No test
tells whether a fake looks like a real key. Look at it with
`target/release/secret-filter-fake text NAME`, and add an entry when it does not.

`target/release/secret-filter-tools proof` tests each rule with 20 fakes, once with
the rule and once without it. It fails when the found range leaves out a part of the
value.

No file of this repository may hold a value that looks secret. A test searches them
and compares the result with `tools/expected/repository.txt`, which has a reason for
each finding. It searches `rules/gitleaks.toml` only as gitleaks does, which skips
its own rule file: the patterns there contain examples, and CI checks the hash of the
file.

## Reporting a vulnerability

Please do not open a public issue. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). The rules and the decoding come from gitleaks, some of the rules from
agent-guard, and the common English words from SCOWL. Whoever ships a program with
this crate has to ship [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) too, which is also in
the constant `secret_filter::THIRD_PARTY_NOTICES`. The packages for TypeScript and Python
contain the file.
