# Changelog

A change adds its entry under "Unreleased", below a heading that says what kind it
is: `### Breaking`, `### Improved` or `### Other`. The version follows from these
headings by the rule in the [README](README.md#versions); nobody writes one here.
The section of a version becomes the text of its release.

## Unreleased

## 0.14.0

### Improved

- There is a package for Python, `secret-filter` on PyPI, with wheels for Linux and macOS. It
  runs the same code as the crate.

## 0.13.0

### Breaking

- Two kinds of lines have no finding any more. One is the permission `id-token` of a GitHub
  Actions workflow with the value `write` or `read`. The other is the line number at the end of
  `<path>:<rule id>:<line>`, which is how gitleaks names a finding in `.gitleaksignore`.
- Names such as `credentials.example` and `.npmrc.template` count as samples. This also holds
  for the entries of your own list that have `has_samples = true`: `is_sample` is true there.
- A sample below a folder that has the name of a new entry, such as `.npmrc.d/.env.example`,
  does not count as a sample any more.

### Improved

- The list of secret file names has entries for copies such as `.npmrc.bak`, `id_rsa_old` and
  `.aws/credentials.bak`, and for `.yarnrc` and `.yarnrc.yml`. Each has an id of its own.
  A public key such as `id_rsa.pub` has no answer. `even_committed` is false in all of these
  entries.
- An entry of a list of file names can say with `except` which names it does not fit.

## 0.12.0

### Improved

- `SecretFileNames` tells whether a path is the name of a secret file, such as `.env`,
  `server.pem` or `.aws/credentials`. The answer has the id of the entry that fits, whether the
  name is one of a sample, and whether the file counts as secret even when it is committed. A
  caller can add entries or replace the list. In TypeScript, `Filter.judgeFileName` gives the
  answer of the built-in list.

## 0.11.0

### Breaking

- `Found` has the new field `vendor`, which says whose key a finding is. A Rust program that
  builds a `Found` itself has to set it. In TypeScript it is optional.
- `FindOptions` has the new fields `nearby`, `skip_non_secrets` and `copies`. A Rust program
  that sets every field has to add them, or end with `..Default::default()`.
- A placeholder in Korean or Japanese that asks to fill in the value, such as
  `API_KEY=여기에_키를_입력하세요`, has no finding any more, as one in English has none.

### Improved

- `FindOptions::nearby` looks further around the name of a secret: in the lines below it,
  behind other words, in brackets and in the headers of a request. It also takes a JSON
  Web Token with any payload. It is off by default.
- `nearby` finds the value of a signature behind a name such as `WEBHOOK_SIGN`.
- `nearby` finds a value right behind the Korean or Japanese name of a password, an API key
  or an access token, such as `비밀번호:`.
- `nearby` finds a token with the prefix of a known vendor that is shorter than usual.
- `FindOptions::skip_non_secrets` leaves out sentences, paths and commit ids behind the
  name of a secret, and the checksums in a lock file. It is off by default.
- `FindOptions::copies` finds each other place of a found value too, also where no name
  stands before it. It is off by default.
- In TypeScript, `now` in the options is the clock for `timeLimitMs`, for a program that
  can stand still during a search.
- The new rule `vendor-length` finds the key of a known vendor behind an underscore too.
- The new rule `assigned-option` finds the quoted value of an option with a secret name, as in
  `deploy --api-key 'value'`.

## 0.10.0

### Improved

- An unquoted value behind a secret name is read as one with what follows a `&` in it. The
  next field of a form or an address (`&name=`), `&&`, a `&` at the end of a word, a name
  with an opening bracket (`&name(`, `&name[`, `&name{`) and the HTML entities `&amp;`,
  `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;` and `&#…;` end it.
- Where several secret names stand in a row, each with a colon, the value behind the last
  one is found.

## 0.9.0

### Breaking

- The rules for a value behind a secret name leave out more ordinary code and
  configuration, so a text that had a finding there may have none now:
  - the first words of an expression, such as `await createToken(` and
    `typeof options.secret`, and the parameters of an arrow function
  - an argument, a header or a member that has the name of the secret itself, and the
    lines of a diff that only name a variable or a type
  - the name of an environment variable, such as `OKTA_CLIENT_SECRET`, and the name of a
    Kubernetes Secret behind `existingSecret`
  - `${NAME:+set}`, a command such as `$(vault token create)`, and a regular
    expression that looks for the name
  - the version of a package whose name ends with a secret word
  - more placeholders, such as `( your client secret )`, `dummy-key-1` and
    `/path/to/id_rsa`
- `generic-nearby-value` leaves out page cursors, as the other rules do. All of them leave
  out the handle of a draft under `snapshotToken`. What stands behind a cursor or a handle
  is searched as before.
- A variable written together in small letters, such as `password: newpassword`, and a
  shortened key or a path behind the start line of a private key are left out, as in
  0.8.0. Only builds of the main branch found them for a short time.

### Improved

- `generic-named-value` finds a value in the place of a type parameter.
- `private-key-start` finds the first piece of a private key to its end, also when it
  stands in quotes inside of quotes or is cut in the middle of a line.

## 0.8.0

### Breaking

- `Found` has the new field `literals`, which says which of `FindOptions::literals`
  were found. A Rust program that builds a `Found` itself has to set it. In TypeScript
  it is optional.

### Improved

- The new function `secret_values` picks the variables whose exact values are worth a
  search, by their names and by how rare the values are. The findings lead back to the
  names. In TypeScript it is `Filter.secretValues`.
- The new function `is_secret_name` says whether the name of a variable means a secret.
- In TypeScript, `literals` that are not a list of strings lead to a `TypeError` instead
  of a `SecretFilterError` with the code `CRASH`.

## 0.7.0

### Breaking

- In a text with percent escapes, a finding has the range of the value alone.
- `url-login` leaves out references such as `${NAME:-}` and `${encode(name)}`, and the
  word `x-oauth-basic`. The new rule `url-token` finds the token in front of it.
- `assigned-value` leaves out the paths behind a quoted name, as in a search for it.
- `assigned-hex` leaves out names that end in `ref`, `head`, `tag`, `tree`, `version` or
  `commit_id`, and what stands behind `refs/heads/`. The new rule `reference-hex` finds
  these values, in the class `Guess`.

### Improved

- The time of `find` and `mask` grows with the length of a text, also when it is a
  single long line with thousands of findings.
- New rules of the class `Key`: `sk-token` for long random values with the prefix
  `sk-`, `url-token` for a token in the place of the user in an address,
  `private-key-start` for a private key without its end, and `vendor-token-in-name` for
  the token of a vendor behind an underscore.
- New rules of the class `Assigned`: `session-cookie`, and `assigned-block` for a value
  in a block of YAML or in `$'...'`.
- Generic and specific findings are compared by their places, so `find` may return more
  findings for one line.
- `vendor-token` knows more vendors, and `json-web-token` knows encrypted tokens and
  any payload.

## 0.6.0

### Breaking

- A configuration with a repetition above 1000, such as `[a-z]{1001}` or
  `(a{100}){11}`, is refused when it is read. Go has the same limit, so gitleaks
  does not load such a configuration either.
- A configuration is refused when the copies of its allowlists for their
  `targetRules` need more than 64 MiB, or those of a rule id for the commits of its
  rules. `TooManyFindings` now also means that the ids and descriptions of all
  findings need more than 32 MiB.
- A comparison in source code and a field that a declaration reads are no longer
  findings.

### Improved

- The time limit also ends the search of a single rule.
- The memory of a search no longer grows with the number of rules times the length of
  the text. A filter keeps prepared rules up to about 512 MiB, or 128 MiB for a rule
  file. With a configuration that needs more, later calls are slower than before,
  because they prepare some rules again.
- The new rules `assigned-hex` and `assigned-short-name` find long random values behind
  a secret name in a path or with more words, a UUID behind the name `key`, and long
  random values behind the name `api`. They have the class `Assigned`.
- `fake` knows the shapes `hex-key`, `uuid` and `long-token`.
- A finding never begins or ends inside a character. An empty match inside of one does
  not count, as in gitleaks, and a match of single bytes becomes the whole character. In
  JavaScript both were the error `CRASH`.
- A rule file can have several thousand rules. It can have 1 MiB, and its regular
  expressions 400,000 parts together. The [limits](README.md#limits) for the number
  of rules, allowlists, keywords and stopwords are gone.

## 0.5.0

### Breaking

- `Class` has the new value `Personal` and `Origin` the new value `RuleFile`
  (`"personal"` and `"rule-file"` in TypeScript). Code that lists all values has
  to handle them. Only a rule file leads to them, and what the built-in rules find
  stays the same.

### Improved

- `Filter::from_rule_file` reads a [rule file](README.md#rule-files) with the keys
  and the personal data of an organization. It makes a filter of its own, so the
  file can only add to the built-in rules. An error lists everything that is wrong
  with the file, with the lines. The size of a file and of its regular expressions
  has [limits](README.md#limits).
- `Filter::time_rules` tells how long each rule takes, to name one that is too
  slow or finds too much.
- Both are in the TypeScript package too: `new Filter({ ruleFile })` and
  `filter.timeRules(text)`.
- `RULE_FILE_EXAMPLES`, or `@94soon/secret-filter/rule-file-examples.json`, has
  rule files with their answers for the tests of other programs.

### Other

- The TypeScript package reads a surrogate without its partner in a configuration,
  an option or a finding as U+FFFD, as it does in a text. Before, it stopped with an
  error of WebAssembly.

## 0.4.0

### Improved

- The found range covers the whole value for every rule.
- `fake("github-pat", seed())` makes a fake secret when a test runs, so that no file
  has to hold one. It works for all rules, in Rust with the crate
  `secret-filter-fake`, in TypeScript with `@94soon/secret-filter/fake` and in the
  shell with the program `secret-filter-fake`.

### Other

- The TypeScript package is on npm: `npm install @94soon/secret-filter` or
  `bun add @94soon/secret-filter`.

## 0.3.0

### Breaking

- Fewer texts are masked by mistake: an image with a tag and a digest, a mail
  address in a setting such as `email=` right behind the port of `localhost` or an
  IP address, a regular expression with a class such as `[:alnum:]` in an address,
  and a UUID in quotes under a name such as `credentialsId`.
- Masking a value between escaped quotes, as in code inside JSON, keeps the
  backslash of the closing quote, so the JSON can still be read.
- Code that builds a `Found` has to set its new field `origin`.

### Improved

- `Filter::with_configs` lays up to three configurations over each other, as
  gitleaks does with files that extend each other by `path`.
- `Filter::excludes_path` tells whether the configuration excludes a file or a
  folder as a whole. An allowlist with `condition = "AND"` and something else
  beside the paths excludes none, while `gitleaks dir` 8.30.1 skips its paths.
- Both are in the TypeScript package too: `new Filter([base, user])` and
  `filter.excludesPath(path)`.
- `Found::origin` tells whether a rule comes from gitleaks, from this package or
  from the caller's configuration, or whether the caller asked for the value.
- `Filter::find` also returns what a rule of gitleaks or of the caller with
  `generic` in its id found, when a rule of this package found the same value.

### Other

- A long literal, keyword or stopword that repeats itself no longer takes seconds
  to prepare, and the time limit covers the preparation of the literals.

## 0.2.0

- Fewer texts are masked by mistake: in a text about `"token:"`, with the colon
  inside the quotes or backticks, the words behind it stay as they are.

## 0.1.0

- `Filter::find` and `Filter::mask` with the rules of gitleaks 8.30.1 and own
  rules, in the classes `Key`, `Assigned` and `Guess`.
- `Filter::with_config` for rules in the format of gitleaks.
- A TypeScript package that runs the same code as WebAssembly.
