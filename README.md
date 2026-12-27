# secret-filter

Finds secrets in text and masks them. A Rust crate, and the same code as
WebAssembly for TypeScript.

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
secret-filter = { git = "https://github.com/94soon/secret-filter", tag = "v0.3.0" }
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
curl -LO https://github.com/94soon/secret-filter/releases/download/v0.3.0/94soon-secret-filter-0.3.0.tgz
gh attestation verify 94soon-secret-filter-0.3.0.tgz --repo 94soon/secret-filter \
  --signer-workflow 94soon/secret-filter/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

GitHub Packages has it too, but every download there needs a token.

## What a finding says

A finding holds the id and the name of the rule, a class, the origin of the rule,
the range and the line.
It never holds the secret, so it can be logged. The class says how sure the rule
is:

| Class | What it means | Example |
|---|---|---|
| `Key` | The shape alone gives it away. | a token with the prefix of a vendor, a private key, a login in a URL |
| `Assigned` | The value of a setting with a telling name. | `DB_PASSWORD=...`, `"token": "..."` |
| `Guess` | A telling name nearby, or a value that looks random. | what the rule `generic-api-key` of gitleaks finds |

The caller chooses what to do with each class. Blocking a command may call for
`Key` only, masking a log for all three.

The origin says whose rule it is: `Gitleaks`, `SecretFilter`, `Config` for the
caller's configuration, or `Literal` for a value the caller asked for. A built-in
rule that the configuration changes under the same id counts as `Config`. Rules of
several origins can find one value. To decide by origin, look at all results of
`find`: `mask` hands over only the most certain of those that overlap.

A check that could not be finished is an error and never an empty result. This
happens when the input is larger than 32 MiB, when the search takes longer than
its time limit (10 seconds unless you change it), and when there are more than
100,000 findings.

`Filter::with_config` adds rules in the configuration format of gitleaks, with
`class` as the only addition.

`Filter::with_configs` lays up to three such texts over each other, the innermost
first, with the result that gitleaks gives for files that extend each other by
`path`. The caller reads the files. Here the built-in rules are there only if a
text sets `useDefault`. `Filter::excludes_path` tells whether a file or a folder
is excluded as a whole, for a program that walks through folders. In TypeScript
these are `new Filter([base, user])` and `filter.excludesPath(path)`.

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
`regexTarget = "line"` see the whole line of a match. A rule about the path alone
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
secret-filter-fake = { git = "https://github.com/94soon/secret-filter", tag = "v0.3.0" }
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

In a shell script, call the program `secret-filter-fake`:

```sh
cargo install --git https://github.com/94soon/secret-filter --tag v0.3.0 --locked secret-filter-fake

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

To release, merge the pull request of the branch `release-pr`. The workflow
*Release PR* keeps it open while there are unreleased entries, and renews it with
each merge. It sets the version and does nothing else; to change the text of an
entry, change it on main.

The merge starts the workflow *Release*. It waits for CI on main, builds and tests
the package, attests it, publishes the release with its tag, and copies the file to
npm and to GitHub Packages. npm trusts this workflow file, so there is no token to
renew. Any other merge releases nothing.

When a step fails, choose *Re-run failed jobs* in that run: it finishes what is
missing, or says why it cannot. The job *Verify npm* also fails when npm still
reviews the version after 30 minutes; run it again later.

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
sh scripts/texts.sh /tmp/texts         # more texts (needs the tools, go, curl and jq)
sh scripts/compare.sh /tmp/texts gitleaks
sh scripts/bench.sh /tmp/texts gitleaks 100
```

Build the tools first with `cargo build --release -p secret-filter-tools`. They
serve only these scripts.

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

[MIT](LICENSE). The rules and the decoding come from gitleaks, and some of the
rules from agent-guard. Whoever ships a program with this crate has to ship
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) too, which is also in the constant
`secret_filter::THIRD_PARTY_NOTICES`. The TypeScript package contains the file.
