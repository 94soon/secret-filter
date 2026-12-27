# Changelog

A change adds its entry under "Unreleased", below a heading that says what kind it
is: `### Breaking`, `### Improved` or `### Other`. The version follows from these
headings by the rule in the [README](README.md#versions); nobody writes one here.
The section of a version becomes the text of its release.

## Unreleased

### Improved

- `fake("github-pat", seed())` makes a fake secret when a test runs, so that no file
  has to hold one. It works for all rules, in Rust with the crate
  `secret-filter-fake`, in TypeScript with `@94soon/secret-filter/fake` and in the
  shell with the program `secret-filter-fake`.

## 0.2.0

- Fewer texts are masked by mistake: in a text about `"token:"`, with the colon
  inside the quotes or backticks, the words behind it stay as they are.

## 0.1.0

- `Filter::find` and `Filter::mask` with the rules of gitleaks 8.30.1 and own
  rules, in the classes `Key`, `Assigned` and `Guess`.
- `Filter::with_config` for rules in the format of gitleaks.
- A TypeScript package that runs the same code as WebAssembly.
