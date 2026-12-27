# Changelog

Versions follow the rule in the [README](README.md#versions). The section of a
version becomes the text of its release.

## 0.2.0

- Fewer texts are masked by mistake: in a text about `"token:"`, with the colon
  inside the quotes or backticks, the words behind it stay as they are.

## 0.1.0

- `Filter::find` and `Filter::mask` with the rules of gitleaks 8.30.1 and own
  rules, in the classes `Key`, `Assigned` and `Guess`.
- `Filter::with_config` for rules in the format of gitleaks.
- A TypeScript package that runs the same code as WebAssembly.
