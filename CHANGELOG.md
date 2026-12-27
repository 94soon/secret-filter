# Changelog

Versions follow the rule in the [README](README.md#versions). The section of a
version becomes the text of its release.

## 0.3.0

- `Filter::with_configs` lays up to three configurations over each other, as
  gitleaks does with files that extend each other by `path`.
- `Filter::excludes_path` tells whether the configuration excludes a file or a
  folder as a whole. An allowlist with `condition = "AND"` and something else
  beside the paths excludes none, while `gitleaks dir` 8.30.1 skips its paths.
- Both are in the TypeScript package too: `new Filter([base, user])` and
  `filter.excludesPath(path)`.
- Masking a value between escaped quotes, as in code inside JSON, keeps the
  backslash of the closing quote, so the JSON can still be read.

## 0.2.0

- Fewer texts are masked by mistake: in a text about `"token:"`, with the colon
  inside the quotes or backticks, the words behind it stay as they are.

## 0.1.0

- `Filter::find` and `Filter::mask` with the rules of gitleaks 8.30.1 and own
  rules, in the classes `Key`, `Assigned` and `Guess`.
- `Filter::with_config` for rules in the format of gitleaks.
- A TypeScript package that runs the same code as WebAssembly.
