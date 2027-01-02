# secret-filter

Finds and masks secrets in text. It has the rules of gitleaks and more, runs them in Rust,
and asks no server.

```python
from secret_filter import Filter

filter = Filter()
found = filter.find(text)
masked = filter.mask(text, found, lambda item: f"[{item.rule}]")
```

A `SecretFilterError` means that the text was not checked. Do not treat it like an empty
result.

The options, the format of a rule file and the limits are in the
[README of the repository](https://github.com/94soon/secret-filter#readme).
