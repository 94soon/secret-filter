"""Finds and masks secrets in text.

>>> from secret_filter import Filter
>>> filter = Filter()
>>> text = "nothing to hide"
>>> filter.mask(text, filter.find(text), lambda item: f"[{item.rule}]")
'nothing to hide'
"""

import os
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from operator import attrgetter
from typing import Any, Literal, Self, TypeAlias

from . import _native

__all__ = [
    "Class",
    "ErrorCode",
    "FileNameMatch",
    "Filter",
    "Found",
    "Origin",
    "RuleFileIssue",
    "RuleTime",
    "SecretFilterError",
    "SecretValue",
    "judge_file_name",
    "secret_values",
]

Class: TypeAlias = Literal["key", "assigned", "guess", "personal"]
"""What a rule finds: a secret, with how sure the rule is, or personal data.

- ``key``: the shape alone says that it is a secret, such as a token with the prefix of a
  vendor.
- ``assigned``: the value right behind the name of a secret, as in a configuration.
- ``guess``: a name nearby or the randomness of the value suggests it.
- ``personal``: no secret, but personal data such as a customer number. Only a rule file can
  have rules of this class.
"""

Origin: TypeAlias = Literal["gitleaks", "secret-filter", "config", "rule-file", "literal"]
"""Where the rule behind a finding comes from.

- ``gitleaks``: a default rule of gitleaks. This package adds some exceptions and patterns to
  ``generic-api-key``, which still counts as a rule of gitleaks.
- ``secret-filter``: a rule of this package that gitleaks does not have.
- ``config``: a rule of the caller's configuration. This includes a built-in rule that the
  configuration changes with a ``[[rules]]`` entry of the same id, whatever the entry sets. An
  allowlist with ``targetRules`` is no such entry.
- ``rule-file``: a rule of a rule file. See `Filter.from_rule_file`.
- ``literal``: no rule, but one of the ``literals`` of `Filter.find`.
"""

ErrorCode: TypeAlias = Literal[
    "CONFIG",
    "RULE_FILE",
    "INPUT_TOO_LARGE",
    "TIME_LIMIT",
    "TOO_MANY_FINDINGS",
    "EMPTY_LITERAL",
    "RULE_TOO_LARGE",
    "RANGE",
    "CRASH",
]


@dataclass(frozen=True, slots=True)
class Found:
    """One secret, described by its place. It never contains the value."""

    rule: str
    """The id of the rule, or ``literal`` for one of the ``literals``."""
    name: str
    """What the rule looks for, in words."""
    class_: Class
    origin: Origin
    """Where the rule comes from. Rules of several origins can find one value, so look at all
    results of `Filter.find` to decide by origin. `Filter.mask` hands over only the most
    certain of those that overlap."""
    vendor: str | None
    """Whose key it is, such as ``GitHub``: the vendor of the rule, or the one whose prefix the
    value has when its class is ``key``. ``None`` when nothing says it, as for a private key or
    a password."""
    start: int
    """The secret is ``text[start:end]``."""
    end: int
    line: int
    """The line of ``start``, counted from 1."""
    literals: tuple[int, ...] = ()
    """Which of the ``literals`` were found here, as indices into that list. Empty for the
    finding of a rule.

    There are several when the list has a value twice, or when one encoded text holds more than
    one of them."""


_fields_of = attrgetter(*Found.__dataclass_fields__)


def _found(fields: tuple[Any, ...]) -> Found:
    values: list[Any] = [*fields[:-1], tuple(fields[-1])]
    return Found(*values)


@dataclass(frozen=True, slots=True)
class SecretValue:
    """The value of a secret variable. See `secret_values`.

    It holds the secret itself. Do not log it. Only its ``repr`` is without the value.
    """

    name: str
    """The name of the variable."""
    value: str = field(repr=False)
    """The value, without the white space around it."""


@dataclass(frozen=True, slots=True)
class FileNameMatch:
    """The name of a secret file. See `judge_file_name`."""

    id: str
    """The id of the entry that fits the path, such as ``dotenv``, to decide by. It never
    changes, and a new entry gets a new id. A program that treats some entries differently can
    thus tell when an answer has an id that it does not know yet."""
    pattern: str
    """The pattern of that entry, such as ``.env*``, to show to a person."""
    is_sample: bool
    """Whether this is only the name of a sample or of a source module, such as
    ``.env.example`` or ``env.d.ts``, so that the file should hold no secret."""
    even_committed: bool
    """Whether the file counts as secret even when it is committed to a repository.

    A committed ``tests/server.pem`` is often a file for tests, and a program may decide to let
    it pass. A committed ``.aws/credentials`` is a mistake."""


@dataclass(frozen=True, slots=True)
class RuleTime:
    """How long a text took with one rule. See `Filter.time_rules`."""

    rule: str
    """The id of the rule."""
    seconds: float
    """The time of the search, also when it failed."""
    error: ErrorCode | None
    """Why the search did not finish, or ``None`` when it did."""


@dataclass(frozen=True, slots=True)
class RuleFileIssue:
    """One thing that is wrong with a rule file."""

    line: int
    """The line in the file, counted from 1."""
    message: str
    """What is wrong there. The message quotes the names of fields and rules, but no other value
    of the file."""


class SecretFilterError(Exception):
    """The text could not be checked, or not be masked.

    It may hold secrets: do not treat this like an empty result.
    """

    code: ErrorCode
    message: str
    issues: tuple[RuleFileIssue, ...]
    """Everything that is wrong with the rule file, up to 100 issues in the order of the lines.
    Empty unless the code is ``RULE_FILE``."""

    def __init__(self, code: ErrorCode, message: str, issues: Iterable[RuleFileIssue] = ()) -> None:
        self.code = code
        self.message = message
        self.issues = tuple(issues)
        # An exception is pickled with these arguments.
        super().__init__(code, message, self.issues)

    def __str__(self) -> str:
        return self.message


class Filter:
    """A set of rules that finds and masks secrets.

    Create one and keep it: a rule is prepared when one of its words first occurs in a text, and
    stays prepared. Threads can share a filter, and a search lets other threads run.

    One configuration in the format of gitleaks is added to the built-in rules.

    Several, the innermost first, are laid over each other as gitleaks 8.30.1 does with up to
    three files that extend each other by ``path``. The built-in rules are then there only if
    ``extend.useDefault`` asks for them. The caller reads the files, so ``extend.path`` itself
    has no effect. A list of one text follows these rules too, and an empty list means the
    built-in rules.

    When a value that ``nearby`` finds behind a name has more than 200 characters and another
    finding inside, an allowlist is compared with its first 200 characters only.

    Raises `SecretFilterError` with the code ``CONFIG`` when a configuration cannot be read.
    """

    __slots__ = ("_native",)

    def __init__(self, config: str | Sequence[str] = "") -> None:
        self._native = _native.Filter(config)

    @classmethod
    def from_rule_file(cls, rule_file: str) -> Self:
        """Makes a filter with the rules of an organization, such as the shape of its own keys
        and customer numbers, and no others.

        ``rule_file`` is the content of the file, in TOML. The README explains the format.

        Use the filter next to one with the built-in rules: search with both and join the
        findings. The rule file can only add findings then.

            builtin = Filter()
            company = Filter.from_rule_file(rule_file)
            found = builtin.find(text) + company.find(text)
            masked = builtin.mask(text, found, lambda item: f"[{item.name}]")

        Raises `SecretFilterError` with the code ``RULE_FILE`` and the
        `SecretFilterError.issues` of the file.
        """
        filter = cls.__new__(cls)
        filter._native = _native.Filter.from_rule_file(rule_file)
        return filter

    def excludes_path(self, path: str | os.PathLike[str]) -> bool:
        """Tells whether the configuration excludes a file or a folder as a whole. gitleaks asks
        this while it walks through a folder, and does not go below one that is excluded.

        Pass the path as the walk names it, with ``/`` between folders and none at the end. An
        allowlist with ``condition = "AND"`` and something else beside the paths excludes no
        path as a whole. ``gitleaks dir`` 8.30.1 skips such a path without a look at the
        condition.

        Raises `SecretFilterError` with the code ``RULE_TOO_LARGE``.
        """
        return self._native.excludes_path(os.fspath(path))

    def find(
        self,
        text: str,
        *,
        path: str | os.PathLike[str] | None = None,
        literals: Sequence[str] = (),
        honor_allow_comments: bool = False,
        nearby: bool = False,
        skip_non_secrets: str | os.PathLike[str] | None = None,
        copies: bool = False,
        time_limit: float = 10.0,
    ) -> list[Found]:
        """Finds the secrets in ``text``, in the order of their place. Results can overlap.

        Decode bytes first, and give that same string to `mask`.

        - ``path``: where the text comes from. Some rules apply to certain files only. As in
          gitleaks, an allowlist can exclude a path as a whole. No rule searches the text then,
          only ``literals`` are found. Leave the path out when its author is not trusted.
        - ``literals``: values that are known to be secret. Every place where the text holds one
          of them exactly as given is found. The decoded forms of the text are searched too. No
          path, allowlist or comment hides a literal.
        - ``honor_allow_comments``: whether a ``gitleaks:allow`` comment hides what rules find
          on its line.
        - ``nearby``: whether to look further around the name of a secret: in the lines below
          it, behind other words, in brackets and in the headers of a request. This finds more
          secrets, and more values that are none. It suits text that is masked. Leave it off
          where a finding stops somebody's work.
        - ``skip_non_secrets``: leaves out what a person sees to be no secret: a sentence behind
          the name of one, the path of a file, the id of a commit, and the checksums in a lock
          file. The value is the path of the text. For a text without one, ``""`` turns this on.
          The path only tells whether the text is a lock file, such as ``Cargo.lock``. Unlike
          with ``path``, no allowlist can exclude the whole text by it. Sentences, paths and
          commit ids are left out only where no other word near them looks like a value, and
          never when the class of the finding is ``key``. What ``nearby`` adds and the
          ``literals`` always stay.
        - ``copies``: whether to find each other place of a found value too, such as the one in
          the next line of a log that has no name before it. The finding there has the rule, the
          class and the origin of the most certain one of the value. A short or ordinary word is
          not looked for, unless the words behind it are the same too, and one that is only a
          part of a longer name does not count. Only the text of the same call is searched. When
          you search a long text in parts, pass the values found in one part as ``literals``
          with the others. A place that a rule of ``nearby`` has found already gets no second
          finding, so the copy of a value of the class ``key`` can have a less certain class
          there.
        - ``time_limit``: how long the search may take, in seconds. A call ends within about 0.4
          seconds after this limit. Rules that need much of it show in `time_rules`.

        Raises `SecretFilterError` when the text was not fully checked.
        """
        options = {
            "path": _path(path),
            "literals": literals,
            "honor_allow_comments": honor_allow_comments,
            "nearby": nearby,
            "skip_non_secrets": _path(skip_non_secrets),
            "copies": copies,
            "time_limit": time_limit,
        }
        return [_found(fields) for fields in self._native.find(text, options)]

    def mask(self, text: str, found: Iterable[Found], replacement: Callable[[Found], str]) -> str:
        """Replaces every found secret in ``text``. Findings that overlap are replaced together:
        ``replacement`` gets the most certain of them, with the whole range.

        ``text`` has to be the same string that `find` got. Not every other string leads to an
        error.

        A surrogate, which no encoding can write, becomes U+FFFD in the result.

        Raises `SecretFilterError` with the code ``RANGE`` when a range in ``found`` does not
        fit ``text``. An exception of ``replacement`` is raised as it is.
        """
        return self._native.mask(
            text,
            [_fields_of(item) for item in found],
            lambda fields: replacement(_found(fields)),
        )

    def time_rules(
        self,
        text: str,
        *,
        path: str | os.PathLike[str] | None = None,
        honor_allow_comments: bool = False,
        nearby: bool = False,
        skip_non_secrets: str | os.PathLike[str] | None = None,
        time_limit: float = 10.0,
    ) -> list[RuleTime]:
        """Measures how long `find` takes with each rule alone.

        Use it to check a rule file before you accept it, and to name the rule that is too slow
        or finds too much. The result has the order of the file.

        The time depends on the text. Pass one that is as long as those you will search and has
        many places where a match could begin, such as many of the letters that the rules look
        for. `find` can take the sum of the times.

        Each rule searches the text even if none of its keywords occurs there, so that its cost
        shows. It gets the whole ``time_limit`` for itself. The search for the keywords is not
        measured.

        The first call on a filter includes the time to prepare the rules.

            times = company.time_rules(sample)
            slow = [item for item in times if item.error or item.seconds > 0.05]
        """
        options = {
            "path": _path(path),
            "literals": (),
            "honor_allow_comments": honor_allow_comments,
            "nearby": nearby,
            "skip_non_secrets": _path(skip_non_secrets),
            "copies": False,
            "time_limit": time_limit,
        }
        return [RuleTime(*fields) for fields in self._native.time_rules(text, options)]


def _path(path: str | os.PathLike[str] | None) -> str | None:
    return None if path is None else os.fspath(path)


def secret_values(variables: Mapping[str, str]) -> list[SecretValue]:
    """Picks the variables whose exact values are worth a search.

    The result has each variable whose name says that it is a secret and whose value is too rare
    to stand in a text by accident.

    A number, the ``s`` of a plural and endings such as ``_OLD`` or ``_PROD`` can follow the word
    for a secret in the name. A name with ``-``, ``.`` or ``/`` does not count. The address of a
    webhook without a login is left out, although it may be a secret. The README lists all
    endings and all values that are left out.

    Pass the values as ``literals`` to `Filter.find` to find them wherever they stand, also
    without their name. `Found.literals` then leads from a finding back to the names. A value
    that the text escapes, as JSON and HTML do, is not found. One in Base64 is found only from 16
    characters of the encoded text on, and the ``=`` at the end do not count.

        secrets = secret_values(os.environ)
        found = filter.find(text, literals=[secret.value for secret in secrets])
        names = [secrets[i].name for item in found for i in item.literals]

    The result holds the secrets themselves. Do not log it.
    """
    return [SecretValue(*fields) for fields in _native.secret_values(list(variables.items()))]


def judge_file_name(path: str | os.PathLike[str]) -> FileNameMatch | None:
    """Tells whether ``path`` is the name of a secret file, such as ``.env``, ``server.pem`` or
    ``.aws/credentials``, or lies below a folder with such a name. Returns ``None`` when it does
    not.

    It looks at the path alone. It does not read commands, the disk, git or settings, and it
    blocks nothing. Which paths to ask about, and what follows from an answer, is up to the
    caller.

    The path has ``/`` between its folders and is taken as it is written: a ``~``, a ``..`` or a
    link is not resolved. An entry with a folder, such as ``.aws/credentials``, fits only when
    the path has that folder too, so pass the whole path when you know it. The case of ASCII
    letters does not matter.

    A sample such as ``.env.example`` has an answer too. Look at `FileNameMatch.is_sample` before
    you treat the file as secret.

        match = judge_file_name("deploy/.env.production")
        if match and not match.is_sample:
            print(f"a secret file: {match.pattern}")
    """
    fields = _native.judge_file_name(os.fspath(path))
    return None if fields is None else FileNameMatch(*fields)
