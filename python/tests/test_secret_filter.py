"""Tests the installed package. Run it in the root of the repository, with the tools built:

python python/tests/test_secret_filter.py
"""

import contextlib
import dataclasses
import io
import json
import os
import pickle
import random
import subprocess
import sys
import threading
import time
import tomllib
import unittest
from pathlib import Path, PurePosixPath

import secret_filter
from secret_filter import (
    FileNameMatch,
    Filter,
    Found,
    RuleFileIssue,
    SecretFilterError,
    judge_file_name,
    secret_values,
)

ROOT = Path(__file__).parents[2]
TOOLS = ROOT / "target/release/secret-filter-tools"
SEED = os.environ.setdefault("FAKE_SEED", str(random.getrandbits(31)))
FAKES = {
    made["name"]: made
    for made in map(json.loads, subprocess.check_output([TOOLS, "fakes"], text=True).splitlines())
}

FILTER = Filter()


def text_of(name: str) -> str:
    return FAKES[name]["text"]


def value_of(name: str) -> str:
    made = FAKES[name]
    return made["text"][made["start"] : made["end"]]


URL, PASSWORD = text_of("url-login"), value_of("url-login")


class Find(unittest.TestCase):
    def test_returns_ranges_for_a_slice(self):
        text = f"비밀 😀 日本語\n{URL}"
        [found] = FILTER.find(text)
        self.assertEqual(text[found.start : found.end], PASSWORD)
        expected = Found(
            rule="url-login",
            name="Password in the address of a server",
            class_="key",
            origin="secret-filter",
            vendor=None,
            start=found.start,
            end=found.end,
            line=2,
        )
        self.assertEqual(found, expected)

    def test_names_the_vendor_of_a_key(self):
        self.assertEqual(FILTER.find(text_of("short-openai-key"))[0].vendor, "OpenAI")

    def test_passes_each_option_on(self):
        [literal] = FILTER.find("the hunter", literals=["x-y", "hunter"])
        self.assertEqual((literal.rule, literal.start, literal.literals), ("literal", 4, (1,)))

        commented = f"{URL} # gitleaks:allow"
        self.assertEqual(len(FILTER.find(commented)), 1)
        self.assertEqual(FILTER.find(commented, honor_allow_comments=True), [])

        below = text_of("next-line-value")
        rules = [
            {found.rule for found in FILTER.find(below, nearby=nearby)} for nearby in (False, True)
        ]
        self.assertNotIn("next-line-value", rules[0])
        self.assertIn("next-line-value", rules[1])

        setting = "API_TOKEN=./config/service/loader"
        self.assertEqual(len(FILTER.find(setting)), 1)
        self.assertEqual(FILTER.find(setting, skip_non_secrets=""), [])

        twice = f"DB_PASSWORD={value_of('strong-password')}\n{value_of('strong-password')}\n"
        self.assertEqual(len(FILTER.find(twice)), 1)
        self.assertEqual(len(FILTER.find(twice, copies=True)), 2)

        excluded = Filter("[allowlist]\npaths = ['^docs/']")
        self.assertEqual(len(excluded.find(URL)), 1)
        for path in ("docs/a.md", PurePosixPath("docs/a.md")):
            self.assertEqual(excluded.find(URL, path=path), [])
            self.assertTrue(excluded.excludes_path(path))
        self.assertFalse(excluded.excludes_path("src/a.md"))

    def test_has_an_error_for_a_text_that_was_not_checked(self):
        with self.assertRaises(SecretFilterError) as raised:
            FILTER.find(URL * 1000, time_limit=0)
        self.assertEqual(raised.exception.code, "TIME_LIMIT")
        self.assertEqual(str(raised.exception), "the search did not finish in time")
        with self.assertRaises(SecretFilterError) as raised:
            FILTER.find(URL, literals=[""])
        self.assertEqual(raised.exception.code, "EMPTY_LITERAL")
        copy = pickle.loads(pickle.dumps(raised.exception))
        self.assertEqual((copy.code, str(copy)), ("EMPTY_LITERAL", "a literal is empty"))

    def test_refuses_other_types_and_times(self):
        for run in (
            lambda: FILTER.find(URL.encode()),
            lambda: FILTER.find(None),
            lambda: FILTER.find(URL, literals="hunter"),
            lambda: FILTER.find(URL, literals=[b"hunter"]),
            lambda: FILTER.find(URL, path=b"a"),
            lambda: Filter(None),
            lambda: Filter([None]),
            lambda: Filter.from_rule_file(None),
            lambda: judge_file_name(None),
            lambda: secret_values({"API_KEY": None}),
        ):
            self.assertRaises(TypeError, run)
        for limit in (-1, float("nan"), float("inf")):
            self.assertRaises(ValueError, FILTER.find, URL, time_limit=limit)

    def test_counts_a_surrogate_as_one_character(self):
        text = f"\ud83d\ude00\udcff {URL}"
        [found] = FILTER.find(text)
        self.assertEqual(text[found.start : found.end], PASSWORD)
        masked = FILTER.mask(text, [found], lambda item: "\udcff")
        self.assertEqual(masked, "\ufffd" * 3 + " " + URL.replace(PASSWORD, "\ufffd"))

    def test_lets_other_threads_run(self):
        text = (URL + "\n") * 20_000
        search = threading.Thread(target=FILTER.find, args=(text,))
        longest, last = 0.0, time.monotonic()
        start = last
        search.start()
        while search.is_alive():
            now = time.monotonic()
            longest, last = max(longest, now - last), now
        self.assertLess(longest, (time.monotonic() - start) / 2)


class Mask(unittest.TestCase):
    def test_replaces_each_secret_once(self):
        text = f"비밀 😀\n{URL} 끝"
        found = FILTER.find(text)
        seen = []
        masked = FILTER.mask(text, iter(found + found), lambda item: seen.append(item) or "[숨김]")
        self.assertEqual(masked, text.replace(PASSWORD, "[숨김]"))
        self.assertEqual(seen, found)

    def test_has_an_error_for_a_range_outside_of_the_text(self):
        [found] = FILTER.find(URL)
        for start, end in ((0, len(URL) + 1), (3, 2)):
            wrong = dataclasses.replace(found, start=start, end=end)
            with self.assertRaises(SecretFilterError) as raised:
                FILTER.mask(URL, [wrong], lambda item: "")
            self.assertEqual(raised.exception.code, "RANGE")

    def test_raises_the_exception_of_the_replacement(self):
        text = f"{URL}\n{URL}"
        calls = []

        def fail(item):
            calls.append(item)
            raise KeyError("mine")

        self.assertRaisesRegex(KeyError, "mine", FILTER.mask, text, FILTER.find(text), fail)
        self.assertEqual(len(calls), 1)
        self.assertRaises(TypeError, FILTER.mask, URL, FILTER.find(URL), lambda item: None)


class Configuration(unittest.TestCase):
    def test_reads_one_configuration_or_several(self):
        rule = "[[rules]]\nid = 'mine'\nregex = '''q-\\d{4}'''\n"
        for config, rules in (
            (rule, ["url-login", "mine"]),
            ([rule], ["mine"]),
            ((rule, "title = 'outer'"), ["mine"]),
            ([], ["url-login"]),
        ):
            found = Filter(config).find(f"{URL} q-1234")
            self.assertEqual([item.rule for item in found], rules)
        with self.assertRaises(SecretFilterError) as raised:
            Filter("[[rules")
        self.assertEqual(raised.exception.code, "CONFIG")

    def test_reads_a_rule_file(self):
        # The same files as in the tests for TypeScript and Rust.
        examples = tomllib.loads((ROOT / "rule-files/examples.toml").read_text())
        for example in examples["examples"]:
            with self.subTest(example["name"]):
                if "issues" in example:
                    with self.assertRaises(SecretFilterError) as raised:
                        Filter.from_rule_file(example["file"])
                    error = raised.exception
                    expected = tuple(RuleFileIssue(**issue) for issue in example["issues"])
                    self.assertEqual((error.code, error.issues), ("RULE_FILE", expected))
                    self.assertEqual(pickle.loads(pickle.dumps(error)).issues, expected)
                    continue
                company = Filter.from_rule_file(example["file"])
                for case in example["texts"]:
                    text = case["text"]
                    found = company.find(text, path=case.get("path"))
                    actual = [
                        {
                            "rule": item.rule,
                            "name": item.name,
                            "class": item.class_,
                            "value": text[item.start : item.end],
                            "line": item.line,
                        }
                        for item in found
                    ]
                    self.assertEqual(actual, case["found"])
                    self.assertLessEqual({item.origin for item in found}, {"rule-file"})

    def test_times_each_rule(self):
        mine = Filter(["[[rules]]\nid = 'a'\nregex = 'a'\n[[rules]]\nid = 'b'\nregex = 'b'\n"])
        times = mine.time_rules("ab")
        self.assertEqual([(item.rule, item.error) for item in times], [("a", None), ("b", None)])
        self.assertTrue(all(0 <= item.seconds < 1 for item in times))
        late = mine.time_rules("ab" * 100_000, time_limit=0)
        self.assertEqual({item.error for item in late}, {"TIME_LIMIT"})


class Names(unittest.TestCase):
    def test_judges_the_name_of_a_file(self):
        expected = FileNameMatch(id="dotenv", pattern=".env*", is_sample=True, even_committed=False)
        self.assertEqual(judge_file_name("a/.env.example"), expected)
        self.assertTrue(judge_file_name(PurePosixPath("home/.aws/credentials")).even_committed)
        self.assertIsNone(judge_file_name("README.md"))

    def test_picks_the_values_of_secret_variables(self):
        password = value_of("strong-password")
        [secret] = secret_values({"USER": "app", "DB_PASSWORD": f" {password}\n"})
        self.assertEqual((secret.name, secret.value), ("DB_PASSWORD", password))
        self.assertNotIn(password, repr(secret))
        secret_values(os.environ)


class Package(unittest.TestCase):
    def test_runs_the_examples_of_the_documentation(self):
        rule_file = "version = 1\nrules = [{ id = 'number', regex = 'CUST-[0-9]{6}' }]"
        names = {"text": f"{URL} CUST-123456", "toml": rule_file, "sample": "CUST", "limit": 1}
        for file in ("python/PYPI.md", "README.md"):
            blocks = (ROOT / file).read_text().split("```python\n")[1:]
            self.assertTrue(blocks)
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                for block in blocks:
                    exec(block.split("```")[0], names)
        self.assertIn("dotenv False\n", printed.getvalue())
        self.assertEqual(names["refused"], [])
        masked = URL.replace(PASSWORD, "[Password in the address of a server]")
        self.assertEqual(names["masked"], f"{masked} [number]")

    def test_has_its_types_and_the_license_texts(self):
        self.assertTrue((Path(secret_filter.__file__).parent / "py.typed").exists())
        from importlib.metadata import files

        names = {path.name for path in files("secret-filter")}
        self.assertLessEqual({"LICENSE", "THIRD_PARTY_NOTICES"}, names)


if __name__ == "__main__":
    print(f"Python {sys.version}\n{secret_filter.__file__}\nFAKE_SEED={SEED}", file=sys.stderr)
    unittest.main()
