use secret_filter::{Filter, FindOptions, Origin, RULE_FILE_EXAMPLES, RuleFileIssue};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Examples {
    examples: Vec<Example>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Example {
    name: String,
    file: String,
    #[serde(default)]
    issues: Vec<Issue>,
    #[serde(default)]
    texts: Vec<Text>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    line: usize,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    path: Option<String>,
    text: String,
    found: Vec<Expected>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    rule: String,
    name: String,
    class: String,
    value: String,
    line: usize,
}

#[test]
fn the_examples_give_the_answers_they_name() {
    let Examples { examples } = toml::from_str(RULE_FILE_EXAMPLES).unwrap();
    for Example { name, file, issues, texts } in examples {
        assert!(issues.is_empty() != texts.is_empty(), "{name}: either issues or texts");
        let filter = match Filter::from_rule_file(&file) {
            Ok(filter) => filter,
            Err(e) => {
                let expected: Vec<_> = issues
                    .into_iter()
                    .map(|Issue { line, message }| RuleFileIssue { line, message })
                    .collect();
                assert_eq!(e.issues(), expected, "{name}");
                continue;
            }
        };
        assert!(issues.is_empty(), "{name}: the file was accepted");
        for Text { path, text, found: expected } in texts {
            let options = FindOptions { path: path.as_deref(), ..Default::default() };
            let found = filter.find(&text, &options).unwrap();
            assert!(found.iter().all(|item| item.origin == Origin::RuleFile), "{name}");
            let found: Vec<_> = found
                .into_iter()
                .map(|item| Expected {
                    rule: item.rule.into(),
                    name: item.name.into(),
                    class: format!("{:?}", item.class).to_lowercase(),
                    value: text[item.start..item.end].to_owned(),
                    line: item.line,
                })
                .collect();
            assert_eq!(found, expected, "{name}: {text}");
        }
    }
}

#[test]
fn only_a_rule_file_can_have_personal_data() {
    let rules = "[[rules]]\nid = 'customer-number'\nregex = 'CUST-[0-9]{6}'\nclass = 'personal'";
    assert!(Filter::with_config(rules).is_err());
    assert!(Filter::from_rule_file(&format!("version = 1\n{rules}")).is_ok());
}

#[test]
fn a_name_can_have_invisible_characters_among_visible_ones() {
    let name = "가족 👨\u{200d}👩\u{200d}👧 ❤\u{fe0f}";
    let file = format!("version = 1\n[[rules]]\nid = '{name}'\nregex = 'a'");
    let found = Filter::from_rule_file(&file).unwrap().find("a", &FindOptions::default());
    assert_eq!(found.unwrap()[0].name, name);
}

#[test]
fn an_error_lists_the_lines() {
    let error =
        Filter::from_rule_file("version = 1\n[[rules]]\nid = 'a'\n\nname = 'b'").unwrap_err();
    let shown = error.to_string();
    assert!(
        shown.starts_with("invalid rule file: line 2: the rule has no `regex`; line 5: "),
        "{shown}"
    );
}

#[test]
fn a_file_above_a_limit_is_refused() {
    let issues = |file: &str| match Filter::from_rule_file(file) {
        Ok(_) => Vec::new(),
        Err(e) => e.issues().iter().map(|issue| (issue.line, issue.message.clone())).collect(),
    };
    let rules = |count: usize, regex: &str| -> String {
        let rule = |i| format!("[[rules]]\nid = '{i}'\nregex = '{regex}'\n");
        "version = 1\n".to_owned() + &(0..count).map(rule).collect::<String>()
    };

    let padded = |len: usize| "version = 1\n".to_owned() + &"#".repeat(len - 12);
    assert_eq!(issues(&padded(262_144)), []);
    let message = "the file has 262145 bytes, the limit is 262144";
    assert_eq!(issues(&padded(262_145)), [(1, message.to_owned())]);

    assert_eq!(issues(&rules(300, "a")), []);
    let message = "the file has more than 300 rules and allowlists";
    assert_eq!(issues(&rules(302, "a")), [(902, message.to_owned())]);
    let allowlists = "[[rules.allowlists]]\nstopwords = ['a']\n".repeat(300);
    assert_eq!(issues(&(rules(1, "a") + &allowlists)), [(603, message.to_owned())]);

    assert_eq!(issues(&rules(200, "[a-z]{100}")), []);
    let message = "the regular expressions of the file are too large together, \
                   the limit is 20000 parts";
    assert_eq!(issues(&rules(202, "[a-z]{100}")), [(604, message.to_owned())]);

    let words = |count: usize| (0..count).map(|i| format!("'w{i}',")).collect::<String>();
    let with_words = |keywords: &str, stopwords: &str| {
        rules(1, "a")
            + &format!("keywords = [{keywords}]\n[[rules.allowlists]]\nstopwords = [{stopwords}]")
    };
    let message = "the file has more than 5000 keywords and stopwords";
    assert_eq!(issues(&with_words(&words(3_000), &words(2_000))), []);
    assert_eq!(issues(&with_words(&words(3_000), &words(2_001))), [(5, message.to_owned())]);
    assert_eq!(issues(&with_words(&words(5_001), &words(5_001))), [(7, message.to_owned())]);
    let repeated = "'a','A',".repeat(15_000);
    assert_eq!(issues(&with_words(&repeated, &repeated)), []);

    assert_eq!(issues(&"a = 1\n".repeat(1_000)).len(), 100);
    assert_eq!(issues(&rules(200, "a*")).len(), 100);
}
