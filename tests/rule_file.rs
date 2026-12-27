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
fn thousands_of_rules_find_their_values() {
    let rule = |i: usize| {
        format!(
            "[[rules]]\nid = 'r{i}'\nregex = '\\bkey{i}_[0-9a-z]{{24}}\\b'\nkeywords = ['key{i}_']\n"
        )
    };
    let file = "version = 1\n".to_owned() + &(0..9_000).map(rule).collect::<String>();
    let filter = Filter::from_rule_file(&file).unwrap();
    // More rules than stay prepared, twice, so that some are prepared again.
    let value = "x".repeat(24);
    let text: String = (0..9_000).step_by(4).map(|i| format!("key{i}_{value}\n")).collect();
    for _ in 0..2 {
        let found = filter.find(&text, &FindOptions::default()).unwrap();
        let rules: Vec<_> = found.iter().map(|item| item.rule.to_string()).collect();
        let expected: Vec<_> = (0..9_000).step_by(4).map(|i| format!("r{i}")).collect();
        assert_eq!(rules, expected);
    }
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
    assert_eq!(issues(&padded(1_048_576)), []);
    let message = "the file has 1048577 bytes, the limit is 1048576";
    assert_eq!(issues(&padded(1_048_577)), [(1, message.to_owned())]);

    assert_eq!(issues(&rules(800, "[a-z]{500}")), []);
    let message = "the regular expressions of the file are too large together, \
                   the limit is 400000 parts";
    assert_eq!(issues(&rules(802, "[a-z]{500}")), [(2_404, message.to_owned())]);

    assert_eq!(issues(&"a = 1\n".repeat(1_000)).len(), 100);
    assert_eq!(issues(&rules(200, "a*")).len(), 100);
}
