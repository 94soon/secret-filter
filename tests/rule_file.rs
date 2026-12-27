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
fn an_error_lists_the_lines() {
    let error =
        Filter::from_rule_file("version = 1\n[[rules]]\nid = 'a'\n\nname = 'b'").unwrap_err();
    let shown = error.to_string();
    assert!(
        shown.starts_with("invalid rule file: line 2: the rule has no `regex`; line 5: "),
        "{shown}"
    );
}
