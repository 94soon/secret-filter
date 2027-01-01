use std::time::Duration;

use secret_filter::{Class, Filter, FindError, FindOptions, Found, MAX_INPUT_BYTES, Origin};
use secret_filter_fake::{fake, seed};

/// The address of a server with a password in it.
fn url() -> String {
    fake("url-login", seed()).text
}

fn find(text: &str, options: &FindOptions) -> Vec<Found> {
    Filter::builtin().find(text, options).unwrap()
}

fn with_rule(toml: &str) -> Filter {
    Filter::with_config(toml).unwrap()
}

#[test]
fn an_unfinished_check_is_an_error() {
    let filter = Filter::builtin();
    let error = |text: &[u8], options| filter.find(text, &options).unwrap_err();
    let default = FindOptions::default();
    assert_eq!(
        error(b"", FindOptions { time_limit: Duration::ZERO, ..default }),
        FindError::TimeLimit
    );
    assert_eq!(
        error(b"", FindOptions { literals: &["a", ""], ..default }),
        FindError::EmptyLiteral
    );
    assert_eq!(error(&vec![b'a'; MAX_INPUT_BYTES + 1], default), FindError::InputTooLarge);
    assert_eq!(
        error(&[b'a'; 200_000], FindOptions { literals: &["a"], ..default }),
        FindError::TooManyFindings
    );
}

#[test]
fn a_rule_that_does_not_fit_in_memory_is_an_error() {
    let filter = with_rule(&format!(
        "[[rules]]\nid = 'huge'\nregex = '{}'\nkeywords = ['huge']",
        r"\pL{1000}".repeat(20)
    ));
    let options = FindOptions::default();
    // A match has at least 20,000 letters, so nothing is compiled for a short text.
    assert_eq!(filter.find("huge", &options), Ok(vec![]));
    let long = "huge".repeat(5_000);
    assert_eq!(filter.find(&long, &options), Err(FindError::RuleTooLarge("huge".into())));
    assert_eq!(filter.find("small", &options), Ok(vec![]));
}

#[test]
fn a_repetition_has_the_limit_of_go() {
    let read = |regex: &str| {
        let rule = format!("[[rules]]\nid = 'a'\nregex = '''{regex}'''");
        let list = format!("[[allowlists]]\nregexes = ['''{regex}''']");
        let results = [rule, list].map(|config| Filter::with_config(&config).map(|_| ()));
        assert_eq!(results[0].is_ok(), results[1].is_ok(), "{regex}");
        results.into_iter().next().unwrap().map_err(|e| e.to_string())
    };
    for regex in
        ["a{1000}", "a{1000}b{1000}", "(a{10}){100}", "(a{2,}){500}", "(a+){1000}", "(a{1000})*"]
    {
        assert_eq!(read(regex), Ok(()), "{regex}");
    }
    for regex in ["a{1001}", "a{0,1001}", "a{1001,}", "(a{10}b){101}", "(a{2,}|b){501}"] {
        let message = read(regex).unwrap_err();
        assert!(
            message.ends_with("a repetition is larger than 1000, the limit of Go"),
            "{message}"
        );
    }
}

#[test]
fn literals_are_found_everywhere() {
    // The second word is "lovely people of earth" in hexadecimal digits.
    let text = "people 6C6F76656C792070656F706C65206F66206561727468 # gitleaks:allow";
    let options =
        FindOptions { literals: &["people"], honor_allow_comments: true, ..Default::default() };
    let found = find(text, &options);
    let places: Vec<_> = found.iter().map(|f| (&*f.rule, f.class, f.start, f.end)).collect();
    assert_eq!(places, [("literal", Class::Key, 0, 6), ("literal", Class::Key, 7, 51)]);
}

#[test]
fn allow_comments_count_only_on_request() {
    let text = format!("{0} # gitleaks:allow\n{0}", url());
    let lines = |honor_allow_comments| -> Vec<usize> {
        let options = FindOptions { honor_allow_comments, ..Default::default() };
        find(&text, &options).iter().map(|f| f.line).collect()
    };
    assert_eq!(lines(false), [1, 2]);
    assert_eq!(lines(true), [2]);
}

#[test]
fn a_rule_about_the_path_finds_an_empty_range() {
    let options = FindOptions { path: Some("keys/server.p12"), ..Default::default() };
    let found = find("", &options);
    assert_eq!(found.len(), 1);
    assert_eq!((&*found[0].rule, found[0].start, found[0].end), ("pkcs12-file", 0, 0));
    assert_eq!(Filter::builtin().mask("", &found, |_| "x"), "");
}

#[test]
fn a_configuration_changes_and_removes_built_in_rules() {
    let filter = with_rule("[extend]\ndisabledRules = ['url-login']");
    assert_eq!(filter.find(url(), &FindOptions::default()), Ok(vec![]));

    let filter = with_rule("[[rules]]\nid = 'url-login'\nclass = 'guess'");
    assert_eq!(filter.find(url(), &FindOptions::default()).unwrap()[0].class, Class::Guess);
}

#[test]
fn a_value_is_the_whole_match_until_a_configuration_changes_the_pattern() {
    let token = fake("jwt-base64", seed());
    let text = format!(r#"{{"code":"use(\"{}\")"}}"#, token.value());
    let mask = |filter: Filter| {
        let mut found = filter.find(&text, &FindOptions::default()).unwrap();
        found.retain(|item| item.rule == "jwt-base64");
        filter.mask(&text, &found, |_| "***")
    };
    assert_eq!(mask(Filter::builtin()), r#"{"code":"use(\"***\")"}"#);
    let described = with_rule("[[rules]]\nid = 'jwt-base64'\ndescription = 'A token'");
    assert_eq!(mask(described), r#"{"code":"use(\"***\")"}"#);
    let (_, rule) = include_str!("../rules/gitleaks.toml").split_once("\"jwt-base64\"").unwrap();
    let regex = rule.lines().find(|line| line.starts_with("regex = ")).unwrap();
    let repeated = with_rule(&format!("[[rules]]\nid = 'jwt-base64'\n{regex}"));
    assert_eq!(mask(repeated), r#"{"code":"use(\"***\")"}"#);
    let grouped = with_rule("[[rules]]\nid = 'jwt-base64'\nsecretGroup = 1");
    assert_ne!(mask(grouped), r#"{"code":"use(\"***\")"}"#);
    let changed =
        with_rule("[[rules]]\nid = 'jwt-base64'\nregex = '(ZXlK[0-9A-Za-z]{20})[0-9A-Za-z]+'");
    assert_eq!(mask(changed), text.replacen(&token.value()[..24], "***", 1));
}

#[test]
fn json_in_json_in_json_stays_json_after_masking() {
    let token = fake("jwt-base64", seed());
    let text = r#"{"a":"{\"b\":\"{\\\"c\\\":\\\"***\\\"}\"}"}"#;
    let wrapped = text.replace("***", token.value());
    let found = find(&wrapped, &FindOptions::default());
    assert_eq!(Filter::builtin().mask(&wrapped, &found, |_| "***"), text);
}

#[test]
fn json_stays_json_when_a_backslash_follows_the_value() {
    let token = fake("jwt-base64", seed());
    let text = r#"{"a":"***\\"}"#;
    let ending = text.replace("***", token.value());
    let found = find(&ending, &FindOptions::default());
    assert_eq!(Filter::builtin().mask(&ending, &found, |_| "***"), text);
}

#[test]
fn a_configuration_reports_the_commits_it_excludes() {
    let filter = with_rule("[[allowlists]]\ncommits = ['ABCDEF0']");
    let commit = filter.allowed_commits().last().unwrap();
    assert_eq!((commit.rule.as_deref(), &*commit.commit), (None, "abcdef0"));
}

#[test]
fn a_finding_says_where_its_rule_comes_from() {
    let origins = |filter: Filter| -> Vec<Origin> {
        let text = format!("{} ticket-1234 people", url());
        let options =
            FindOptions { path: Some("server.p12"), literals: &["people"], ..Default::default() };
        filter.find(text, &options).unwrap().iter().map(|item| item.origin).collect()
    };
    use Origin::{Config, Gitleaks, Literal, SecretFilter};
    // The rule about the path, the login, the ticket and the literal.
    assert_eq!(origins(Filter::builtin()), [Gitleaks, SecretFilter, Literal]);
    let ticket = "[[rules]]\nid = 'ticket'\nregex = 'ticket-[0-9]{4}'\n";
    assert_eq!(origins(with_rule(ticket)), [Gitleaks, SecretFilter, Config, Literal]);
    let changed = "[[rules]]\nid = 'url-login'\nclass = 'guess'\n[[rules]]\nid = 'pkcs12-file'";
    assert_eq!(origins(with_rule(changed)), [Config, Config, Literal]);
    let targeted = "[[allowlists]]\ntargetRules = ['url-login']\nstopwords = ['swordfish']";
    assert_eq!(origins(with_rule(targeted)), [Gitleaks, SecretFilter, Literal]);
    let default = format!("[extend]\nuseDefault = true\n{ticket}");
    let layers = Filter::with_configs(&[&default, "[[rules]]\nid = 'url-login'"]).unwrap();
    assert_eq!(origins(layers), [Gitleaks, Config, Config, Literal]);
}

#[test]
fn a_finding_says_whose_key_it_is() {
    let vendor = |name: &str, rule: &str| {
        let made = fake(name, seed());
        let options = FindOptions { path: made.path.as_deref(), ..Default::default() };
        let found = find(&made.text, &options);
        found.into_iter().find(|item| item.rule == rule).unwrap().vendor
    };
    // By the rule. The value has no prefix.
    let password = vendor("hashicorp-tf-password", "hashicorp-tf-password");
    assert_eq!(password.as_deref(), Some("HashiCorp"));
    // By the prefix of the value, since the rule finds the keys of many vendors.
    assert_eq!(vendor("short-openai-key", "vendor-token").as_deref(), Some("OpenAI"));
    assert_eq!(vendor("private-key", "private-key"), None);
}

#[test]
fn a_prefix_names_the_vendor_of_a_key_or_a_literal_only() {
    let key = fake("github-pat", seed());
    let text = format!("password: {}", key.value());
    let options = FindOptions { literals: &[key.value()], ..Default::default() };
    let found = find(&text, &options);
    let vendor = |rule: &str| found.iter().find(|item| item.rule == rule).unwrap().vendor.clone();
    assert_eq!(vendor("assigned-line"), None);
    assert_eq!(vendor("literal").as_deref(), Some("GitHub"));
}

#[test]
fn a_key_of_a_vendor_is_found_when_it_is_short_and_behind_an_underscore() {
    let random = fake("long-token", seed());
    let random = random.value();
    let access = fake("aws-access-token", seed());
    let access = &access.value()[4..];
    let mut keys = Vec::new();
    for (prefixes, len) in [
        (&["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "sk-"][..], 16),
        (&["github_pat_"], 20),
        (&["xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "xapp-"], 10),
        (&["rk_live_", "rk_test_", "sk_live_", "sk_test_"], 10),
    ] {
        for prefix in prefixes {
            keys.push(("vendor-prefix", format!("{prefix}{}", &random[..len])));
        }
    }
    for prefix in ["A3TX", "AKIA", "ASIA", "ABIA", "ACCA"] {
        keys.push(("vendor-length", format!("{prefix}{access}")));
    }
    for name in ["gcp-api-key", "npm-access-token"] {
        keys.push(("vendor-length", fake(name, seed()).value().to_owned()));
    }
    let nearby = FindOptions { nearby: true, ..Default::default() };
    for (rule, key) in keys {
        let place = |text: &str| {
            let found = find(text, &nearby);
            let item = found.iter().find(|item| item.rule == rule)?;
            Some((item.class, item.start, item.end))
        };
        for before in ["", "E_", "값"] {
            let expected = Some((Class::Key, before.len(), before.len() + key.len()));
            assert_eq!(place(&format!("{before}{key} ")), expected, "{before}{}", &key[..5]);
        }
        assert_eq!(place(&format!("a{key}")), None, "{}", &key[..5]);
        if rule == "vendor-length" {
            assert_eq!(place(&format!("{key}0")), None, "{}", &key[..5]);
        }
    }
    // Nothing but `x` behind the prefix is a placeholder.
    let is_found = |text: &str| find(text, &nearby).iter().any(|item| item.rule == "vendor-prefix");
    for x in ["x", "X"] {
        let placeholder = format!("xoxb-{}", x.repeat(10));
        assert!(!is_found(&placeholder) && is_found(&format!("{placeholder}{}", &random[..3])));
        for prefix in ["xoxb-", "sk-", "ghp_", "github_pat_"] {
            for mark in ["-", "_"] {
                let key = format!("{prefix}{}{mark}{}", &random[..20], x.repeat(12));
                assert!(!find(&key, &nearby).is_empty(), "{prefix}{mark}");
            }
        }
    }
    // The name of a bot has the same shape, so only `nearby` takes it.
    let name = "xoxb-my-bot-token";
    assert!(is_found(name) && find(name, &FindOptions::default()).is_empty());
}

#[test]
fn a_configuration_whose_copies_need_too_much_memory_is_refused() {
    let rule = |id: &str| format!("[[rules]]\nid = '{id}'\nregex = 'a'\n");
    let targets = |count: usize| {
        let long = "s".repeat(300_000);
        let targets = "'a',".repeat(count);
        format!("{}[[allowlists]]\ntargetRules = [{targets}]\nstopwords = ['{long}']", rule("a"))
    };
    let commits = |count: usize| {
        let commits = "'c',".repeat(count);
        format!("{}[[rules.allowlists]]\ncommits = [{commits}]", rule(&"i".repeat(300_000)))
    };
    for (toml, message) in [
        (targets(1_000), "too large for the number of target rules"),
        (commits(1_000), "too long for the number of commits"),
    ] {
        for result in [Filter::with_config(&toml), Filter::with_configs(&[&toml])] {
            let error = result.unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }
    assert!(Filter::with_config(&targets(100)).is_ok());
    assert_eq!(Filter::with_config(&commits(100)).unwrap().allowed_commits().len(), 100);
}

// `tools/layers.toml` compares more of this with gitleaks.
#[test]
fn configurations_are_laid_over_each_other() {
    let ticket = "[[rules]]\nid = 'ticket'\nregex = 'ticket-[0-9]{4}'\n";
    let over = "[extend]\npath = 'base.toml'\n";
    let found = |tomls: &[&str]| -> Vec<String> {
        let filter = Filter::with_configs(tomls).unwrap();
        let text = format!("ticket-1234 {}", url());
        let found = filter.find(text, &FindOptions::default()).unwrap();
        found.iter().map(|item| item.rule.to_string()).collect()
    };
    let default = format!("[extend]\nuseDefault = true\n{ticket}");
    assert_eq!(found(&[]), ["url-login"]);
    assert_eq!(found(&[ticket]), ["ticket"]);
    assert_eq!(found(&[&default]), ["ticket", "url-login"]);
    assert_eq!(found(&[&default, over]), ["ticket", "url-login"]);
    assert_eq!(found(&[&default, over, over]), ["ticket"]);
    let disabled = "[extend]\npath = 'base.toml'\ndisabledRules = ['ticket', 'url-login']";
    assert!(found(&[&default, disabled]).is_empty());

    let error = |tomls: &[&str]| Filter::with_configs(tomls).unwrap_err().to_string();
    assert!(error(&[ticket, over, over, over]).contains("at most 3"));
    assert!(error(&[ticket, "[[rules]"]).contains("text 2: line 1"));
}

#[test]
fn an_allowlist_excludes_a_path_only_without_other_conditions() {
    let excludes = |list: &str| {
        let filter = with_rule(&format!("[[allowlists]]\npaths = ['^docs$']\n{list}"));
        filter.excludes_path("docs").unwrap()
    };
    assert!(excludes(""));
    assert!(excludes("stopwords = ['sample']"));
    assert!(excludes("condition = 'AND'"));
    for other in ["stopwords = ['sample']", "regexes = ['sample']", "commits = ['abcdef0']"] {
        assert!(!excludes(&format!("condition = 'AND'\n{other}")), "{other}");
    }

    let filter = with_rule("[[allowlists]]\npaths = ['']\n[[allowlists]]\npaths = ['^$']");
    assert!(!filter.excludes_path("").unwrap());
    let filter = with_rule(&format!("[[allowlists]]\npaths = ['{}']", r"\pL{1000}".repeat(20)));
    assert_eq!(filter.excludes_path("a"), Err(FindError::RuleTooLarge("allowlists".into())));
}

#[test]
fn a_password_in_an_address_has_a_limited_length() {
    let text = "https://localhost:8080,".to_owned() + &"me@example.com,".repeat(70_000);
    let found = find(&text, &FindOptions::default());
    assert!(found.iter().all(|item| item.end - item.start < 300), "{found:?}");
}

#[test]
fn an_unquoted_value_is_found_with_a_sign_at_any_place() {
    for i in 0..200 {
        let password = fake("strong-password", seed() + i);
        // The first half has a `&` in the place of its sign.
        let letters = password.value().replace(['@', '$'], "");
        let at = i as usize % letters.len();
        let sign = if i < 100 { '&' } else { '!' };
        let value = format!("{}{sign}{}", &letters[..at], &letters[at..]);
        for (before, after) in [
            ("DB_PASSWORD=", " # staging"),
            ("/items?access_token=", "&page=2"),
            ("SECRET_KEY=[", "\n"),
            ("  passphrase: ", ",\n"),
            ("login failed, password: ", ", user: app"),
        ] {
            let text = format!("{before}{value}{after}");
            let found = find(&text, &FindOptions::default());
            let end = before.len() + value.len();
            let whole = |item: &Found| item.start <= before.len() && item.end == end;
            assert!(found.iter().any(whole), "{password:?} in {before:?}: {found:?}");
        }
    }
}

#[test]
fn a_value_is_found_behind_the_last_of_several_names() {
    let word = fake("word", seed());
    for names in [["password", "token"], ["password", "\"token\""], ["log: secret", "api_key"]] {
        for (before, after) in [("", ", retry"), ("'", "'"), ("(", ")"), ("", "\n")] {
            let text = format!("error: {}: {before}{}{after}", names.join(": "), word.value());
            let start = text.find(word.value()).unwrap();
            let end = start + word.value().len();
            let found = find(&text, &FindOptions::default());
            let whole = |item: &Found| (start - 1..=start).contains(&item.start) && end <= item.end;
            assert!(found.iter().any(whole), "{names:?} {before:?}: {found:?}");
        }
    }
}

#[test]
fn an_unquoted_value_ends_before_a_field_a_call_and_an_html_entity() {
    let password = fake("password", seed());
    let before = "DB_PASSWORD=";
    let end = before.len() + password.value().len();
    for after in [
        "&page=2", "&&", "& ", "&name(", "&name[", "&name{", "&amp;x", "&lt;x", "&gt;x", "&quot;x",
        "&apos;x", "&nbsp;x", "&#39;x", "&#x27;x",
    ] {
        let found = find(&format!("{before}{}{after}", password.value()), &FindOptions::default());
        assert!(
            !found.is_empty() && found.iter().all(|item| item.end == end),
            "{after}: {found:?}"
        );
    }
}

#[test]
fn only_values_behind_a_name_go_on_behind_an_ampersand() {
    let password = fake("password", seed());
    let token = fake("bearer-token", seed());
    let ends = |found: Vec<Found>, rule: &str| -> Vec<usize> {
        found.iter().filter(|item| item.rule == rule).map(|item| item.end).collect()
    };

    let text = format!("Bearer {}&abc", token.value());
    let found = find(&text, &FindOptions::default());
    assert_eq!(ends(found, "bearer-token"), [text.len() - "&abc".len()]);

    // The names of a rule of the caller, and what it finds behind them, are its own matter.
    let filter =
        with_rule("[[rules]]\nid = 'company'\nclass = 'assigned'\nregex = 'badge:? ([a-z0-9]+:?)'");
    for (text, end) in [
        (format!("badge {}&abc", password.value()), "badge ".len() + password.value().len()),
        (format!("badge badge: {}", password.value()), "badge badge:".len()),
    ] {
        let found = filter.find(&text, &FindOptions::default()).unwrap();
        assert_eq!(ends(found, "company"), [end], "{password:?}");
    }
}

#[test]
fn a_word_with_an_ampersand_hides_no_other_value() {
    let password = fake("password", seed());
    let passphrase = fake("passphrase", seed());
    // P and T stand for names, V for the value, W for one of several words.
    for form in [
        "P=&T = V",
        "P=&T =V",
        "P = &T = V",
        "P=&T := V",
        "P=&T\"=V",
        "user=app&P=&T = \"V\"",
        "P=%26T = V",
        "P: &T : V",
        "P=(V) a&1",
        "P=<V>a&1",
        "P=(T = V) a&1",
        // The quotes close before the word.
        "P=\"${NAME}\" a&2T = V",
        "P=\"<name>\" a&1T = V",
        // The first match has nothing to decode, only what follows it.
        "P=&T = %22W%22",
        // Several names in a row, the last one glued to another word.
        "P: T: app:T: V",
        "P: T: app:T:\"V\"",
        "P: \"T\": app:T:\"V\"",
        "\"P\":\"T\":app:T:\"V\"",
    ] {
        let form = form.replace('P', "password").replace('T', "token");
        let made = if form.contains('W') { &passphrase } else { &password };
        let start = form.find(['V', 'W']).unwrap();
        let end = start + made.value().len();
        let found = find(&form.replace(['V', 'W'], made.value()), &FindOptions::default());
        let whole = |item: &Found| item.start <= start && end <= item.end;
        assert!(found.iter().any(whole), "{made:?} in {form:?}: {found:?}");
    }
}

#[test]
fn a_reference_in_an_address_is_no_password() {
    let url = fake("url-login", seed());
    let find_with = |password: &str| -> Vec<String> {
        let text = url.text.replace(url.value(), password);
        find(&text, &FindOptions::default()).iter().map(|f| text[f.start..f.end].into()).collect()
    };
    for reference in ["${DB:-}", "${DB:?missing}", "${encode(db.value)}", "${PART_A}${PART_B}"] {
        assert_eq!(find_with(reference), Vec::<String>::new(), "{reference}");
    }
    let with_default = format!("${{DB:-{}}}", url.value());
    assert_eq!(find_with(&with_default), [with_default]);
}

#[test]
fn a_digest_and_a_reference_id_are_not_found() {
    let filter = Filter::builtin();
    for seed in (seed()..).take(200) {
        let [digest, id] = ["digest", "generic-joined-reference-id"].map(|name| fake(name, seed));
        for text in [
            format!("docker://alpine:3.22@{}", digest.value()),
            format!("`credentialsId: '{}'`,", id.value()),
        ] {
            assert_eq!(filter.find(&text, &FindOptions::default()), Ok(vec![]), "seed {seed}");
        }
    }
}

#[test]
fn an_id_and_a_cursor_are_found_only_under_the_name_of_a_secret() {
    let [commit, id, cursor] =
        ["hex-key", "uuid", "long-token"].map(|name| fake(name, seed()).value().to_owned());
    for (before, value, after, is_found) in [
        ("git push --force-with-lease=feat/token-fix:", &*commit, "", false),
        ("git push --force-with-lease=refs/heads/token-fix:", &commit, " origin", false),
        ("git push https://api/?token=", &commit, " origin", true),
        ("the token fix commit: ", &commit, "", false),
        ("the token: ", &commit, "", true),
        ("API request id: ", &id, "", false),
        ("API request key: ", &id, "", true),
        ("Idempotency-Key: ", &id, "", false),
        ("  \"key\": \"", &id, "\",", false),
        ("  \"api_key\": \"", &id, "\",", true),
        ("docker logs api --filter name=", &cursor, "", false),
        ("docker ps --filter name=api-key-", &commit[..12], "", false),
        ("docker run --env api-key=", &commit[..12], "", true),
        ("{\"nextPageToken\": \"", &cursor, "\"}", false),
        ("{\"pageAccessToken\": \"", &cursor, "\"}", true),
        ("  page_token: ", &cursor, "", false),
        ("PAGE_TOKEN=", &cursor, "", true),
    ] {
        let found = find(&format!("{before}{value}{after}"), &FindOptions::default());
        assert_eq!(!found.is_empty(), is_found, "{before}");
    }
}

#[test]
fn the_line_of_a_finding_is_no_secret() {
    let number = fake("four-digits", seed()).value().to_owned();
    let long = number.repeat(2);
    let six = &long[..6];
    for (before, value, after, is_found) in [
        ("src/app.py:generic-api-key:", &*number, "", false),
        ("src/app.py:generic-api-key:", six, "\r\nsrc/main.py", false),
        ("Fingerprint: 1f2e3d:docs/set up.md:vendor-token:", &number, " \n", false),
        ("src/app.py:generic-api-key:", &long, "", true),
        ("src/app.py:generic-api-key:", &number, "x", true),
        ("src/app.py:generic-api-key:", &number, " and more", true),
        ("src/app.py:deploy-token:", &number, "", true),
        ("src/app.py:my-generic-api-key:", &number, "", true),
        ("generic-api-key:", &number, "", true),
        (": generic-api-key:", &number, "", true),
        ("src/app.py:generic-api-key: ", &number, "", true),
    ] {
        for nearby in [false, true] {
            let options = FindOptions { nearby, ..Default::default() };
            let found = find(&format!("{before}{value}{after}"), &options);
            assert_eq!(!found.is_empty(), is_found, "{before}{after}, nearby: {nearby}");
        }
    }
    let text = format!("{} src/app.py:generic-api-key:{number}", url());
    assert_eq!(find(&text, &FindOptions::default()).len(), 1);
}

#[test]
fn the_first_piece_of_a_private_key_is_found_to_its_end() {
    let made = fake("private-key", seed());
    let lines: Vec<&str> = made.value().lines().collect();
    let (start, body) = (lines[0], &lines[1..lines.len() - 1]);
    let mut wrong = Vec::new();
    for line_break in ["\n", "\r\n", "\n  ", "\\n", "\\r\\n", "\\\\n"] {
        let whole = body.join(line_break);
        let in_second_line = body[0].len() + line_break.len() + 20;
        for piece in [&whole, &whole[..in_second_line], &whole[..body[0].len()], &whole[..40]] {
            for (before, after) in [
                ("", ""),
                ("PRIVATE_KEY=\"", "\""),
                ("{\"key\": \"", "\", \"id\": 1}"),
                ("{\\\"key\\\": \\\"", "\\\"}"),
                ("log: ", "..."),
                ("log: ", "\\"),
                ("log: ", " - the rest is cut"),
            ] {
                let head = format!("{before}{start}{line_break}");
                let text = format!("{head}{piece}{after}");
                let place = head.len()..head.len() + piece.len();
                let found = find(&text, &FindOptions::default());
                if !found.iter().any(|item| item.start <= place.start && item.end >= place.end) {
                    wrong.push(format!("{line_break:?} {} {before}_{after}", piece.len()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "seed {}: {wrong:#?}", seed());
    for text in [
        format!("printf '{start}\\n%s\\n' \"$body\""),
        format!("{start}\\n...\\n"),
        format!("{start}\nThis is the first line of the file, and the rest is not shown.\n"),
        format!("{start}\\ntests/fixtures/keys/server\\n"),
        format!("{start}\nYourPrivateKeyContentGoesHere\n"),
        // Documentation shortens a key.
        format!("{start}\n{}…\n", &body[0][..24]),
        format!("{start}\\n{}...\\n", &body[0][..24]),
        format!(
            "if !text.starts_with(\"{start}\") {{ panic!(\"wrong format\\n\\tin the file\") }}"
        ),
    ] {
        assert_eq!(find(&text, &FindOptions::default()), vec![], "{text}");
    }
}

#[test]
fn a_value_keeps_the_origins_of_all_its_rules() {
    let builtin = Filter::builtin();
    let acme = with_rule("[[rules]]\nid = 'acme-generic-token'\nregex = 'acme: (\\S+)'");
    for (nearby, seed) in [false, true].into_iter().cycle().zip(seed()..).take(200) {
        for made in ["short-json-web-token", "short-openai-key"].map(|name| fake(name, seed)) {
            let value = made.value();
            for (filter, before, origin) in
                [(&builtin, "api_key = ", Origin::Gitleaks), (&acme, "acme: ", Origin::Config)]
            {
                let text = format!("{before}{value}");
                let options = FindOptions { nearby, ..Default::default() };
                let found = filter.find(&text, &options).unwrap();
                for origin in [origin, Origin::SecretFilter] {
                    let whole = |item: &Found| {
                        (item.origin, item.start, item.end) == (origin, before.len(), text.len())
                    };
                    assert!(found.iter().any(whole), "{made:?},{before}{origin:?}: {found:?}");
                }
            }
        }
    }
}

#[test]
fn a_rule_file_does_not_change_what_the_built_in_rules_find() {
    let builtin = Filter::builtin();
    let options = FindOptions::default();
    let made = fake("url-login", seed());
    let text = &made.text;
    let before = builtin.find(text, &options).unwrap();
    assert_eq!(before[0].rule, "url-login");
    let company = |rule: &str| {
        Filter::from_rule_file(&format!("version = 1\n[[rules]]\nid = 'url-login'\n{rule}"))
            .unwrap()
            .find(text, &options)
    };
    let mask = |more: Vec<Found>| {
        let found = [before.clone(), more].concat();
        builtin.mask(text, &found, |item| format!("<{:?}>", item.class))
    };

    let same_place = company("class = 'personal'\nregex = 'y:([0-9A-Za-z]+)'").unwrap();
    assert_eq!((same_place[0].start, same_place[0].end), (before[0].start, before[0].end));
    assert_eq!(mask(same_place), text.replace(made.value(), "<Key>"));
    let whole_text = company("regex = '.+'\nclass = 'personal'").unwrap();
    assert_eq!(mask(whole_text), "<Key>");

    // The caller has the findings of the built-in rules when the other call fails.
    let too_many = Filter::from_rule_file("version = 1\n[[rules]]\nid = 'a'\nregex = '.'").unwrap();
    assert_eq!(too_many.find("a".repeat(200_000), &options), Err(FindError::TooManyFindings));
}

#[test]
fn only_mail_addresses_are_left_behind_a_port() {
    let filter = Filter::builtin();
    let find = |text: &str| filter.find(text, &FindOptions::default()).unwrap();
    for seed in (seed()..).take(50) {
        let made = [seed, seed + 1].map(|seed| fake("token", seed));
        let [one, two] = [made[0].value(), made[1].value()];
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            for sign in ['?', '&'] {
                let address = format!("redis://{host}:6379{sign}");
                for name in ["mail", "email", "to", "cc", "from", "user"] {
                    for text in [
                        format!("{address}{name}={one}@example.com"),
                        format!("{address}{name}={one}@example.com,{two}@example.com"),
                        format!("{address}{name}={one}@example.com&cc={two}@example.com"),
                    ] {
                        assert_eq!(find(&text), [], "seed {seed},{host}{sign}{name}");
                    }
                }
                for name in ["password", "pass", "pwd", "auth", "sig", "code"] {
                    for (text, end) in [
                        (format!("{address}{name}={one}@{two}"), one),
                        (format!("{address}{name}={one}@{two}@example.com"), two),
                        (format!("{address}{name}={one}&email={two}@example.com"), one),
                        (format!("{address}email=me@example.com&{name}={one}@{two}@a"), two),
                        (format!("{address}email=me%26{name}%3D{one}%2F{two}@example.com"), two),
                        (format!("{address}to=a@b.com,me%26{name}%3D{one}%2F{two}@b.com"), two),
                    ] {
                        let start = text.find(one).unwrap();
                        let end = text.find(end).unwrap() + end.len();
                        let found = find(&text);
                        assert!(
                            found.iter().any(|f| f.start <= start && f.end >= end),
                            "seed {seed}, {host}{sign}{name}: {found:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn a_configuration_error_does_not_quote_a_pattern() {
    let message = |toml| Filter::with_config(toml).unwrap_err().to_string();
    for toml in [
        "[[allowlists]]\nregexes = 'ticket-[0-9]{4}'",
        "[[rules]]\nid = 'a'\nregex = ['ticket-[0-9]{4}']",
        "[[rules]]\nid = 'a'\nclass = 'ticket-[0-9]{4}'",
        "[[rules]]\nregex = 'ticket-[0-9]{4}",
        "[[rules]]\nid = 'a'\nregex = 'ticket-[0-9]{4}('",
    ] {
        assert!(!message(toml).contains("ticket"), "{}", message(toml));
    }
    assert!(message("[[rules]]\nid = 'a'\nregexp = 'b'").contains("unknown field `regexp`"));
    assert!(message("\n[[rules]").contains("line 2"));
}

#[test]
fn a_keyword_can_have_letters_beyond_ascii() {
    let filter = with_rule(
        "[[rules]]\nid = 'ticket'\nregex = '(?i)ключ-[0-9]{4}'\nkeywords = ['Ключ-', 'ticket-']",
    );
    for text in ["ключ-1234", "Ключ-1234", "КЛЮЧ-1234"] {
        assert_eq!(filter.find(text, &FindOptions::default()).unwrap().len(), 1, "{text}");
    }
}

#[test]
fn options_do_not_show_the_literals() {
    let literals = ["first literal", "second literal"];
    let shown = format!("{:?}", FindOptions { literals: &literals, ..Default::default() });
    assert!(shown.contains("literals: 2 values"), "{shown}");
    assert!(literals.iter().all(|literal| !shown.contains(literal)), "{shown}");
}

#[test]
fn a_rule_can_need_another_one_nearby() {
    let filter = with_rule(
        r"
        [[rules]]
        id = 'pair'
        regex = 'left-[0-9]+'
        keywords = ['left-']
        [[rules.required]]
        id = 'right'
        withinLines = 1

        [[rules]]
        id = 'right'
        regex = 'right-[0-9]+'
        keywords = ['right-']
        skipReport = true
        ",
    );
    let count = |text| filter.find(text, &FindOptions::default()).unwrap().len();
    assert_eq!(count("left-1\nright-1"), 1);
    assert_eq!(count("left-1\n\nright-1"), 0);
}

#[test]
fn a_finding_does_not_split_a_character() {
    let places = |regex: &str, text: &[u8]| -> Vec<_> {
        let filter = with_rule(&format!("[[rules]]\nid = 'x'\nregex = '''{regex}'''"));
        let found = filter.find(text, &FindOptions::default()).unwrap();
        found.iter().filter(|item| *item.rule == *"x").map(|item| (item.start, item.end)).collect()
    };
    // The places that gitleaks 8.30.1 has for the empty matches.
    assert_eq!(places("a*", "é".as_bytes()), [(0, 0), (2, 2)]);
    assert_eq!(places("()", "éa한😀".as_bytes()), [(0, 0), (2, 2), (3, 3), (6, 6), (10, 10)]);
    assert_eq!(places("(?-u:.)", "é한-".as_bytes()), [(0, 2), (2, 5), (5, 6)]);
    assert_eq!(places(r"(?-u:\x9c)", "한".as_bytes()), [(0, 3)]);
    assert_eq!(places(r"b(?-u:(.))", "b한".as_bytes()), [(1, 4)]);
    // Bytes that are not UTF-8 are no characters.
    assert_eq!(places("()", b"\xed\x95a\x80"), [(0, 0), (1, 1), (2, 2), (3, 3), (4, 4)]);
}

#[test]
fn mask_refuses_places_that_do_not_fit_without_quoting_the_text() {
    let filter = Filter::builtin();
    let found = find(&url(), &FindOptions::default());
    // The first text is too short, the other one has no character that starts there.
    for text in ["short", &format!("a{}", "값".repeat(30))] {
        let panic = std::panic::catch_unwind(|| filter.mask(text, &found, |_| "")).unwrap_err();
        let message = panic.downcast_ref::<&str>().copied();
        assert_eq!(message, Some("a finding does not fit the text"));
    }
}

#[test]
fn mask_merges_what_overlaps() {
    let found = |class, start, end| Found {
        rule: format!("{start}").into(),
        name: "".into(),
        class,
        origin: Origin::SecretFilter,
        vendor: None,
        start,
        end,
        line: 1,
        literals: vec![],
    };
    let items = [
        found(Class::Guess, 0, 4),
        found(Class::Key, 2, 6),
        found(Class::Assigned, 5, 8),
        found(Class::Guess, 8, 9),
    ];
    let masked = Filter::builtin().mask("0123456789", &items, |item| {
        format!("<{} {:?} {}..{}>", item.rule, item.class, item.start, item.end)
    });
    assert_eq!(masked, "<2 Key 0..8><8 Guess 8..9>9");
}

#[test]
fn a_value_is_found_with_all_its_pieces_in_any_language() {
    let password = fake("password", seed()).value().to_owned();
    for first in ["입력하세요", "여기에입력", "ここに入力", "変更してください"]
    {
        for text in [
            format!("API_KEY={first}&{password}"),
            format!("api_key: {first}&{password}"),
            format!("API_KEY=\"{password}: {first}\""),
        ] {
            let found = find(&text, &FindOptions::default());
            let start = text.find(&password).unwrap();
            let is_whole = |item: &Found| item.start <= start && start + password.len() <= item.end;
            assert!(found.iter().any(is_whole), "{text}\n{found:#?}");
        }
    }
}

#[test]
fn a_korean_password_is_no_placeholder() {
    // Syllables such as those of a word: 가, 까, 나.
    let syllable = |c: char| char::from_u32('가' as u32 + (c as u32 - 'a' as u32) * 28).unwrap();
    let word: String = fake("word", seed()).value().chars().map(syllable).collect();
    let token = fake("token", seed()).value().to_owned();
    let kana = |c: char| char::from_u32('か' as u32 + (c as u32 - 'a' as u32)).unwrap();
    let other: String = fake("word", seed()).value().chars().map(kana).collect();
    for value in [
        format!("여기에-{word}"),
        format!("{word}하세요"),
        format!("입력하세요{token}"),
        format!("{word}에{word}을채우세요"),
        format!("여기에{word}키"),
        format!("{other}を入力してください"),
        format!("ここに{other}キー"),
    ] {
        let text = format!("DB_PASSWORD={value}");
        let found = find(&text, &FindOptions::default());
        assert!(found.iter().any(|item| item.end == text.len()), "{text}");
    }
}
