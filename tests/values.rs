use secret_filter::{Filter, FindError, FindOptions, Found, is_secret_name, secret_values};
use secret_filter_fake::{fake, seed};

/// Whether the value is kept behind the name of a secret.
fn is_kept(value: &str) -> bool {
    !secret_values([("API_TOKEN", value)]).is_empty()
}

#[test]
fn a_name_decides_with_the_word_at_its_end() {
    // The name, whether it is one of a secret, and whether its value is compared.
    for (name, is_secret, is_compared) in [
        ("GITHUB_TOKEN", true, true),
        ("db_password", true, true),
        ("API_KEY_OLD_2", true, true),
        ("MY_PAT", true, true),
        ("STRIPE_KEY", false, true),
        ("STRIPE_KEY_TEST", false, true),
        ("SMTP_PASS", false, true),
        ("PUBLIC_KEY", false, false),
        ("SSH_PUBLIC_KEY_OLD", false, false),
        ("KEY", false, false),
        ("MONKEY", false, false),
        ("COMPASS", false, false),
        ("PWD", false, false),
        ("TOKEN_FILE", false, false),
        ("TOKEN__OLD", false, false),
        // A number needs no underscore.
        ("DB_PASSWORD2", true, true),
        ("DB_PASSWORD_2", true, true),
        ("API_KEY1", true, true),
        ("GITHUB_TOKEN2_OLD", true, true),
        ("STRIPE_KEY2", false, true),
        ("SMTP_PASS1", false, true),
        ("PUBLIC_KEY2", false, false),
        ("TOKEN2FILE", false, false),
        ("KEY2", false, false),
        // The plural.
        ("AWS_CREDENTIALS", true, true),
        ("DB_CREDENTIALS", true, true),
        ("API_KEYS", true, true),
        ("SECRETS", true, true),
        ("tokens", true, true),
        ("PASSWORDS", true, true),
        ("API_KEYS_PROD", true, true),
        ("DB_PASSWORDS2", true, true),
        ("STRIPE_KEYS", false, true),
        ("PUBLIC_KEYS", false, false),
        ("TOKENS_FILE", false, false),
        ("TOKENSS", false, false),
        ("MONKEYS", false, false),
        ("API-TOKEN", false, false),
        ("api.token", false, false),
        ("app/token", false, false),
        ("", false, false),
    ] {
        assert_eq!(is_secret_name(name), is_secret, "{name}");
        let value = fake("strong-password", seed());
        let values = secret_values([(name, value.value())]);
        assert_eq!(values.len(), usize::from(is_compared), "{name}");
    }
}

/// The patterns in `rules/own.toml` spell the words out.
#[test]
fn the_rules_know_the_words_of_the_names() {
    let value = fake("password", seed());
    for word in "password passwd passphrase dbpass db_pass secret token secretkey secret_key \
                 sessionkey session_key apikey api_key accesskey access_key privatekey \
                 private_key signingkey signing_key encryptionkey encryption_key credential \
                 bearer webhook x_pat x_pwd"
        .split_whitespace()
    {
        for name in [word.to_owned(), format!("{word}_old"), format!("{word}_file")] {
            let text = format!("{name}={}", value.value());
            let found = Filter::builtin().find(text, &FindOptions::default()).unwrap();
            let has_rule = found.iter().any(|item| item.rule == "assigned-value");
            assert_eq!(has_rule, is_secret_name(&name), "{name}");
        }
    }
}

#[test]
fn each_kind_of_ordinary_value_is_left_out_and_its_neighbor_is_not() {
    let word = fake("word", seed());
    let word = word.value();
    let long = fake("long-token", seed());
    let long = long.value();
    let string = |parts: &[&str]| parts.concat();
    for (kind, left_out, kept) in [
        ("short", string(&[&word[..7]]), string(&[&word[..8]])),
        ("short, in other letters", "가나다라마바사".into(), "가나다라마바사아".into()),
        ("two characters", "-=-=-=-=-=".into(), "-=-=+=-=-=".into()),
        ("path", string(&["/", word, "/", long]), string(&["/", long, "="])),
        ("path in the home folder", string(&["~/", word]), string(&["~", word])),
        ("path from here", string(&["./", word]), string(&[".", word])),
        ("path from above", string(&["../", word]), string(&["..", word])),
        (
            "address",
            string(&["https://example.com/", word, "?to=me@example.com"]),
            string(&["https://app:", word, "@example.com/"]),
        ),
        ("reference", string(&["op://vault/", word]), string(&["op:/vault/", word])),
        ("date", "20260131".into(), "20261331".into()),
        ("date with a day", "19991231".into(), "19991232".into()),
        ("date with a year", "20990101".into(), "21000101".into()),
        ("first word of the list", "aardvark".into(), "aardvarc".into()),
        ("English word", "Password".into(), "Passwort".into()),
        ("technical word", "LOCALHOST".into(), "LOCALHORST".into()),
        ("default value", "changeme".into(), "changemy".into()),
        ("white space", string(&["  ", &word[..6], "\n"]), string(&["  ", word, "\n"])),
    ] {
        assert!(!is_kept(&left_out), "{kind}");
        assert!(is_kept(&kept), "{kind}");
    }
}

#[test]
fn a_default_value_is_left_out_only_as_a_whole() {
    let word = fake("word", seed());
    for value in [
        "wordpress",
        "minioadmin",
        "rabbitmq",
        "elasticsearch",
        "keycloak",
        "test_password",
        "secret_key",
        "my-secret",
        "127.0.0.1",
        "ubuntu-latest",
    ] {
        assert!(!is_kept(value), "{value}");
        assert!(is_kept(&format!("{value}{}", word.value())), "{value} with more");
    }
}

#[test]
fn a_value_of_an_ordinary_variable_is_left_out() {
    let value = fake("word", seed());
    let value = value.value();
    for name in ["HOME", "USER", "LOGNAME", "HOSTNAME", "SHELL", "PWD"] {
        let variables = [("DB_PASSWORD", value), (name, value)];
        assert!(secret_values(variables).is_empty(), "{name}");
    }
    assert_eq!(secret_values([("DB_PASSWORD", value), ("EDITOR", value)]).len(), 1);
}

#[test]
fn a_finding_leads_to_the_names_of_its_variables() {
    let [first, second] = [0, 1].map(|i| fake("strong-password", seed() + i));
    let (first, second) = (first.value(), second.value());
    let secrets = secret_values([
        ("USER", "app"),
        ("DB_PASSWORD", first),
        ("API_TOKEN", second),
        ("OLD_DB_PASSWORD", first),
    ]);
    let literals: Vec<&str> = secrets.iter().map(|secret| secret.value).collect();
    let options = FindOptions { literals: &literals, ..Default::default() };
    let names = |text: &str| -> Vec<Vec<&str>> {
        let found = Filter::builtin().find(text, &options).unwrap();
        let names = |item: &Found| item.literals.iter().map(|&i| secrets[i].name).collect();
        found.iter().map(names).collect()
    };
    let of_first = vec!["DB_PASSWORD", "OLD_DB_PASSWORD"];
    let of_both = vec!["DB_PASSWORD", "API_TOKEN", "OLD_DB_PASSWORD"];
    assert_eq!(names(&format!("{second} {first}")), [vec!["API_TOKEN"], of_first]);
    // One encoded text is one place, whatever is in it.
    let text = format!("{second} {first} {second}");
    let encoded: String = text.bytes().map(|b| format!("{b:02x}")).collect();
    assert_eq!(names(&encoded), [of_both]);
    assert_eq!(names(&fake("url-login", seed()).text), [vec![""; 0]]);
}

#[test]
fn a_kept_value_is_found_in_every_form_that_the_search_decodes() {
    let filter = Filter::builtin();
    for shape in ["word", "strong-password", "passphrase", "hex-key", "uuid"] {
        let value = fake(shape, seed());
        let value = format!("{}\n", value.value());
        let literals = [secret_values([("API_TOKEN", &*value)])[0].value];
        let options = FindOptions { literals: &literals, ..Default::default() };
        let is_found = |text: &str| {
            let found = filter.find(text, &options).unwrap();
            found.iter().any(|item| item.rule == "literal")
        };
        let value = value.trim_end();
        let percent: String = value.bytes().map(|b| format!("%{b:02X}")).collect();
        for text in [value, &format!("x{value}x"), &percent] {
            assert!(is_found(text), "{shape}");
        }
        // The documented limits.
        let (start, end) = value.split_at(value.len() / 2);
        for text in [&format!("{start}\n{end}"), start, end, &value.to_uppercase()] {
            assert!(!is_found(text), "{shape}");
        }
    }
}

#[test]
fn the_documented_limits_hold() {
    let word = fake("word", seed());
    let word = &word.value()[..8];
    let is_found = |value: &str, text: &str| {
        let options = FindOptions { literals: &[value], ..Default::default() };
        !Filter::with_configs(&[]).unwrap().find(text, &options).unwrap().is_empty()
    };
    let value = format!("{word}\"&");
    assert!(is_kept(&value) && is_found(&value, &value));
    assert!(!is_found(&value, &format!("{word}\\\"&")));
    assert!(!is_found(&value, &format!("{word}&quot;&amp;")));
    assert!(!is_kept(&format!("https://hooks.example.com/services/{word}")));
}

#[test]
fn no_message_shows_a_value() {
    let value = fake("word", seed());
    let secrets = secret_values([("API_TOKEN", value.value())]);
    let literals = [secrets[0].value];
    let options = FindOptions { literals: &literals, ..Default::default() };
    let filter = Filter::builtin();
    let text = format!("a {}", value.value());
    let found = filter.find(&text, &options).unwrap();
    let many = value.value().repeat(100_001);
    let error = filter.find(many, &options).unwrap_err();
    assert_eq!(error, FindError::TooManyFindings);
    for message in [
        format!("{secrets:?}"),
        format!("{options:?}"),
        format!("{found:?}"),
        format!("{error:?} {error}"),
        filter.mask(&text, &found, |item| format!("{item:?}")),
    ] {
        assert!(!message.contains(value.value()), "a value is in a message");
    }
}
