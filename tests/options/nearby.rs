//! What [`FindOptions::nearby`] finds, and what it leaves.

use std::sync::LazyLock;

use secret_filter::{Class, Filter, FindOptions, Found};
use secret_filter_fake::{fake, rules, seed, shapes};

static FILTER: LazyLock<Filter> = LazyLock::new(Filter::builtin);

fn find(text: &str) -> Vec<Found> {
    let options = FindOptions { nearby: true, ..Default::default() };
    FILTER.find(text, &options).unwrap()
}

fn value(name: &str) -> String {
    fake(name, seed()).value().to_owned()
}

/// Whether the findings together hold the value, each character of it.
fn cover(found: &[Found], text: &str, value: &str) -> bool {
    let start = text.find(value).unwrap();
    let mut places: Vec<_> = found.iter().map(|item| (item.start, item.end)).collect();
    places.sort_unstable();
    let end = places.iter().fold(start, |at, &(from, to)| if from <= at { at.max(to) } else { at });
    end >= start + value.len()
}

/// Checks that `rule` finds the value in the place of `VALUE`, and exactly it.
#[track_caller]
fn assert_finds(rule: &str, class: Class, text: &str, value: &str) {
    let start = text.find("VALUE").unwrap();
    let text = text.replace("VALUE", value);
    let found = find(&text);
    let place = (class, start, start + value.len());
    let is_it = |item: &Found| item.rule == rule && (item.class, item.start, item.end) == place;
    assert!(found.iter().any(is_it), "{rule}: {text}\n{found:#?}");
    let without = FILTER.find(&text, &FindOptions::default()).unwrap();
    assert!(without.iter().all(|item| item.rule != rule), "{rule} searches without the option");
}

/// Checks that `rule` finds nothing in the text.
#[track_caller]
fn assert_leaves(rule: &str, text: &str) {
    let found = find(text);
    assert!(found.iter().all(|item| item.rule != rule), "{rule}: {text}\n{found:#?}");
}

#[test]
fn a_private_key_is_found_to_where_it_is_cut_off() {
    let key = value("private-key");
    let cut = key[..key.rfind("-----END").unwrap()].trim_end();
    assert_finds("private-key-block", Class::Key, "a key:\nVALUE", cut);
    assert_finds("private-key-block", Class::Key, "a key:\nVALUE\nand text", &key);
}

#[test]
fn a_web_token_is_found_with_any_payload_and_without_its_signature() {
    let random = value("long-token");
    let (long, short) = (&random[..17], &random[..8]);
    for token in [
        format!("eyJ{short}.{short}."),
        format!("eyJ{short}.{short}.{short}"),
        format!("ey{long}.ey{long}.{short}=="),
        format!(r"ey{long}.ey{long}/\.{short}"),
    ] {
        assert_finds("web-token", Class::Key, "E_VALUE", &token);
    }
    let token = format!("eyJ{short}.{short}.{short}/{short}+{short}=");
    assert_finds("web-token-in-base64", Class::Key, "E_VALUE", &token);
}

#[test]
fn a_web_token_is_found_with_text_or_another_token_joined_to_it() {
    let (token, other) = (value("web-token"), fake("web-token", seed() + 1));
    for joined in ["/false", "/null", "=null", "+false", "/a/b", ".", "?a=1", ","] {
        assert_finds("web-token", Class::Key, &format!("GET /verify/VALUE{joined}"), &token);
    }
    for mark in ["/", "+", "=", "/a/", ","] {
        let text = format!("{token}{mark}{}", other.value());
        let found = find(&text);
        for token in [&token, other.value()] {
            assert!(cover(&found, &text, token), "{text}\n{found:#?}");
        }
    }
}

#[test]
fn a_token_is_found_as_the_user_of_an_address() {
    let (long, token, short) = (value("long-token"), value("token"), value("password"));
    // Also a UUID of few digits.
    for user in [&long, &token, &value("uuid-of-two-digits")] {
        for rest in ["", ":", ":x", ":x-oauth-basic"] {
            let text = format!("git clone https://VALUE{rest}@git.example.com/a");
            assert_finds("url-user", Class::Key, &text, user);
        }
    }
    let text = format!("https://VALUE:{short}@git.example.com/a");
    assert_finds("url-user", Class::Key, &text, &long);
    let text = format!("https://{short}@https://{token}@https://VALUE@git.example.com/a");
    assert_finds("url-user", Class::Key, &text, &long);
    assert_leaves("url-user", "https://user%40host@git.example.com/a");
    for user in ["first.last", "${user.name}", "${image%%", "${image%", "$USER", "{{ user }}"] {
        assert_leaves("url-user", &format!("docker://{user}@git.example.com/a"));
    }
}

#[test]
fn a_value_is_found_in_angle_brackets() {
    let token = value("token");
    for text in [
        "Authorization: Bearer <VALUE>",
        "token: <VALUE>",
        "\"api key\": <VALUE>",
        "https://<VALUE>@git.example.com",
        "https://app:<VALUE>@git.example.com",
    ] {
        assert_finds("bracketed-value", Class::Key, text, &token);
    }
    for text in ["token: <your-token-here>", "Bearer <access token>", "see <a1b2c3d4e5f6>"] {
        assert_leaves("bracketed-value", text);
    }
}

#[test]
fn a_value_of_any_characters_is_found_behind_bearer() {
    for value in [format!("!{}", value("password")), value("strong-password")] {
        assert_finds("bearer-value", Class::Key, "sent (Bearer VALUE", &value);
    }
    for text in [
        "a bearer token-is-needed here",
        "Bearer {{ token }}",
        "Bearer ${input.token}",
        "Bearer ${await token()}",
        "Bearer $API_TOKEN",
    ] {
        assert_leaves("bearer-value", text);
    }
}

#[test]
fn a_header_is_found_with_all_its_words() {
    let two = format!("{} {}", value("word"), value("password"));
    for text in [
        "Authorization: VALUE",
        "> Proxy-Authorization: VALUE\r\n",
        "{\"Cookie\": \"VALUE\"}",
        r#"'{\"authorization\": \"VALUE"}'"#,
    ] {
        assert_finds("header-value", Class::Assigned, text, &two);
    }
    assert_finds("header-value", Class::Assigned, "f?cookie=VALUE&a=b", &value("password"));
    for text in [
        "Authorization: is required here",
        "Authorization: Bearer ${token}",
        "Cookie: Basic {{ login }}",
        "cookie=$COOKIE",
    ] {
        assert_leaves("header-value", text);
    }
}

#[test]
fn a_value_alone_behind_its_name_is_found() {
    let (short, strong) = (value("password"), value("strong-password"));
    for (text, value) in [
        ("password: VALUE", &strong),
        ("  db.password: VALUE,\r", &strong),
        ("api key=VALUE", &short),
        ("password: [new] VALUE", &strong),
        ("secret=VALUE", &format!("={}", value("long-token"))),
        ("password=$'VALUE'", &strong),
    ] {
        assert_finds("named-value", Class::Assigned, &format!("a: b\n{text}\nc: d"), value);
    }
    for text in [
        "password: ask.the.team",
        "token: ${TOKEN.value}",
        "token: $API_TOKEN",
        "secret: https://example.com/a1b2c3",
    ] {
        assert_leaves("named-value", text);
    }
}

#[test]
fn a_value_is_found_behind_its_name_anywhere_in_a_line() {
    let forms = [
        "a/b.yml:12:  NAME: VALUE",
        "-NAME: x\n+NAME: VALUE",
        "     3→NAME: VALUE\n     4→b: 1",
        "// NAME: VALUE",
        "10:00:00 INFO NAME: VALUE",
        "echo NAME: VALUE >> a.yml",
        "printf \"a: b\\nNAME: VALUE\\nc: 1\\n\"",
        "node -e \"f('NAME: \\\"VALUE\\\"')\"",
        "f({ a: 1, NAME: 'VALUE', b: 2 })",
        "{a: 1, NAME: VALUE}",
        "- **NAME:** VALUE",
        "NAME: VALUE 입니다.",
    ];
    for form in forms {
        for name in ["password", "DB_PASSWORD", "api_key"] {
            for value in [value("strong-password"), value("token")] {
                let text = form.replace("NAME", name).replace("VALUE", &value);
                assert!(cover(&find(&text), &text, &value), "{text}");
            }
        }
        // A word, a name in code, a number and a date.
        for word in [
            "required",
            "sha256-hashed",
            "clientSecretOf",
            "hashToken(input.token)",
            "options.credential.accessToken,",
            "2026-12-27",
        ] {
            let text = form.replace("NAME", "password").replace("VALUE", word);
            assert_leaves("inline-value", &text);
        }
    }
    let strong = value("strong-password");
    assert_finds("inline-value", Class::Assigned, "12:password: VALUE # old", &strong);
    assert_leaves("inline-value", "secret=${TOKEN} token=https://example.com/a1b2c3");
    assert_leaves("inline-value", "x-token=a1b2c3&next=a1b2c3");
}

const NAMES: [&str; 10] = [
    "API key",
    "Secret access key",
    "private-key",
    "auth token",
    "Client secret",
    "api_key",
    "apiKey",
    "PASSWORD",
    "Cookie",
    "authorization",
];

#[test]
fn a_value_is_found_however_its_name_is_written() {
    for form in [
        "NAME: VALUE",
        "Done. NAME: VALUE is ready.",
        "**NAME:** VALUE",
        "**NAME**: VALUE",
        "NAME: **VALUE**",
        "NAME: `VALUE`",
        "`NAME`: `VALUE`",
        "NAME: \"VALUE\"",
        "NAME = VALUE",
        "| NAME: | VALUE |",
        "NAME:\nVALUE\n\nKeep it.",
        "NAME:\n`VALUE`\n",
        "NAME:\n\nVALUE\n",
        "NAME:\n```\nVALUE\n```\nKeep it.",
        "NAME:\n\n```text\nVALUE\n```\n",
        "NAME: the new one is VALUE",
        "새 NAME: VALUE 입니다",
        "新しいNAME: VALUE です",
    ] {
        for name in NAMES {
            for value in [value("hex-key"), value("long-token"), value("generic-api-key")] {
                let text = form.replace("NAME", name).replace("VALUE", &value);
                let mut found = find(&text);
                found.retain(|item| {
                    item.class != Class::Guess || item.rule == "generic-described-value"
                });
                assert!(cover(&found, &text, &value), "{text}\n{found:#?}");
            }
        }
        // One word below a name is taken unless it is plainly a word.
        if form.contains('\n') {
            continue;
        }
        for words in [
            "ask the team for one",
            "stored in the settings of the workspace",
            "made on 2026-12-27",
            "https://example.com/docs/keys",
            "see jq -r .items[0].session_id",
        ] {
            let text = form.replace("NAME", "API key").replace("VALUE", words);
            let found = find(&text);
            assert!(found.iter().all(|item| item.class == Class::Guess), "{text}\n{found:#?}");
        }
    }
}

#[test]
fn a_header_in_a_sentence_is_found_with_its_scheme_and_all_its_pairs() {
    let (word, other) = (value("token"), value("long-token"));
    for (name, value) in [
        ("authorization", format!("Basic {word}")),
        ("Cookie", format!("a={word}; b={other}")),
        ("authorization", format!("Digest user=\"{word}\", realm=\"a\", nonce={other}")),
    ] {
        let text = format!("we sent {name}: VALUE");
        assert_finds("inline-header", Class::Assigned, &text, &value);
    }
    for text in [
        "we sent authorization: Bearer",
        "the cookie: preferences",
        "set cookie: ${session.cookie}",
        "authorization: 2026-12-27",
        "authorization: https://example.com/a1b2c3",
        "authorization: sha256-hashed",
    ] {
        assert_leaves("inline-header", text);
    }
}

#[test]
fn a_random_value_is_found_behind_up_to_six_words() {
    let long = value("long-token");
    assert_finds("value-after-words", Class::Assigned, "password: it is now VALUE for all", &long);
    let text = "cookie: a b c d e f VALUE";
    assert_finds("value-after-words", Class::Assigned, text, &long);
    assert_leaves("value-after-words", &format!("cookie: a b c d e f g {long}"));
    for text in [
        "password: it is a1a1a1a1a1a1",
        "token: made by createTokenFor(user.name)",
        "token: made on 2026-12-27",
        "token: see sha256-hashed-values",
        "token: is in ${config.token.value}",
        "token: see https://example.com/a1b2c3",
    ] {
        assert_leaves("value-after-words", text);
    }
}

#[test]
fn a_quoted_header_is_found_with_its_blanks() {
    let two = format!("{} {}", value("word"), value("password"));
    for text in ["curl -H 'X-Api-Key: VALUE'", "curl -H \"X-Api-Key: VALUE\""] {
        assert_finds("quoted-header", Class::Assigned, text, &two);
    }
    for text in [
        "curl -H 'X-Token: ask the team'",
        "curl -H 'Authorization: Bearer some1 thing2'",
        "curl -H \"Authorization: Basic $LOGIN\"",
        "curl -H \"X-Token: ${TOKEN}\"",
    ] {
        assert_leaves("quoted-header", text);
    }
}

#[test]
fn a_value_is_found_in_the_line_below_its_name() {
    let short = value("password");
    for text in [
        "password:\n  VALUE\n",
        "password:\r\n\r\n- VALUE\r\n",
        "**Password**:\n```text\nVALUE\n```",
        "token:\n| VALUE\n",
        "1. token:\n1. `VALUE`",
        "cookie =\n  VALUE",
    ] {
        assert_finds("next-line-value", Class::Assigned, text, &short);
    }
    // A block of YAML can have several lines.
    let lines = format!("  {short}\n  {}", value("token"));
    assert_finds("next-line-value", Class::Assigned, "password: |-\nVALUE\na: b", &lines);
    for text in [
        "password:\n  required\n",
        "token:\n  ${TOKEN}\n",
        "token:\n  next_name:\n",
        "token:\n  NEXT_NAME=a1\n",
        "password:\n- Open the settings page\n",
    ] {
        assert_leaves("next-line-value", text);
    }
}

#[test]
fn a_value_is_found_behind_a_name_that_says_whose() {
    for name in [
        "passwords",
        "API keys",
        "tokens",
        "Password (staging)",
        "Token for staging",
        "**Client secrets**",
        "API_KEY_STAGING",
        "Password 2",
        "Secrets [new]",
        "Credentials of the new server",
        "API key – staging",
    ] {
        for lead in [
            ": ", " = ", "： ", ": - ", ": * ", ": • ", ": → ", ": 1. ", ": 2) ", ": (a) ",
            ": a. ", ": ① ", ": - [ ] ",
        ] {
            for value in [value("hex-key"), value("password"), value("uuid-of-two-digits")] {
                let text = format!("{name}{lead}{value}");
                let found = find(&text);
                assert!(cover(&found, &text, &value), "{text}\n{found:#?}");
            }
        }
    }
    let short = value("password");
    assert_finds("generic-described-value", Class::Guess, "Passwords (staging): • VALUE", &short);
    for text in [
        // what a model counts
        "input_tokens: 123456",
        "max-token: 4096tokens1",
        "tokens used: 1,234,567k",
        // what a setting says of a secret
        "token_type: urn2example",
        "secret_new_name: abc123def",
        "API_KEY_HEADER= x1y2z3",
        // an id, and the paths of code and addresses
        "token for id: a1b2c3d4",
        "tokens of a::b1c2d3e4",
        "tokens on http://a1b2c3",
        // a setting of its own
        "tokens: NEXT_NAME=a1b2",
        "tokens: next_1name:",
        "x-token2=a1b2c3&next=a1b2c3",
        "tokens: sha256-hashed",
        "tokens: ${input.token2}",
        "tokens: 2026-12-27",
    ] {
        assert_leaves("generic-described-value", text);
    }
}

#[test]
fn a_uuid_is_found_behind_a_name_with_a_secret_word() {
    let uuid = value("uuid");
    for text in ["creds_id = \"VALUE\"", "auth_id => 'VALUE'", "keyof: VALUE"] {
        assert_finds("generic-id-value", Class::Guess, text, &uuid);
    }
    for name in ["access_id", "api_version", "primary_key", "key_name", "csrf_token", "monkey"] {
        assert_leaves("generic-id-value", &format!("{name} = \"{uuid}\""));
    }
}

#[test]
fn every_random_value_in_reach_of_a_name_is_found() {
    let values = ["hex-key", "long-token", "uuid"].map(value);
    let [a, b, c] = &values;
    for name in ["API key", "Secret access key", "token", "password"] {
        for text in [
            format!("{name}:\n- {a}\n- {b}\n- {c}"),
            format!("{name}:\n1. {a}\n2. {b}\n3. {c}"),
            format!("{name}:\n1) `{a}`\n2) `{b}`\n3) `{c}`"),
            format!("{name}:\n```\n{a}\n{b}\n{c}\n```\nKeep them."),
            format!("{name}: {a}, {b}, {c}"),
            format!("{name}: {a},{b},{c}"),
            format!("{name}: {a} or {b} or {c}"),
            format!("{name}: see below.\n```\n{a}\n{b}\n{c}\n```"),
            format!("{name}:\nstaging\n{a}\n{b}\n{c}"),
            format!("{name}:\n- region0: {a}\n- region1: {b}\n- region2: {c}"),
            format!("{name}: 아래와 같습니다.\n\n{a} 그리고 {b} 그리고 {c}"),
            format!("{name}={a}&next={b}&next={c}&region=tokyo"),
        ] {
            let found = find(&text);
            assert!(values.iter().all(|value| cover(&found, &text, value)), "{text}\n{found:#?}");
        }
    }
    for marker in ["-", "1.", "1)", "12."] {
        for item in ["Open the settings page", "Create one with `gh auth login`", "staging"] {
            let text = format!("password:\n{marker} {item}\n{marker} Save it");
            assert_eq!(find(&text), [], "{text}");
        }
    }
}

#[test]
fn the_reach_of_a_name_has_an_end() {
    let long = value("long-token");
    let with = |name: &str, len: usize| format!("{name} {} VALUE", "말".repeat(len));
    assert_finds("value-after-name", Class::Assigned, &with("API keys:", 990), &long);
    assert_leaves("value-after-name", &with("API keys:", 1000).replace("VALUE", &long));
    let name = "Password 2, for the server:";
    assert_finds("value-after-longer-name", Class::Assigned, &with(name, 90), &long);
    assert_leaves("value-after-longer-name", &with(name, 100).replace("VALUE", &long));
    // It goes on from each value.
    let (far, other) = ("말".repeat(60), value("hex-key"));
    let text = format!("{name} {far} {other} {far} VALUE");
    assert_finds("value-after-longer-name", Class::Assigned, &text, &long);
}

#[test]
fn the_reach_goes_on_from_a_value_that_another_rule_finds() {
    let (first, last) = (format!("Q{}", value("long-token")), value("hex-key"));
    let key = fake("hex-key", seed() + 1).value().to_owned();
    let (user, far) = (&first[..14], "말".repeat(70));
    let bearer = value("twitter-bearer-token");
    // Each part has digits between its letters, so none looks like a word.
    let (one, other) = (&first[1..13], &first[13..25]);
    let token = format!("eyJ{one}.{other}.{one}/{other}=");
    // Only a longer name, so that no value is in the longer reach of the other rule.
    let name = "Password 2, for all of us:";
    for (rule, name, between) in [
        ("assigned-option", name, format!("deploy --api-key '{first}'")),
        ("signature-value", name, format!("set WEBHOOK_SIGN={first}")),
        ("url-user", name, format!("https://{user}@git.example.com/a.git")),
        ("url-token", name, format!("https://{key}@git.example.com/a.git")),
        ("web-token-in-base64", name, token),
        ("value-after-korean-or-japanese-name", name, format!("비밀번호: {first}")),
        ("generic-described-value", "access_key_idtwitter =", format!("\"{bearer}\"")),
        // The value beside the key is the one that the reach goes on from.
        ("github-pat", name, format!("{},{first}", value("github-pat"))),
    ] {
        let text = format!("{name} {between} {far} {last}");
        let found = find(&text);
        assert!(found.iter().any(|item| item.rule == rule), "{text}\n{found:#?}");
        assert!(cover(&found, &text, &last), "{text}\n{found:#?}");
    }
}

#[test]
fn a_value_is_found_behind_a_name_in_an_address() {
    let (first, last) = (value("hex-key"), value("long-token"));
    let words = "and also there as the last one of them,";
    let user = format!("it is in the file at https://{first}@git.example.com/a.git");
    for before in [
        "See".to_owned(),
        format!("Password 2, for all of us: {user} {words}"),
        format!("Token of the billing service: it has 1,234 calls, trace {first} at"),
        format!("Tokens for the new job: 1,234 in and 5,678 out, trace {first} at"),
    ] {
        for name in ["token.prod=", "api_key.main=", "secret/x=", "credential.0="] {
            for start in ["https://h.example/login?", "https://h.example/login?page=2&"] {
                let text = format!("{before} {start}{name}{last} there");
                let found = find(&text);
                assert!(cover(&found, &text, &last), "{text}\n{found:#?}");
            }
        }
    }
}

/// The end of the reach of the first name is between the address and the last value.
#[test]
fn values_far_behind_a_name_are_found_behind_the_next_one() {
    let (first, second) = (value("hex-key"), value("long-token"));
    let last = fake("long-token", seed() + 1).value().to_owned();
    let between = "말".repeat(80);
    for short in ["password:", "API keys:"] {
        for longer in ["token.prod=", "api_key.main=", "secret/x=", "credential.0="] {
            for joined in ["&", "|("] {
                for len in [840, 900, 940] {
                    let far = "말".repeat(len);
                    let address =
                        format!("https://h.example/?x_sign={first}{joined}{longer}{second}");
                    let text = format!("{short} see below. {far} {address} {between} {last}");
                    let found = find(&text);
                    for value in [&first, &second, &last] {
                        assert!(cover(&found, &text, value), "{text}\n{found:#?}");
                    }
                }
            }
        }
    }
}

#[test]
fn the_reach_ends_behind_a_value_alone_that_is_in_reach_of_two_names() {
    let (first, last) = (value("hex-key"), value("long-token"));
    let (far, between) = ("말".repeat(900), "말".repeat(80));
    let text = format!("password: see below. {far} Password 2, for all of us: {first} {between}");
    let found = find(&format!("{text} {last}"));
    assert!(cover(&found, &text, &first), "{text}\n{found:#?}");
    assert!(found.iter().all(|item| item.end <= text.len()), "{text} {last}\n{found:#?}");
}

#[test]
fn a_length_near_a_name_is_counted_in_utf16() {
    let (first, last) = (value("hex-key"), value("long-token"));
    // As long as `len` in UTF-16, with this many characters that count as two.
    let filler = |len: usize, pairs: usize| {
        format!(" {}{} ", "🙂".repeat(pairs), "말".repeat(len - 2 - 2 * pairs))
    };
    let is_found = |text: &str, value: &str| {
        let text = format!("{text}{value} there");
        cover(&find(&text), &text, value)
    };
    for pairs in [0, 1, 40] {
        for (name, reach) in [("password:", 1000), ("Password 2, for all of us:", 100)] {
            assert!(is_found(&format!("{name}{}", filler(reach - 1, pairs)), &first));
            assert!(!is_found(&format!("{name}{}", filler(reach, pairs)), &first));
        }
        // The value is in reach of the second name only, so that name reaches further from it.
        let far = filler(990, pairs);
        let text = format!("password:{far}Password 2, for all of us: {first}{}", filler(90, pairs));
        assert!(is_found(&text, &last), "{text}");
    }
    for (before, longest, behind, reach) in
        [("password ", 10, ":", 999), ("password (", 20, "):", 999), ("password, ", 29, ":", 99)]
    {
        let name = |pairs: usize| format!("{before}{}{behind}", "🙂".repeat(pairs));
        assert!(is_found(&format!("{}{}", name(longest), filler(reach, 0)), &first));
        assert!(!is_found(&format!("{}{}", name(longest + 1), filler(reach, 0)), &first));
    }
}

#[test]
fn an_address_in_reach_of_a_name_is_looked_at_as_a_whole() {
    // It has plain parts, but behind its own name it does not begin with a word.
    let address = "credential.https://a%20b%20c/.helper";
    assert!(!find(address).is_empty());
    for len in [10, 92] {
        let text = format!("password=bar {} {address}", "말".repeat(len));
        assert_eq!(find(&text), [], "{text}");
    }
}

#[test]
fn a_value_is_found_with_what_is_joined_to_it() {
    let long = value("long-token");
    for joined in [
        format!("WEBHOOK_SIGN={long}~{}", &long[..5]),
        format!("https://{}@{}", &long[..14], &long[14..23]),
    ] {
        let text = format!("API keys: {joined}");
        let found = find(&text);
        let value = &joined[joined.find(&long[..14]).unwrap()..];
        assert!(cover(&found, &text, value), "{text}\n{found:#?}");
    }
}

#[test]
fn a_second_value_is_found_however_it_is_joined_to_that_of_any_rule() {
    let own = "[[rules]]\nid = 'own'\nclass = 'guess'\nregex = '''://([^\\s/@]+)@'''";
    let filter = Filter::with_config(own).unwrap();
    // What the two rules for names find when no other rule finds anything.
    let for_names = ["value-after-name", "value-after-longer-name"];
    let others: Vec<_> = rules().filter(|id| !for_names.contains(id)).collect();
    let alone = Filter::with_config(&format!("[extend]\ndisabledRules = {others:?}")).unwrap();
    let options = FindOptions { nearby: true, ..Default::default() };
    let (random, password) = (value("hex-key"), value("password"));
    let names = ["API_KEY_STAGING:", "API keys:", "Password 2, for all of us:"];
    let mut values = 0;
    for kind in rules().chain(shapes()) {
        let first = value(kind);
        // Behind one in several pieces the reach of a longer name can end.
        if first.contains(|c: char| c.is_whitespace() || "\"'`<>\\".contains(c)) {
            continue;
        }
        for joined in [
            format!("{first}{random}"),
            format!("{first}-{random}"),
            format!("{first}_{random}"),
            format!("https://{first}@git.example.com/{random}"),
            format!("{first}https://h.example/{random}"),
            format!("{first}-https://h.example/{random}"),
            format!("{first}_https://h.example/?q={random}"),
            format!("https://{password}@https://{first}@git.example.com/a"),
        ] {
            for name in names {
                let text = format!("{name} {joined} there");
                let expected = alone.find(&text, &options).unwrap();
                let mut found = filter.find(&text, &options).unwrap();
                values += expected.len();
                // A caller drops the guesses, but it can keep those of its own rules.
                for kept in [&["generic-described-value", "own"][..], &["generic-described-value"]]
                {
                    found.retain(|item| item.class != Class::Guess || kept.contains(&&*item.rule));
                    for item in &expected {
                        let is_found = cover(&found, &text, &text[item.start..item.end]);
                        assert!(is_found, "{kind}: {text}\n{found:#?}");
                    }
                }
            }
        }
    }
    assert!(values > 4000, "{values}");
}

#[test]
fn a_value_beside_a_key_is_found_whatever_else_begins_with_the_key() {
    let (token, password) = (value("web-token-in-base64"), value("password"));
    let text = format!("API keys: {token}.{password}");
    let mut found = find(&text);
    found.retain(|item| item.class != Class::Guess);
    assert!(cover(&found, &text, &password), "{text}\n{found:#?}");

    // The caller has a rule of its own that reads on, and can drop what it finds.
    let own = "[[rules]]\nid = 'own'\nregex = '''[a-z]{3}_[0-9A-Za-z_-]{40,}'''";
    let filter = Filter::with_config(own).unwrap();
    let (key, other) = (value("vendor-length"), value("hex-key"));
    let text = format!("API keys: {key}-{other}");
    let options = FindOptions { nearby: true, ..Default::default() };
    let mut found = filter.find(&text, &options).unwrap();
    assert!(found.iter().any(|item| item.rule == "own"), "{text}\n{found:#?}");
    found.retain(|item| item.rule != "own" && item.class != Class::Guess);
    assert!(cover(&found, &text, &other), "{text}\n{found:#?}");
}

#[test]
fn an_address_behind_a_name_is_found_to_its_end() {
    let password = value("password");
    for user in [&value("hex-key")[..32], &value("uuid-of-two-digits")] {
        for name in ["Password 2, for all of us:", "API keys:"] {
            for rest in ["/r?pw=", "/", ":5432/"] {
                let text = format!("{name} https://{user}@git.example.com{rest}{password}");
                let found = find(&text);
                assert!(cover(&found, &text, &password), "{text}\n{found:#?}");
            }
        }
    }
}

#[test]
fn a_longer_name_ends_with_its_sentence() {
    let long = value("long-token");
    for name in [
        "Password, the one for the new server",
        "API_KEY_STAGING of v1.2 (old: a), that is",
        "Secrets!important, all",
        "비밀 password 는 모두 다음과 같이 씁니다",
    ] {
        for colon in [":", "：", " ="] {
            let text = format!("{name}{colon} VALUE");
            assert_finds("value-after-longer-name", Class::Assigned, &text, &long);
        }
    }
    for text in [
        "The password is old. New: VALUE",
        "The password is old。New: VALUE",
        "The password is old! New: VALUE",
        "The password is old\nNew: VALUE",
        "The password (old\n) is: VALUE",
        "The password () is: VALUE",
        "the password <b>: VALUE",
        "the password; next: VALUE",
        "the password |: VALUE",
        "the password {: VALUE",
        // words of 61 characters
        "the password xxxxx xxxxx xxxxx xxxxx xxxxx xxxxx xxxxx xxxxx xxxxx xxxxxx: VALUE",
        // the name of an object, and the tokens of a model
        "password request: VALUE",
        "Secret key ids*: VALUE",
        "token of the session id: VALUE",
        "used tokens in all, or so: VALUE",
        "cacheInputTokens in all, or so: VALUE",
        // the value has a name of its own
        "Passwords in use, all: request id VALUE",
        "Passwords in use, all: request id: VALUE",
        "Passwords in use, all: run_id=VALUE",
        "Tokens in use, all: 1,234 in VALUE",
        "Tokens in use, all: ~12k VALUE",
        "Tokens in use, all: 40% VALUE",
    ] {
        assert_leaves("value-after-longer-name", &text.replace("VALUE", &long));
    }
    // The number of an item counts nothing, nor does one in a word.
    for count in ["1.", "12)", "a-12"] {
        let text = format!("Tokens in use, all: see {count} VALUE");
        assert_finds("value-after-longer-name", Class::Assigned, &text, &long);
    }
}

#[test]
fn only_random_values_are_found_behind_a_name() {
    for word in [
        "updatedAtOfTheSecondUser",
        "toISOString",
        "sha256OfThisSecondFile",
        "docs/reference/api-v2/index",
        "2026-12-27T10:20:30",
        "https://example.com/a1B2c3D4e5F6g7H8",
        "AbcdefGhijklMnopqrStuvwx",
        "aaaaaaaaaaaaaaaaaaaa",
    ] {
        for rule in ["value-after-name", "value-after-longer-name"] {
            assert_leaves(rule, &format!("API keys: see below, or {word} instead"));
            assert_leaves(rule, &format!("Password 2, for the server: {word}"));
        }
    }
    let uuid = value("uuid-of-two-digits");
    assert_finds("value-after-name", Class::Assigned, "API keys: see (**VALUE**).", &uuid);
}

#[test]
fn a_value_is_found_behind_an_empty_one() {
    let mixed = value("password");
    for text in [
        "`API_KEY=` VALUE",
        "\"API_KEY\": \"\"\nVALUE",
        "API_KEY=\"\" is empty, so take VALUE",
        "\"secret:\" is now VALUE, not empty",
        "client_secret=\"client_secret_basic\", VALUE",
        "password: (the new one) VALUE",
        "password: [the new one] and VALUE",
        "password: <the new one> VALUE",
        "password=\"\", password2 VALUE",
        "password: your-password VALUE",
        "password: \"\"\n\n  the new one is VALUE",
    ] {
        assert_finds("value-after-empty-name", Class::Guess, text, &mixed);
    }
    // Any word counts when it is the last one.
    assert_finds("value-after-empty-name", Class::Guess, "`API_KEY=` VALUE", &value("word"));
    for text in EMPTY.iter().map(|word| format!("API_KEY=\"\" or {word} here")) {
        assert_leaves("value-after-empty-name", &text);
    }
}

/// Words that look like a value and are none.
const EMPTY: [&str; 18] = [
    "ABC-1234",
    "v1.2.3-beta.4",
    "2026-12",
    "2026-12-27T10",
    "30.123Z",
    "12-character",
    "30s",
    "sha-256",
    "oauth2",
    "docs/a1b2.md",
    "/v1/api-keys",
    "20261227",
    "utf8Encoder.encode",
    "app.hashers.MD5PasswordHasher",
    "test@example",
    "getAPIKey",
    "password1",
    "h2",
];

#[test]
fn what_the_text_says_of_an_empty_value_is_no_value() {
    for text in [
        "`API_KEY=` empty",
        "`API_KEY=` required.",
        "token_endpoint_auth_method: \"\", #a1b2c3",
        "token_endpoint_auth_method: \"\", RS256",
        "snapshotToken: \"d12:a1b2c3\" d12a1b2",
        "login(password=\"\", self.user1)",
        "login(password=\"\", this.user1, 3)",
    ] {
        for rule in ["value-after-empty-name", "value-behind-words"] {
            assert_leaves(rule, text);
        }
    }
}

#[test]
fn a_value_is_found_behind_words() {
    let mixed = value("password");
    for text in [
        "password: must be VALUE",
        "password: \"must be VALUE\"",
        "secret: PROJ-123 is VALUE",
        "secret: #123 is VALUE",
        "secret: xxxxx is VALUE",
        "secret: your-secret is VALUE",
        "secret: GET /v1/keys is VALUE",
        "secret: ~/keys/a is VALUE",
        "API_KEY=\" VALUE",
        "API_KEY=`old\"VALUE",
        "password: (VALUE, until May)",
        "password: [the one of May VALUE]",
        "password: old1 \" VALUE",
        "password: must be changed\n\nthe new one is VALUE",
    ] {
        assert_finds("value-behind-words", Class::Guess, text, &mixed);
    }
    for word in EMPTY {
        assert_leaves("value-behind-words", &format!("password: must be {word} here"));
    }
}

#[test]
fn a_value_that_looks_like_one_has_digits_marks_or_capitals_inside() {
    let word = value("word");
    let (a, b) = word.split_at(4);
    for value in [
        format!("{a}7{b}"),
        format!("7{word}"),
        format!("{a}!{b}"),
        format!("{word}$$"),
        format!("%{word}"),
        format!("{a}XY{b}Z"),
        format!("{a}XyZ{b}"),
        "#12345678".to_owned(),
        "1234.5678".to_owned(),
    ] {
        assert_finds("value-behind-words", Class::Guess, "password: must be VALUE now", &value);
    }
    assert_leaves("value-behind-words", &format!("password: must be {word} now"));
}

#[test]
fn a_value_with_a_mark_is_found_in_the_sentence_behind_a_name_in_quotes() {
    let word = value("word");
    let start = "`API_KEY=` is for all of us here: VALUE";
    for value in [
        format!("{word}!"),
        format!("!{word}"),
        "%^&*%^".to_owned(),
        "密碼!".to_owned(),
        format!("{word}-{word}"),
    ] {
        for text in [start.to_owned(), format!("{start}, now")] {
            assert_finds("value-after-closed-name", Class::Guess, &text, &value);
        }
    }
    // Letters without the sounds of a word, in quotes or brackets.
    let consonants = "xkcdqzvb";
    for text in ["`API_KEY=` is \"VALUE\"", "`API_KEY=` is now (VALUE)."] {
        assert_finds("value-after-closed-name", Class::Guess, text, consonants);
    }
    for value in
        ["****", "####", "&&&&", "backward-compatible", "required!", "\"password\"", "(settings)"]
    {
        assert_leaves("value-after-closed-name", &format!("`API_KEY=` is {value} here"));
    }
}

#[test]
fn a_passphrase_is_found_behind_a_name_without_a_value() {
    let phrase = value("passphrase");
    for text in [
        "`PASSPHRASE=` VALUE",
        "PASSPHRASE=\"${A}\" VALUE",
        "passphrase: (four words) VALUE",
        "passphrase: <합의한 말> VALUE\nnext",
        "`PASSPHRASE=`\n- VALUE\n",
    ] {
        assert_finds("passphrase-after-empty-name", Class::Guess, text, &phrase);
    }
    let letters = value("word").repeat(2);
    assert_finds("passphrase-after-empty-name", Class::Guess, "`PASSWORD=` VALUE", &letters);
    assert_leaves("passphrase-after-empty-name", "`PASSPHRASE=` four words from the list");
}

#[test]
fn a_quoted_value_can_start_with_a_space() {
    let two = format!("{} {}", value("word"), value("word"));
    for quote in ['"', '\'', '`'] {
        let text = format!("export API_KEY={quote} VALUE{quote}");
        assert_finds("value-in-padded-quotes", Class::Guess, &text, &two);
    }
    assert_leaves("value-in-padded-quotes", "API_KEY=\" short\"");
}

#[test]
fn a_value_is_found_with_the_angle_brackets_it_has_inside() {
    let short = value("password");
    for value in [format!("<a b>{short}"), format!("<<{short}>>"), format!("<{short}")] {
        assert_finds("value-in-angles", Class::Guess, "API_KEY=VALUE\nnext", &value);
    }
    assert_leaves("value-in-angles", "API_KEY=<your-key>\n");
}

#[test]
fn a_value_is_found_at_the_end_of_a_path() {
    let strong = value("password") + "X9";
    for path in ["/", "/etc/keys/", "~/keys/", "../keys/"] {
        let text = format!("API_KEY={path}VALUE next");
        assert_finds("value-at-the-end-of-a-path", Class::Guess, &text, &strong);
    }
    for name in ["service-account", "api_token_2", "20261227", "id_ed25519a1", "ServiceAccount"] {
        assert_leaves("value-at-the-end-of-a-path", &format!("API_KEY=/run/secrets/{name}"));
    }
}

#[test]
fn a_quoted_value_can_have_several_lines() {
    let lines = format!("{}\n{}", value("word"), value("word"));
    for text in ["API_KEY=\"VALUE\"", "secret: 'VALUE'"] {
        assert_finds("value-in-more-lines", Class::Guess, text, &lines);
    }
    assert_leaves("value-in-more-lines", "ask(\"Password: \");\nif (a) {\n  say(\"no\");");
}

#[test]
fn text_joined_to_a_reference_is_a_value() {
    let short = value("password");
    for start in ["${A}", "{{ a }}", "$(a b)", "<a b>", "{a}", "\"${A}\""] {
        let text = format!("API_KEY={start}VALUE");
        assert_finds("value-behind-a-reference", Class::Guess, &text, &short);
    }
    // The allowlists of gitleaks for every rule would leave out the first and the last one.
    for joined in [format!("true{short}"), format!("null{short}"), format!("nil{short}-false")] {
        assert_finds("value-behind-a-reference", Class::Guess, "API_KEY=VALUE", &joined);
    }
    assert_leaves("value-behind-a-reference", "API_KEY=${A}\nAPI_KEY=null");
}

#[test]
fn the_value_of_a_signature_is_found_behind_its_name() {
    let random = value("generic-api-key");
    for text in [
        "WEBHOOK_SIGN=VALUE",
        "12:WEBHOOK_SIGN=VALUE",
        "webhook-sign: 'VALUE'",
        "\"webhookSign\": \"VALUE\"",
        "x_Sign = VALUE",
    ] {
        assert_finds("signature-value", Class::Assigned, text, &random);
    }
    for text in
        ["?sign=VALUE", "to sign: VALUE", "DESIGN=VALUE", "SIGN_IN_URL=VALUE", "SIGNS=VALUE"]
    {
        assert_leaves("signature-value", &text.replace("VALUE", &random));
    }
    for value in ["+1", &random[..15], "00000000000000000001", "sign-in-with-the-other-account"] {
        assert_leaves("signature-value", &format!("WEBHOOK_SIGN={value}"));
    }
}

#[test]
fn a_value_is_found_behind_its_korean_or_japanese_name() {
    let strong = value("strong-password") + "x7K";
    for name in [
        "비밀번호",
        "패스워드",
        "パスワード",
        "API 키",
        "api키",
        "APIキー",
        "액세스 토큰",
        "액세스키",
        "アクセストークン",
        "アクセス・キー",
    ] {
        for between in [": ", ":", "：", " = ", "**: ", ": `"] {
            let text = format!("새 {name}{between}VALUE");
            let rule = "value-after-korean-or-japanese-name";
            assert_finds(rule, Class::Assigned, &text, &strong);
        }
    }
    for text in [
        "비밀번호는 VALUE",
        "암호: VALUE",
        "키: VALUE",
        "토큰: VALUE",
        "キー: VALUE",
        "비밀번호 VALUE",
    ] {
        let text = text.replace("VALUE", &strong);
        assert_leaves("value-after-korean-or-japanese-name", &text);
    }
    // Two kinds of characters are too few: small letters, capitals, digits, marks.
    let small = value("word").repeat(3);
    let (capitals, digits) = (small.to_uppercase(), "2718".repeat(4));
    for value in [
        format!("{small}{digits}"),
        format!("{capitals}{digits}"),
        format!("{capitals}{small}"),
        format!("{small}!"),
        format!("{capitals}!"),
        format!("{digits}!"),
    ] {
        assert_leaves("value-after-korean-or-japanese-name", &format!("비밀번호: {value}"));
    }
    for value in [
        &strong[..11],
        "영문과 숫자 12자 이상",
        "ConfigMap-or-Secret",
        "packages/Core/src/keys2.ts",
        "https://example.com/Keys/2",
        "${{ secrets.API_KEY2 }}",
    ] {
        assert_leaves("value-after-korean-or-japanese-name", &format!("비밀번호: {value}"));
    }
}

#[test]
fn a_long_value_is_random_also_where_its_characters_take_few_turns() {
    for shape in ["hex-of-few-turns", "three-parts"] {
        for text in ["Password, the one for the new server: VALUE", "API keys: see below. VALUE"] {
            let rule = if text.starts_with("API") {
                "value-after-name"
            } else {
                "value-after-longer-name"
            };
            assert_finds(rule, Class::Assigned, text, &value(shape));
        }
    }
    for value in ["0000000000000000000000000000000a", "getUserById-createSessionToken-listAllItems"]
    {
        assert_leaves("value-after-name", &format!("API keys: see below. {value}"));
    }
}

/// Checks that `shape` stays by itself, and that a value joined to it is found, also far
/// behind the beginning of what is joined.
#[track_caller]
fn assert_only_whole(shape: &str, joint: &str) {
    assert_leaves("value-after-name", &format!("API keys: see below. {shape}"));
    let long = vec![shape; 200 / shape.len() + 1].join(joint);
    for value in ["long-token", "digits", "three-parts"].map(value) {
        for before in [shape, &long] {
            let text = format!("API keys: see below. {before}{joint}{value}");
            assert!(cover(&find(&text), &text, &value), "{text}");
        }
    }
}

#[test]
fn a_long_number_is_a_value_and_a_count_is_none() {
    assert_finds("value-after-name", Class::Assigned, "API keys: see. VALUE", &value("digits"));
    assert_only_whole(&"0123456789".repeat(4), "");
    assert_only_whole(&"7890123456".repeat(4), ",");
    // Only a value that is read to its end is none.
    let count = "0123456789".repeat(21);
    assert_leaves("value-after-name", &format!("API keys: see below. {}", &count[..200]));
    assert_finds("value-after-name", Class::Assigned, "API keys: VALUE", &count[..201]);
}

#[test]
fn a_value_has_commas_and_brackets_and_a_list_of_names_is_none() {
    assert_only_whole("aCase,aLoop,aGoto,aStep,aType,aLine", ",");
    assert_only_whole("Ok(ItemUse::Arg(PatType::Ref(TyRef::Any(ExprIf", "(");
    let (random, parts) = (value("long-token"), value("three-parts"));
    let two_names = format!("{0}{0},{0}{0}", &parts[..10]);
    let pieces = format!("{},{}({}", &random[..12], &random[12..20], &random[20..]);
    for value in [&two_names, &pieces] {
        assert_finds("value-after-name", Class::Assigned, "API keys: see below. VALUE", value);
    }
}

#[test]
fn a_value_is_found_in_a_word_of_a_mail_header_and_its_bytes_are_none() {
    let word = "=?utf-8?Q?=D0=9F=D1=80=D0=B8=D0=B2=D0=B5=D1=82?=";
    assert_only_whole(word, "");
    for value in ["long-token", "digits", "three-parts"].map(value) {
        for form in ["=?utf-8?Q?VALUE?=", "=?utf-8?Q?=D0=9FVALUE?=", "=?utf-8?Q?VALUE"] {
            let text = format!("API keys: see below. {form}").replace("VALUE", &value);
            assert!(cover(&find(&text), &text, &value), "{text}");
        }
    }
}

#[test]
fn a_token_is_found_beside_what_an_example_has_as_the_user_of_an_address() {
    for user in [
        "&lt;username&gt;",
        "&lt;user-name&gt;",
        r"192.168.100.7\\",
        r"192.168.100.70\",
        "usernamepassword",
        "LoginUserName",
    ] {
        assert_leaves("url-user", &format!("https://{user}@git.example.com/a"));
    }
    let token = value("token");
    for form in ["&lt;VALUE&gt;", r"192.168.100.7\VALUE", r"VALUE\\", "usernamepasswordVALUE"] {
        let user = form.replace("VALUE", &token);
        assert_finds("url-user", Class::Key, "https://VALUE@git.example.com/a", &user);
    }
}
