//! Texts as people, logs and commands write them, where several rules meet. Each shows the
//! place that is masked and the text that stays.

use std::sync::LazyLock;

use secret_filter::{Class, Filter, FindOptions, Found};
use secret_filter_fake::{fake, seed};

static FILTER: LazyLock<Filter> = LazyLock::new(Filter::builtin);

fn value(name: &str) -> String {
    fake(name, seed()).value().to_owned()
}

/// What a text for people hides: a guess of a rule for logs alone is not in it.
fn find(text: &str) -> Vec<Found> {
    let options = FindOptions { nearby: true, ..Default::default() };
    let mut found = FILTER.find(text, &options).unwrap();
    found.retain(|item| item.class != Class::Guess || item.rule == "generic-described-value");
    found
}

fn mask(text: &str) -> String {
    FILTER.mask(text, &find(text), |_| "*")
}

/// Checks that nothing of `value` is left in the place of each `VALUE`.
#[track_caller]
fn assert_hides(text: &str, value: &str) {
    let masked = mask(&text.replace("VALUE", value));
    assert!(!masked.contains(value), "{masked}");
}

#[track_caller]
fn assert_stays(text: &str) {
    assert_eq!(mask(text), text);
}

/// The keys of known vendors, each with values that are not quite one.
fn keys() -> Vec<(String, Vec<String>)> {
    let key = value("private-key");
    let cut = key[..key.rfind("-----END").unwrap()].trim_end().to_owned();
    let public = cut.lines().next().unwrap().replace("PRIVATE", "PUBLIC");
    let jwt = value("jwt");
    let two_parts = jwt.split('.').take(2).collect::<Vec<_>>().join(".");
    let mut keys = vec![(cut, vec![public]), (jwt, vec![two_parts])];
    for (name, too_short) in [
        ("slack-bot-token", 14),
        ("github-fine-grained-pat", 30),
        ("github-pat", 19),
        ("aws-access-token", 19),
        ("gcp-api-key", 38),
        ("npm-access-token", 39),
    ] {
        let key = value(name);
        let short = key[..too_short].to_owned();
        keys.push((key, vec![short]));
    }
    keys
}

#[test]
fn a_key_is_found_beside_an_underscore_and_a_near_miss_is_left() {
    for (key, near_misses) in keys() {
        assert_eq!(mask(&format!("E_{key}")), "E_*");
        assert_hides("got E_VALUE_a1b2 now", &key);
        for near_miss in near_misses {
            for lead in ["E_", "task-", "task "] {
                assert_stays(&format!("{lead}{near_miss}"));
            }
        }
    }
    for name in ["gcp-api-key", "npm-access-token", "aws-access-token"] {
        let key = value(name);
        assert_eq!(mask(&format!("E_{key}_next")), "E_*_next");
        for glued in ["ab", "9", "Q"] {
            assert_stays(&format!("{key}{glued}"));
            assert_stays(&format!("{glued}{key}"));
        }
    }
}

#[test]
fn what_touches_a_key_stays() {
    for name in ["github-pat", "slack-bot-token"] {
        let key = value(name);
        for (before, after) in [
            ("", "를 지우세요"),
            ("", "은"),
            ("「", "」を消す"),
            ("", "。"),
            ("", "."),
            ("", ", and"),
            ("(", ")"),
            ("`", "`"),
            ("**", "**"),
            ("<", "|here>"),
        ] {
            assert_eq!(mask(&format!("x {before}{key}{after}")), format!("x {before}*{after}"));
        }
    }
}

#[test]
fn only_the_value_goes_and_the_rest_of_the_line_stays() {
    let token = value("token");
    for text in [
        "sent `Authorization: Bearer VALUE` to it",
        "E_Bearer VALUE",
        "https://user:VALUE@example.test/path?q=1",
        "fetch https://agent:VALUE@fake-git:3000/a.git failed",
        "https://VALUE@github.com/o/r.git",
        "GITHUB_token=VALUE next",
        "abtoken=VALUE next",
        "9password=VALUE next",
        "Qapi_key=VALUE next",
        "retry with token=VALUE next",
        "{\"id\":\"a1\",\"password\":\"VALUE\",\"name\":\"build\"}",
        "curl \"https://x.test/v1?api_key=VALUE&q=1\"",
        "export API_KEY=VALUE && ls /workspace",
        "api_key=\"VALUE\" ./run.sh",
        "run --api-key='VALUE' --verbose",
        "/v1/jobs?api_key=VALUE&page=2",
        "    password: VALUE\n      at run (native:7:39)",
    ] {
        assert_eq!(mask(&text.replace("VALUE", &token)), text.replace("VALUE", "*"));
    }
}

/// The value goes on where its end is not clear.
#[test]
fn a_value_is_found_where_its_end_is_not_clear() {
    let token = value("long-token");
    for text in [
        "API_KEY=$'VALUE' ./run",
        "API_KEY=\"VALUE\"two\" ./run",
        "API_KEY=VALUE\"two\" ./run",
        "{\"client_secret\": \"VALUE\\\"VALUE\"}",
        "config\npassword:\n  VALUE\nafter",
        "curl -H 'X-Api-Key: VALUE' https://x.test",
        "curl -H 'Authorization: Digest username=\"a\", response=\"VALUE\"'",
        "user: me\npassword: VALUE\n  two\nhost: db",
        "cat <<EOF\npassword: |\n  VALUE\nEOF",
        "echo password=\nVALUE",
        "/workspace/api_key=VALUE.txt",
        "login failed, password: VALUE (twice)",
    ] {
        assert_hides(text, &token);
    }
}

#[test]
fn a_short_password_is_found_behind_a_name_with_a_space() {
    let short = value("password");
    let two = format!("{}-{short}", &short[..6]);
    for name in ["API key", "Secret access key", "private key"] {
        for value in [&short, &two, &value("strong-password")] {
            assert_hides(&format!("{name}=VALUE&region=tokyo"), value);
            for rest in ["", " is ready"] {
                assert_eq!(mask(&format!("{name}={value}{rest}")), format!("{name}=*{rest}"));
            }
        }
    }
    assert_stays("API key=your-key-here");
}

#[test]
fn a_value_is_found_whatever_stands_before_its_name() {
    let short = value("password");
    for before in [
        "Passwords of the new server: see below. ",
        "Tokens used today: 1,234. ",
        "Token for session: ",
        &format!("cookies: a={short};"),
        &format!("tokens={short},"),
    ] {
        for name in ["Password (request id)", "Secret key id", "tokens"] {
            for value in [value("long-token"), value("uuid")] {
                assert_hides(&format!("{before}{name}=VALUE"), &value);
            }
        }
    }
    let text = format!("Secret key id: - VALUE.API_KEY_STAGING:{}' ", value("uuid"));
    assert_hides(&text, &short);
}

#[test]
fn a_value_is_found_beside_one_that_is_none() {
    let key = value("hex-key");
    for none in ["changeme", &value("uuid-of-two-digits")] {
        for rest in ["real one: VALUE", "this is the one: VALUE", "운영 서버의 진짜 값은: VALUE"]
        {
            assert_hides(&format!("api_key = \"{none}\" // {rest}"), &key);
        }
        assert_hides(&format!("password = {none}; this is the new one: VALUE"), &key);
        assert_hides(&format!("api_key: - {none} url: VALUE"), &key);
    }
}

#[test]
fn a_value_is_found_beside_a_reference() {
    let token = value("token");
    for joined in [
        "${API_TOKEN:-VALUE}",
        "${API_TOKEN}VALUE",
        "VALUE${API_TOKEN}",
        "$API_TOKEN-VALUE",
        "<VALUE>",
    ] {
        for place in [
            "Authorization: VALUE",
            "token: VALUE\n",
            "password:\n  VALUE\n",
            "Bearer VALUE",
            "https://ada:VALUE@example.com",
            "https://VALUE@example.com",
        ] {
            assert_hides(&place.replace("VALUE", joined), &token);
        }
    }
}

/// A UUID that a person made up can be a key by its place alone.
#[test]
fn a_uuid_of_few_digits_is_found_in_the_place_of_a_key() {
    let uuid = value("uuid-of-two-digits");
    let login = fake("curl-auth-user", seed());
    for text in [
        "Authorization: Bearer VALUE",
        "https://VALUE@example.com",
        "https://ada:VALUE@example.com",
        &login.text.replace(login.value(), "ada:VALUE"),
    ] {
        let found = find(&text.replace("VALUE", &uuid));
        assert!(found.iter().any(|item| item.class == Class::Key), "{text}");
        assert_hides(text, &uuid);
    }
    assert_hides("password = \"VALUE\"", &uuid.replace('-', ""));
}

/// A value on a line of its own, or cut off from its name in the lines of a log.
#[test]
fn a_value_is_found_in_the_lines_of_a_log() {
    let token = value("hex-key");
    // Only a guess says so where the sign is on the next line.
    let text = format!("password\n= {token}\n");
    assert_ne!(FILTER.find(&text, &FindOptions::default()).unwrap(), []);
    for text in [
        "password:\rVALUE\r",
        "a: b\rpassword: VALUE\rc: d",
        "    at login (password=VALUE) (/app/src/login.ts:12:3)",
        "    at login (/app/password=VALUE/login.ts:12:3)",
        "Authorization: Bearer\nVALUE\n",
        "sent Bearer\n  VALUE\n",
    ] {
        assert_hides(text, &token);
    }
    for text in ["password:\n\n\n", "password:\n\nat run (native:7:39)", "password:\r\n\r\n"] {
        assert_stays(text);
    }
}

#[test]
fn ids_counts_and_settings_beside_a_secret_stay() {
    let (uuid, random) = (value("uuid"), value("token"));
    let far = "an ordinary word ".repeat(7);
    for text in [
        "session: UUID",
        "Request ID: UUID",
        "Token of this very run, request_id: UUID",
        "Tokens for this run (run ID): UUID",
        "Password reset link for the user: UUID",
        "Input tokens: 1,234,567 and output tokens: 89,012",
        "cache_creation_1h_input_tokens: 1234567",
        "max_tokens: 4096, token_count=12, cache_read_input_tokens: 345",
        "Tokens used today: 1,234,567 in session UUID",
        "Tokens used today: 1,234,567 by RANDOM",
        "Tokens of the new server: see session UUID",
        "Tokens of the new server: request_id=UUID",
        &format!("Tokens of the new server: {far}RANDOM"),
        "tokens: 1234567",
        "{\"name\":\"UUID\",\"id\":\"UUID\"}",
        "session UUID on 2026-12-27",
        "commit SHA fixes it",
        "att_UUID req_UUID",
    ] {
        let sha = value("assigned-hex");
        assert_stays(&text.replace("UUID", &uuid).replace("RANDOM", &random).replace("SHA", &sha));
    }
}

#[test]
fn words_addresses_and_code_stay() {
    for text in [
        "API keys: see docs/setup/first-steps.md",
        "Passwords (staging): - ask the team for one",
        "Tokens: - https://example.com/docs/keys",
        "api_key = \"<token>\"",
        "api_key = \"<your-token>\"",
        "Authorization: Bearer $API_TOKEN",
        "https://git.example.com/ada/repo.git?ref=main#L10",
        "https://host.test/r?by=a@b someone@example.test",
        "The token expires in an hour, and the password is asked for again.",
        "비밀번호는 세 번 틀리면 잠깁니다. 토큰을 다시 만드세요.",
        "トークンの有効期限は1時間です。",
        "task-sk E_task-sk risk-assessment-checklist-v2",
        "ghost-writer-sk-note E_ghost_writer_note",
        "max_concurrent_sessions_per_workspace_per_agent_limit",
        "Set the token in Settings > GitHub. The secret is stored encrypted; password: is never \
         shown. Use `Bearer <token>` and sk-<your key>.",
        "Worker output: none",
        "Skipped input=3 rows",
        "message: queued, body: empty, prompt: kept",
        "Error: Invalid input: expected string, received undefined\n    at post (/app/a.ts:269:13)",
    ] {
        assert_stays(text);
    }
    for rest in [
        "see example-org/example-repository#1234 and docs/setup/first-steps.md",
        "- made on 2026-12-27T10:00:00Z by release-2.14.0",
        "read https://example.com/docs/keys?page=2 first",
        "call session.updatedAt.toISOString() or sha256HashOf(input)",
        "set PUBLIC_BASE_URL and MAX_TURN_COST_USD",
        &format!("{}{}", "An ordinary line.\n".repeat(80), value("token")),
    ] {
        assert_stays(&format!("API key: ask the team for one.\n\n{rest}"));
    }
}

#[test]
fn a_sentence_about_a_secret_stays() {
    let subjects = [
        "The token",
        "Your password",
        "An API key",
        "토큰은",
        "비밀번호를",
        "API 키가",
        "トークンは",
        "パスワードを",
        "max_tokens",
        "token_count",
        "The secret name",
        "`access_token`",
    ];
    let ends = [
        "expires in 30 minutes.",
        "is set in the settings: open Connections.",
        "= the one from step 2",
        "만료되면 다시 만듭니다.",
        "바꾸려면 설정을 여세요.",
        "期限が切れます。",
        "を変更してください。",
        "was 4096 before 2026-12-27.",
        "needs the scope sessions:write",
        "goes in $API_TOKEN, not in the file.",
    ];
    let sentences = |subject: &str| ends.map(|end| format!("{subject} {end}"));
    for between in [" ", "\n", "\n- "] {
        for first in subjects {
            for next in subjects {
                let all = [sentences(first), sentences(next)].concat();
                assert_stays(&all.join(between));
            }
        }
    }
}

/// Such a value is no reason to stop a text.
#[test]
fn a_value_far_from_its_name_is_no_key() {
    let found = find(&format!("token: see below.\n\n{}", value("hex-key")));
    let [item] = &found[..] else { panic!("{found:#?}") };
    assert_eq!((item.line, item.class), (3, Class::Assigned));
}
