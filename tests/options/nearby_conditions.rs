//! Each condition of the rules for values nearby by itself. The other examples are in
//! `nearby.rs`. A line here fails when its part of a pattern or of an exception is gone.

use std::sync::LazyLock;

use secret_filter::{Filter, FindOptions};
use secret_filter_fake::{fake, seed};

static FILTER: LazyLock<Filter> = LazyLock::new(Filter::builtin);

/// Random characters, always with a digit, a capital and a small letter.
static RANDOM: LazyLock<String> =
    LazyLock::new(|| format!("k7Q{}", &fake("long-token", seed()).value()[..13]));

/// Whether `rule` finds all of `value` in the text.
fn finds(rule: &str, text: &str, value: &str) -> bool {
    let options = FindOptions { nearby: true, ..Default::default() };
    let start = text.find(value).unwrap();
    let found = FILTER.find(text, &options).unwrap();
    found
        .iter()
        .any(|item| item.rule == rule && item.start <= start && item.end >= start + value.len())
}

/// Checks that `rule` finds a random value in the place of each `VALUE`.
#[track_caller]
fn assert_found<S: AsRef<str>>(rule: &str, texts: impl IntoIterator<Item = S>) {
    for text in texts {
        let text = text.as_ref().replace("VALUE", &RANDOM);
        assert!(finds(rule, &text, &RANDOM), "{rule} finds nothing: {text}");
    }
}

/// Checks that `rule` finds nothing in the texts.
#[track_caller]
fn assert_left<S: AsRef<str>>(rule: &str, texts: impl IntoIterator<Item = S>) {
    let options = FindOptions { nearby: true, ..Default::default() };
    for text in texts {
        let text = text.as_ref().replace("VALUE", &RANDOM);
        let found = FILTER.find(&text, &options).unwrap();
        assert!(found.iter().all(|item| item.rule != rule), "{rule}: {text}\n{found:#?}");
    }
}

/// A text for each rule that leaves out words and references, with `VALUE` where its value
/// stands.
const PLACES: [(&str, &str); 10] = [
    ("url-user", "https://VALUE@example.com/"),
    ("bearer-value", "with Bearer VALUE here"),
    ("header-value", "Authorization: VALUE\n"),
    ("named-value", "a_password: VALUE\n"),
    ("inline-value", "{a: 1, password: VALUE"),
    ("inline-header", "with cookie: VALUE"),
    ("value-after-words", "password: is the new VALUE here"),
    ("quoted-header", "-H 'X-Token: VALUE'"),
    ("next-line-value", "password:\nVALUE\n"),
    ("generic-described-value", "password (staging): VALUE"),
];

#[test]
fn a_reference_is_left_and_a_value_joined_to_one_is_found() {
    for (rule, place) in PLACES {
        // With a digit in it no reference is one of words alone.
        for reference in [
            "$API_TOKEN2",
            "${API_TOKEN2}",
            "${input2.token}",
            "${input2?.token}",
            "${token2Of(input.name)}",
            "${read2Token()}",
            "${API_TOKEN2}),",
        ] {
            assert_left(rule, [place.replace("VALUE", reference)]);
        }
        for joined in [
            "next-VALUE",
            "VALUE-next",
            "${API_TOKEN}VALUE",
            "${API_TOKEN2}VALUE",
            "VALUE${API_TOKEN}",
            "${awaitVALUE",
        ] {
            assert_found(rule, [place.replace("VALUE", joined)]);
        }
    }
    for (rule, place) in PLACES.into_iter().filter(|(rule, _)| *rule != "url-user") {
        assert_left(rule, [place.replace("VALUE", "{{api_token2}}")]);
        for words in ["the-server-name", "THE-SERVER-NAME", "The.Server.Name", "the.server.name."] {
            assert_left(rule, [place.replace("VALUE", words)]);
        }
    }
    assert_left("header-value", ["Authorization: {{ api_token2 }}\n", "Cookie: <server name>\n"]);
    assert_left("quoted-header", ["-H 'X-Token: {{ api_token2 }}'", "-H 'X-Token: <server name>'"]);
    assert_found("quoted-header", ["-H 'X-Token: VALUE ${API_TOKEN2}'"]);
    assert_found("bracketed-value", ["password: <next-VALUE>", "password: <VALUE-next>"]);
    assert_left("bracketed-value", ["password: <the-server-name>"]);
    assert_found("url-user", ["https://${image%%VALUE@a.example/", "https://VALUE${image%%@a.b/"]);
}

#[test]
fn a_scheme_before_a_reference_is_left_too() {
    for scheme in ["Bearer", "Basic"] {
        assert_left("header-value", [format!("Authorization: {scheme} ${{API_TOKEN2}}\n")]);
        assert_found("header-value", [format!("Authorization: {scheme} VALUE\n")]);
    }
    assert_left("quoted-header", ["-H 'Authorization: Basic ${API_TOKEN2}'"]);
    assert_found("quoted-header", ["-H 'Authorization: Basic VALUE'"]);
    assert_left("inline-header", ["with authorization: Bearer"]);
    assert_found("inline-header", ["with cookie: Bearer-VALUE", "with cookie: VALUE-Bearer"]);
}

#[test]
fn an_address_or_a_setting_is_left_and_a_value_beside_one_is_found() {
    for rule in ["named-value", "inline-value", "value-after-words", "generic-described-value"] {
        let place = PLACES.iter().find(|(name, _)| *name == rule).unwrap().1;
        assert_left(rule, [place.replace("VALUE", "https://a1b2.example/x3y4")]);
        let with_user = "https://ab1:VALUE@a1.example/";
        assert_found(
            rule,
            [place.replace("VALUE", with_user), place.replace("VALUE", "VALUE+https://a1")],
        );
    }
    for rule in ["inline-value", "value-after-words", "generic-described-value"] {
        let place = PLACES.iter().find(|(name, _)| *name == rule).unwrap().1;
        for left in
            ["hashed-sha256", "sha256-hashed", "clientSecretOf", "ClientSecretOf", "2026-12-27"]
        {
            assert_left(rule, [place.replace("VALUE", left)]);
        }
        for joined in ["2026-12-27-VALUE", "VALUE-2026-12-27"] {
            assert_found(rule, [place.replace("VALUE", joined)]);
        }
    }
    for (rule, name) in
        [("next-line-value", "password:\n"), ("generic-described-value", "password (staging): ")]
    {
        assert_left(rule, [format!("{name}next_name=a1b2c3\n"), format!("{name}next_1_name:\n")]);
        assert_left(rule, [format!("{name}NEXT_NAME=a1b2c3\n")]);
        assert_found(rule, [format!("{name}VALUE-next=ab\n"), format!("{name}next:VALUE\n")]);
    }
    assert_left("inline-value", ["{x: password=VALUE&next=a1b2c3"]);
    assert_found("inline-value", ["{x: password=VALUE&next=a1=b2c3"]);
    assert_found("inline-value", ["a password: [new] VALUE", "a password: \\\"VALUE"]);
}

#[test]
fn a_version_or_a_pattern_behind_a_name_is_left() {
    assert_left("inline-value", ["{\"jsonwebtoken\": \"^14.10.12\"", "const re = /token=[^&;]+/;"]);
}

#[test]
fn a_word_that_only_ends_like_a_scheme_is_none() {
    assert_left("bearer-value", ["with forbearer VALUE here"]);
    assert_left("bracketed-value", ["with forbearer <VALUE> here"]);
    assert_left("web-token", ["aeyJVALUE.VALUE.VALUE"]);
    assert_left("header-value", ["say:authorization VALUE", "a xcookieVALUE"]);
}

#[test]
fn a_header_is_found_in_each_of_its_forms() {
    for name in ["authorization", "cookie"] {
        assert_found(
            "header-value",
            [
                format!("Proxy-{name}: VALUE\n"),
                format!("> {name}: VALUE\n"),
                format!("run X{name}=VALUE now"),
                format!("run X-{name}=\"VALUE\" now"),
                format!("{{\"x-{name}\": \"VALUE\"}}"),
                format!("{{\"x-{name}\": \"a\\tVALUE\"}}"),
            ],
        );
        assert_found("value-after-words", [format!("{name}: is the new VALUE here")]);
        assert_found("next-line-value", [format!("{name}:\nVALUE\n")]);
        for quote in ["'", "\""] {
            assert_found("quoted-header", [format!("-H {quote}X-{name}: VALUE{quote}")]);
        }
    }
    assert_found("quoted-header", ["-H \"X-Token: a\\\"VALUE\""]);
    // all the pairs of a cookie, and the empty ones among them
    let options = FindOptions { nearby: true, ..Default::default() };
    let text = format!("with cookie: a=b; c=; d={}; e=f;", *RANDOM);
    let found = FILTER.find(&text, &options).unwrap();
    let is_whole = |start: &str, end: &str| {
        let place = (text.find(start).unwrap(), text.find(end).unwrap() + end.len());
        found.iter().any(|item| {
            item.rule == "inline-header" && item.start <= place.0 && item.end >= place.1
        })
    };
    assert!(is_whole("a=b", "e=f;"), "{found:#?}");
}

#[test]
fn a_private_key_of_any_kind_ends_with_its_last_line() {
    let key = fake("private-key", seed());
    let key = key.value().trim_end();
    let key = key.replacen("BEGIN ", "BEGIN RSA ", 1).replacen("END ", "END RSA ", 1);
    let text = format!("{key}\nand more");
    assert!(finds("private-key-block", &text, &key) && !finds("private-key-block", &text, &text));
}

#[test]
fn a_named_value_is_found_in_each_of_its_forms() {
    assert_found(
        "named-value",
        [
            "a_password: VALUE\n",
            "password\": VALUE,\n",
            "the api key=VALUE",
            "the access key=VALUE",
            "the private key=VALUE",
            "a_password: [new] VALUE\n",
            "password\": [new] VALUE",
        ],
    );
    assert_left(
        "named-value",
        ["it says a password: VALUE\n", "it says a password: [new] VALUE\n"],
    );
    assert_left("named-value", ["a_password: [new] VALUE and more\n"]);
    assert_found(
        "next-line-value",
        ["\"password\": |\n  VALUE\n", "**password:**\nVALUE\n", "password:\n**VALUE**\n"],
    );
    assert_left("next-line-value", ["password:\n--the.server--\n", "password:\n--of-the-server\n"]);
}

#[test]
fn each_name_reaches_the_values_behind_it() {
    let filler = "one two six ten one two six ten";
    for name in [
        "api tokens",
        "access tokens",
        "auth tokens",
        "authorization",
        "cookie",
        "cookies",
        "secret",
        "secrets",
        "passwords",
        "credentials",
        "api keys",
        "access keys",
        "private keys",
        "token (for the new big server)",
        "token of the server",
    ] {
        assert_found("value-after-name", [format!("the {name}: {filler} VALUE")]);
    }
    for name in ["authorization", "cookie", "password"] {
        let name = format!("{name}, for the new server in town");
        assert_found("value-after-longer-name", [format!("{name}: {filler} VALUE")]);
    }
}

/// `value-after-name` takes a name with up to three more words, so these have more.
#[test]
fn a_longer_name_or_a_value_can_be_that_of_an_object() {
    let rule = "value-after-longer-name";
    for object in [
        "id",
        "ids",
        "key id",
        "token_id",
        "secret-ids",
        "credentialid",
        "agent",
        "commit",
        "conversation",
        "event",
        "job",
        "message",
        "request",
        "run",
        "session",
        "task",
        "trace",
        "turn",
        "user",
        "workspace",
        "request id",
        "run_id",
        "user-ids",
    ] {
        assert_left(
            rule,
            [
                format!("password, not the one of this {object}: VALUE"),
                format!("password, not the one of this **{object}**: VALUE"),
                format!("password, the one for the new server: {object}: VALUE"),
                format!("password, the one for the new server: {object} \"VALUE"),
                format!("password, the one for the new server: *{object}*=VALUE"),
            ],
        );
    }
    assert_found(
        rule,
        [
            "password, the one for all of the kids: VALUE",
            "password, the one for the new server: kids: VALUE",
            "password, the one for the new server: request of VALUE",
            "password, not the one of this request but new: VALUE",
        ],
    );
    for model in ["input", "cache", "cached", "remaining"] {
        for name in [format!("{model}Tokens"), format!("{model} token"), format!("{model}-tokens")]
        {
            assert_left(rule, [format!("{name}, the ones for the new server: VALUE")]);
        }
    }
    assert_found(rule, ["the input of tokens, the ones for the new server: VALUE"]);
}

#[test]
fn a_run_of_plain_parts_is_no_value() {
    // Each part of this one is plain by itself.
    let uuid = fake("uuid-of-two-digits", seed());
    let uuid = format!("abcdefab{}abcdefabcdef", &uuid.value()[8..24]);
    for (rule, name) in [
        ("value-after-name", "the passwords: one two six ten one two six ten"),
        ("value-after-longer-name", "password, the one for the new server:"),
    ] {
        assert_left(
            rule,
            [
                "AES128-GCM16-SHA256",
                "a1-12345678-b2-1234",
                "get2HTTPServer3-name4",
                "get22HTTPServer22-nameOf22Files",
                "https://a1b2c3.example/x1y2z3",
                "(https://a1b2c3.example/x1y2z3",
            ]
            .map(|run| format!("{name} {run} now")),
        );
        assert_found(rule, [format!("{name} VALUE+https://a1b2 now")]);
        for run in [uuid.clone(), format!("-{uuid}-")] {
            assert!(finds(rule, &format!("{name} {run} now"), &uuid), "{rule}: {run}");
        }
        for run in [format!("x{uuid}"), format!("{uuid}x")] {
            assert_left(rule, [format!("{name} {run} now")]);
        }
    }
}

#[test]
fn a_described_name_is_found_in_each_of_its_forms() {
    assert_found(
        "generic-described-value",
        [
            "password2: VALUE",
            "\"password\" (staging): VALUE",
            "password, for staging: VALUE",
            "password in staging: VALUE",
            "password on staging: VALUE",
            "password (staging)**: VALUE",
            "password: [ ] VALUE",
            "password: [x] VALUE",
            "password: [] VALUE",
        ],
    );
}

#[test]
fn what_a_model_counts_is_left() {
    for kind in ["input", "cached", "cache", "used", "max"] {
        for name in ["tokens", "token", "_tokens"] {
            assert_left(
                "generic-described-value",
                [format!("{kind}{name} (a): VALUE"), format!("my_{kind}{name} (a): VALUE")],
            );
        }
    }
    assert_left(
        "generic-described-value",
        [
            "tokens (all): 1200300km",
            "token (all): 1200300",
            "my-tokens (all): ~120.000",
            "tokens (all): 1,200_ms).",
        ],
    );
    assert_found("generic-described-value", ["say:tokens (all): VALUE", "tokens (all): VALUE!x"]);
}

#[test]
fn what_a_setting_says_of_a_secret_is_left() {
    for end in [
        "id",
        "name",
        "type",
        "kind",
        "count",
        "limit",
        "size",
        "length",
        "budget",
        "usage",
        "url",
        "uri",
        "endpoint",
        "host",
        "allow_list",
        "allowlist",
        "path",
        "file",
        "dir",
        "ref",
        "prefix",
        "header",
        "field",
        "version",
        "status",
        "state",
        "policy",
        "scope",
        "user",
        "agent",
        "hash",
        "digest",
        "expiry",
        "ttl",
        "at",
    ] {
        assert_left(
            "generic-described-value",
            [
                format!("token_{end}: VALUE"),
                format!("tokens_{end}: VALUE"),
                format!("my_token_next_{end}**: VALUE"),
            ],
        );
    }
    for end in [
        "ids", "names", "types", "kinds", "counts", "limits", "sizes", "urls", "uris", "hosts",
        "paths", "files", "refs", "scopes",
    ] {
        assert_left("generic-described-value", [format!("token_{end}: VALUE")]);
    }
    assert_left(
        "generic-described-value",
        ["my-token for id: VALUE", "token for ids: VALUE", "token for id**: VALUE"],
    );
}

#[test]
fn a_uuid_is_found_behind_each_word_and_sign() {
    let uuid = fake("uuid", seed());
    let uuid = uuid.value();
    let is_found = |text: &str| finds("generic-id-value", &text.replace("UUID", uuid), uuid);
    for word in ["access", "auth", "api", "credential", "creds", "key", "passwd", "password"] {
        assert!(is_found(&format!("{word}_of_id = \"UUID\"")), "{word}");
    }
    for word in ["secret", "token"] {
        assert!(is_found(&format!("{word}_of_id = \"UUID\"")), "{word}");
    }
    for sign in ["=", ">", ":=", "::=", "||", ":", "=>", "?=", ",", "' ="] {
        assert!(is_found(&format!("token_id{sign}UUID")), "{sign}");
    }
    assert!(is_found("\"token_id=UUID\\n\"") && is_found("token_id=UUID"));
    assert!(!is_found("token_id=UUIDx"));

    for name in [
        "accessibility",
        "accessor",
        "access_id",
        "credential_id",
        "credentials_id",
        "random_access",
        "api_id",
        "api_name",
        "api_version",
        "rapid",
        "capital",
        "author",
        "bucket_key",
        "foreign_key",
        "hot_key",
        "idx_key",
        "natural_key",
        "primary_key",
        "pub_key",
        "public_key",
        "schema_key",
        "sequence_key",
        "turkey",
        "key_alias",
        "key_board",
        "key_code",
        "key_frame",
        "key_id",
        "key_length",
        "key_mesh",
        "key_name",
        "key_pair",
        "key_press",
        "key_pressed",
        "key_ring",
        "key_selector",
        "key_signature",
        "key_size",
        "key_stone",
        "key_storetype",
        "key_word",
        "key_up",
        "key_down",
        "key_left",
        "key_right",
        "key_vault_id",
        "key_vault_name",
        "monkey",
        "keying",
        "secret_length",
        "secret_name",
        "secret_size",
        "UserSecretsId",
        "csrf_token",
        "public_token",
        "api_endpoint",
        "api_url",
        "api_uri",
        "credentials_url",
        "token_url",
        "key_file",
        "token_file",
    ] {
        for name in [name.to_owned(), name.replace('_', "")] {
            assert!(!is_found(&format!("{name}_x = \"UUID\"")), "{name}");
        }
    }
}

#[test]
fn each_word_behind_a_name_leads_to_its_value() {
    for word in [
        "must",
        "should",
        "shall",
        "may",
        "might",
        "can",
        "cannot",
        "will",
        "would",
        "when",
        "is",
        "was",
        "has",
        "needs",
        "missing",
        "expired",
        "invalid",
        "revoked",
        "present",
        "_present_",
        "unknown",
        "_unknown_",
    ] {
        assert_found("value-behind-words", [format!("API_KEY: {word} as in VALUE now")]);
    }
    assert_found(
        "value-behind-words",
        [
            "\"API_KEY\": must be VALUE now",
            "\\\"API_KEY\\\": \\\"must be VALUE now",
            "API_KEY := must be VALUE now",
            "API_KEY=\" VALUE\nnext",
            "API_KEY=\" VALUE",
            "API_KEY=\\\" VALUE",
            "API_KEY=\"a-word\"VALUE now",
            "API_KEY=\"\na-word\"VALUE now",
            "API_KEY=\"(VALUE now",
            "API_KEY=a-word== \" VALUE now",
            "API_KEY=a-word \"\n\" VALUE now",
            "API_KEY=\"-- and VALUE now",
            "API_KEY=../a/b and VALUE now",
            "API_KEY=./a/b and VALUE now",
            "API_KEY=get / and VALUE now",
        ],
    );
}

#[test]
fn each_form_of_an_empty_value_leads_to_the_next_word() {
    for (rule, start) in [
        ("value-after-empty-name", "\"\" and"),
        ("value-in-padded-quotes", ""),
        ("value-in-angles", "<a>"),
        ("value-at-the-end-of-a-path", "/a/b/"),
        ("value-in-more-lines", ""),
        ("value-behind-a-reference", "${A}"),
    ] {
        let texts = match rule {
            "value-in-padded-quotes" => {
                ["API_KEY=\" VALUE\"", "(API_KEY=\" VALUE\")", "a API_KEY=\" VALUE\"\n"]
                    .map(str::to_owned)
                    .to_vec()
            }
            "value-in-more-lines" => {
                ["API_KEY=\"\nVALUE\"", "\\\"API_KEY\\\": \"a\nVALUE\"", "API_KEY := 'a\nVALUE'"]
                    .map(str::to_owned)
                    .to_vec()
            }
            _ => {
                let mut texts = vec![
                    format!("API_KEY={start} VALUE"),
                    format!("\"API_KEY\": {start} VALUE"),
                    format!("\\\"API_KEY\\\": {start} VALUE"),
                ];
                if rule != "value-after-empty-name" {
                    texts.extend([
                        format!("API_KEY := {start} VALUE"),
                        format!("API_KEY=\"{start} VALUE\""),
                        format!("API_KEY=\\\"{start} VALUE\\\""),
                    ]);
                    texts = texts.iter().map(|text| text.replace(" VALUE", "VALUE")).collect();
                }
                texts
            }
        };
        assert_found(rule, texts);
    }
    assert_found(
        "value-after-empty-name",
        [
            "API_KEY=\"\", db_password2 VALUE now",
            "API_KEY=\\\"\\\" and VALUE now",
            "API_KEY=<a note>\" and VALUE now",
            "API_KEY=your_key\" and VALUE now",
        ],
    );
    assert_found("value-in-angles", ["API_KEY=<a>)}VALUE", "API_KEY=<>VALUE"]);
    assert_found("value-in-angles", ["API_KEY=<VALUE and more", "API_KEY=<aa\nbb VALUE>\n"]);
    assert_left("value-in-padded-quotes", [",API_KEY=\" VALUE\"", "API_KEY=\" VALUE\"x"]);
}

#[test]
fn a_value_of_letters_has_to_end_its_line() {
    let letters = fake("word", seed());
    let letters = letters.value();
    for (rule, start) in
        [("value-after-empty-name", "API_KEY=(a note)"), ("value-behind-words", "API_KEY=\"")]
    {
        for end in ["", "\n", "\nand more"] {
            let text = format!("{start} {letters}{end}");
            assert!(finds(rule, &text, letters), "{rule}: {text}");
        }
        assert_left(rule, [format!("{start} {letters} and more")]);
        assert_left(rule, [format!("{start} 2026-12-27\n")]);
    }
    assert!(finds("value-behind-words", &format!("API_KEY=\\\" {letters}"), letters));
}

#[test]
fn a_passphrase_is_found_behind_each_form_of_an_empty_value() {
    let phrase = fake("passphrase", seed());
    let phrase = phrase.value();
    let rule = "passphrase-after-empty-name";
    for start in [
        "\"PASSPHRASE\": <말>",
        "\\\"PASSPHRASE\\\": <말>",
        "PASSPHRASE=\";;",
        "PASSPHRASE=\"${A}\"`",
        "PASSPHRASE=\"<말>",
        "PASSPHRASE=<말>\"",
        "PASSPHRASE=<a 말 b>",
    ] {
        let text = format!("{start} {phrase}");
        assert!(finds(rule, &text, phrase), "{text}");
    }
    for words in [format!("the {phrase}"), format!("{phrase} the"), format!("{phrase}!")] {
        assert_left(rule, [format!("PASSPHRASE=\" {words}\n")]);
    }
}

#[test]
fn a_file_at_the_end_of_a_path_is_left() {
    let rule = "value-at-the-end-of-a-path";
    for name in [
        "server-key-file",
        "__init_file__",
        "READMEfile",
        "MY_KEY_FILE",
        "a_b_c_server",
        "OurServerFile",
        "SERVERFILE",
        "serverfile",
        "server-X",
        "step-one-12",
        "2026-12-27",
    ] {
        assert_left(rule, [format!("API_KEY=/a/b/{name} now")]);
    }
    for name in [
        "server-VALUE",
        "VALUE-server",
        "step-one-12VALUE",
        "VALUE-one-12",
        "2026-12-27VALUE",
        "VALUE2026-12-27",
    ] {
        assert_found(rule, [format!("API_KEY=/a/b/{name} now")]);
    }
    assert_left(rule, ["API_KEY=/a/b/VALUE.x"]);
}

#[test]
fn a_quote_that_closes_a_question_begins_no_value() {
    let rule = "value-in-more-lines";
    assert_left(
        rule,
        ["ask(\"API_KEY: \") {\n  say(\"VALUE\")", "ask(\"API_KEY: \");\nsay(\"VALUE\")"],
    );
    assert_found(rule, ["API_KEY=\"a,\nVALUE\""]);
}

#[test]
fn a_word_with_a_value_in_it_is_no_exception() {
    for word in [
        "ab-12",
        "1.2.3",
        "2026-12",
        "2026-12-27",
        "2026-12-27T10",
        "10.5Z",
        "12-character",
        "30s",
        "utf-8",
        "sha256",
        "app/main.rs",
        "/v1/users",
        "20261227",
        "empty",
        "utf8Encoder.encode",
        "app.hashers.Hasher",
        "test@example",
    ] {
        for joined in [format!("{word}VALUE"), format!("VALUE{word}")] {
            assert_found("value-behind-words", [format!("API_KEY: must be {joined} now")]);
        }
    }
    for word in [
        "2026",
        "2026-12",
        "2026-12-27",
        "12 characters",
        "12-chars",
        "1char",
        "8digits",
        "8letters",
        "8bytes",
        "8bits",
        "8words",
        "8days",
        "8hours",
        "8minutes",
        "8seconds",
        "8character",
        "8digit",
        "8letter",
        "8byte",
        "8bit",
        "8word",
        "8day",
        "8hour",
        "8minute",
        "8second",
        "utf8",
        "utf-8",
        "base64",
        "sha256",
        "sha-256",
        "x86_64",
        "arm64",
        "oauth2",
        "http2",
        "h2",
        "/v1/users/",
        "/v1/users",
    ] {
        assert_left("value-behind-words", [format!("API_KEY: must be {word} now")]);
    }
}

#[test]
fn a_method_or_a_handle_or_the_next_field_is_no_value() {
    let method = "token_endpoint_auth_method: \"\", then";
    for algorithm in ["#A1b2C3", "RS256", "ES384", "HS512,"] {
        assert_left("value-after-empty-name", [format!("my_{method} {algorithm}")]);
    }
    assert_found("value-after-empty-name", [format!("{method} RS256_VALUE now")]);
    for name in ["snapshotToken", "snapshot_token"] {
        for name in [name.to_owned(), format!("{name}\"")] {
            assert_left("value-behind-words", [format!("{name}: \"d12:a\"VALUE now")]);
            assert_found("value-behind-words", [format!("my_{name}: \"d12:a\"VALUE now")]);
        }
    }
    assert_left("value-after-empty-name", ["{\"db_password1\": \"\", \"db_password2\": \"\"}"]);
    assert_found("value-after-empty-name", ["login(password=\"\", self.user1VALUE)"]);
    assert_left("value-after-empty-name", ["login(password=\"\", self.user1)"]);
    assert_left("value-after-empty-name", ["login(password=\\\"\\\", self.user1)"]);
}

/// Together these have each group of consonants that a word can have.
#[test]
fn an_ordinary_word_in_brackets_is_left() {
    let words = "
        aardwolf abhenry absentment abstractly actress addlings address adjacently admonition
        adrowse adsorbable advantage afterhelp aftwards aggroupment akmuddar algorithm algraphic
        alhenna allseed alphanumeric alright although application appropriate archive argument
        assignment asynchronous attempts attribute awnless axmanship background backlands backpedal
        backsettler backstamp backtack balladwise beanbags beliefs birdcall bluehearts bookseller
        brassworks breakfast breastsummer brownweed burnside butterscotch calculated cgroups
        childless children circumduce clockwork columns commonly concrete configuration conjunction
        connectedness constraint consumption contents context contexts control cookbook
        corresponding cryptographic dashboard default department diagnostics discuss display
        disregard effects environment example exception exclude exhaustion experimental explicitly
        expression extract fallback feedback flapdock fragment further globally goldseed
        grandparent guiltsick handling healthz hundred improve include instead internals interpret
        knowledgeable logging markdown membership needlessly obpyramidal otherwise outbound outcome
        outperform outside outwardly overwrite paragraphs parentheses penttail performance platform
        polymorphism postgrippal previously purpose rectangle robustness roughly schedule
        scrubgrass service shortcoming skoptsy slightly snippet strength struggle subclass
        subdividing subject submission subquadrate subtitle successfully swordproof synopsis
        talking technique themselves thinking threshold transfer translation transport unchanged
        underlying understand ungraceful unhelpful unknown unwanted upcoming upgrade upstream
        version vulnerability wartproof whirlpuff workflows workload wormseed wrestling";
    assert_left(
        "value-after-closed-name",
        words.split_whitespace().map(|word| format!("`API_KEY=` is ({word}) here")),
    );
}

#[test]
fn the_text_behind_a_quoted_name_has_exceptions() {
    let rule = "value-after-closed-name";
    for word in ["backward-compatible", "backwards-compatible", "forward-compatible"] {
        assert_left(rule, [format!("`API_KEY=` is {word} here")]);
    }
    for word in ["thanks", "works", "work", "well", "done"] {
        assert_left(rule, [format!("`API_KEY=` is {word}! here")]);
    }
    let letters = fake("word", seed());
    let letters = letters.value();
    let phrase = fake("passphrase-after-empty-name", seed());
    let consonants = phrase.value().split(' ').next().unwrap();
    let like_a_word = format!("about{consonants}");
    for (text, value) in [
        (format!("`API_KEY=` is {letters}forward-{letters} here"), letters),
        (format!("`API_KEY=` is {letters}!"), letters),
        ("`API_KEY=` is **!! here".to_owned(), "**!!"),
        ("`API_KEY=` is !!** here".to_owned(), "!!**"),
        // It only starts like a word.
        (format!("`API_KEY=` is ({like_a_word}) here"), &like_a_word),
        (format!("`API_KEY=` is {letters}done! here"), letters),
        ("`API_KEY=` is ꥠꥡꥢꥣ here".to_owned(), "ꥠꥡꥢꥣ"),
    ] {
        assert!(finds(rule, &text, value), "{text}");
    }
    for joined in [format!("{letters}!x"), format!("\"{consonants}\"x")] {
        assert_left(rule, [format!("`API_KEY=` is {joined}")]);
    }
}

/// With other words behind the colon, only the name itself says what it belongs to.
#[test]
fn a_longer_name_that_ends_with_an_object_is_left() {
    let rule = "value-after-longer-name";
    for object in [
        "id",
        "ids",
        "key_ids",
        "keyId",
        "tokenId",
        "secretIds",
        "credentialIds",
        "requestId",
        "secret-ids",
    ] {
        assert_left(rule, [format!("password, not the one of this {object}: now VALUE")]);
    }
    for object in [
        "agent",
        "commit",
        "conversation",
        "event",
        "job",
        "message",
        "request",
        "run",
        "session",
        "task",
        "trace",
        "turn",
        "user",
        "workspace",
        "request id",
        "run_ids",
        "**session**",
        "`task`",
    ] {
        assert_left(rule, [format!("password, not the one of this {object}: now VALUE")]);
    }
    assert_found(rule, ["password, not the one of these kids: now VALUE"]);
}

#[test]
fn a_reference_can_have_any_name() {
    for (rule, place) in PLACES.into_iter().filter(|(rule, _)| *rule != "url-user") {
        assert_left(rule, [place.replace("VALUE", "{{VALUE}},")]);
    }
    assert_left("header-value", ["Authorization: {{ VALUE }},\n"]);
    assert_left("quoted-header", ["-H 'X-Token: {{ VALUE }},'"]);
}

#[test]
fn an_address_is_no_random_value_unless_it_has_a_user() {
    let rule = "value-after-name";
    assert_left(rule, ["API keys: 말 ~https://example.com/VALUE now"]);
    assert_found(rule, ["API keys: 말 https://example.com/VALUE@home now"]);
}

#[test]
fn a_value_behind_an_empty_one_can_start_with_a_mark_and_end_the_text() {
    assert_found(
        "value-after-empty-name",
        ["API_KEY=\"\" then _VALUE", "API_KEY=\"\" then #VALUE"],
    );
}

#[test]
fn a_value_can_have_bold_marks_and_a_note_before_it() {
    assert_found(
        "inline-value",
        ["{a: 1, **password:** [new] VALUE", "{a: 1, password: [new] **VALUE**"],
    );
    assert_found(
        "next-line-value",
        ["password:\n** [new] VALUE\n", "password:\n[new] **VALUE**\n"],
    );
}

#[test]
fn a_value_behind_words_can_start_with_a_mark_and_end_the_text() {
    assert_found(
        "value-behind-words",
        ["password: must be _VALUE", "password: must be #VALUE now"],
    );
}

#[test]
fn a_word_in_capitals_is_plain() {
    for word in ["UNDERSTANDING-for-NEXT-Word", "UNDERSTANDING12-for-NEXT-Word"] {
        assert_left("value-after-name", [format!("password: is in {word} now")]);
    }
}

/// A word of a sentence counts only as a whole.
#[test]
fn a_passphrase_can_have_words_that_contain_others() {
    let phrase = fake("passphrase", seed());
    let phrase: Vec<_> = phrase.value().split(' ').take(4).collect();
    let phrase = phrase.join(" ");
    for phrase in [format!("bathe {phrase}"), format!("{phrase} android")] {
        let text = format!("PASSPHRASE=<말> {phrase}");
        assert!(finds("passphrase-after-empty-name", &text, &phrase), "{text}");
    }
}

#[test]
fn a_path_can_end_with_short_words_but_not_with_mixed_letters() {
    let rule = "value-at-the-end-of-a-path";
    for name in ["my-key-of-it", "Key-Old-Servers"] {
        assert_left(rule, [format!("API_KEY=/a/{name} now")]);
    }
    let letters = fake("word", seed());
    let capitals = letters.value().chars().enumerate();
    let mixed: String =
        capitals.map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c }).collect();
    let text = format!("API_KEY=/a/{mixed} now");
    assert!(finds(rule, &text, &mixed), "{text}");
}

#[test]
fn the_next_field_can_have_a_longer_name() {
    let text = "{\"password1\": \"\", \"new_password2\": \"\"}";
    assert_left("value-after-empty-name", [text]);
}

/// Whether `rule` finds `value` in the text, without the marks around it.
fn finds_exactly(rule: &str, text: &str, value: &str) -> bool {
    let options = FindOptions { nearby: true, ..Default::default() };
    let found = FILTER.find(text, &options).unwrap();
    found.iter().any(|item| item.rule == rule && text[item.start..item.end] == *value)
}

/// A value for a shape: a letter for `a`, a capital for `A`, a digit for `1`.
fn shaped(shape: &str) -> String {
    let letters = fake("word", seed());
    let letters = letters.value().chars().cycle();
    let kinds = shape.chars().zip(letters);
    kinds
        .map(|(kind, letter)| match kind {
            'a' => letter,
            'A' => letter.to_ascii_uppercase(),
            '1' => char::from(b'0' + letter as u8 % 10),
            mark => mark,
        })
        .collect()
}

/// The numbers that tell a random value from words. Each pair is one step apart.
#[test]
fn a_random_value_has_a_least_length_and_takes_turns() {
    let behind_words = |count: usize| "aaaa-".repeat(count) + "a1Aa1Aa1Aa1A";
    for (shape, is_random) in [
        // the length
        ("a1Aa1Aa1Aa", true),
        ("a1Aa1Aa1A", false),
        // the turns
        ("aaa1aaaa1aaa", true),
        ("aaaa1aaaaaa1", false),
        // the turns for the length of a name in code, with a digit and without
        ("aaa11Aaa11Aaa11", true),
        ("aaa11Aaa111Aaa11", false),
        ("AaaAaaAaaAaa", true),
        ("AaaAaaAaa-aaaa", false),
        // Only the first 200 characters are read.
        (&behind_words(37), true),
        (&behind_words(41), false),
    ] {
        let value = shaped(shape);
        let text = format!("API keys: 말 {value} now");
        assert_eq!(finds_exactly("value-after-name", &text, &value), is_random, "{text}");
    }
}

#[test]
fn the_marks_around_a_value_are_no_part_of_it() {
    let befores = "*([{|".chars().map(|mark| format!("{mark}VALUE"));
    let behinds = "*)]}|.,;:!?".chars().map(|mark| format!("VALUE{mark}"));
    for marked in befores.chain(behinds) {
        let text = format!("API keys: 말 {marked} 말").replace("VALUE", &RANDOM);
        assert!(finds_exactly("value-after-name", &text, &RANDOM), "{text}");
    }
}

#[test]
fn what_stands_between_a_longer_name_and_its_value_is_read() {
    let rule = "value-after-longer-name";
    let long = "말".repeat(55);
    assert_found(rule, [format!("password {long}: now VALUE")]);
    assert_left(
        rule,
        [
            "password () is all of: see now VALUE".to_owned(),
            format!("password ({long}{long}) is all of: see now VALUE"),
            // numbers of tokens
            "Tokens in use, all: see 123) VALUE".to_owned(),
            "Tokens in use, all: see 1,234tok VALUE".to_owned(),
            "Tokens in use, all: see 50%off VALUE".to_owned(),
        ],
    );
}
