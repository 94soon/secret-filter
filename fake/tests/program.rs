use std::process::{Command, Output};

use secret_filter_fake::fake;

fn run(args: &[&str], seed: Option<&str>) -> Output {
    let mut program = Command::new(env!("CARGO_BIN_EXE_secret-filter-fake"));
    program.args(args).env_remove("FAKE_SEED");
    if let Some(seed) = seed {
        program.env("FAKE_SEED", seed);
    }
    program.output().unwrap()
}

fn printed(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap().strip_suffix('\n').unwrap()
}

#[test]
fn prints_what_the_library_makes() {
    for name in ["github-pat", "private-key", "nuget-config-password", "password"] {
        let expected = fake(name, 7);
        assert_eq!(printed(&run(&["value", name], Some("7"))), expected.value());
        assert_eq!(printed(&run(&["text", name], Some("7"))), expected.text);
        assert_eq!(printed(&run(&["path", name], Some("7"))), expected.path.unwrap_or_default());
    }
}

#[test]
fn the_line_about_the_seed_makes_a_new_value_again() {
    let first = run(&["value", "github-pat"], None);
    let line = std::str::from_utf8(&first.stderr).unwrap();
    let seed = line.split_once("FAKE_SEED=").unwrap().1.split(' ').next().unwrap();
    let again = run(&["value", "github-pat"], Some(seed));
    assert_eq!(first.stdout, again.stdout);
    assert!(again.stderr.is_empty());
    assert_ne!(first.stdout, run(&["value", "github-pat"], None).stdout);
}

#[test]
fn a_seed_holds_digits_only() {
    for wrong in ["+7", "-7", " 7", "0x7", "4294967296", ""] {
        let output = run(&["seed"], Some(wrong));
        assert!(!output.status.success() && output.stdout.is_empty(), "{wrong:?} is taken");
    }
}

#[test]
fn an_unknown_name_is_an_error() {
    let output = run(&["value", "github-pta"], None);
    assert_eq!((output.status.code(), output.stdout), (Some(2), Vec::new()));
}
