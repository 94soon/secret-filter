//! Prints fake secrets, for tests that are shell scripts.

use std::process::ExitCode;

use secret_filter_fake::{fake, rules, seed, shapes};

const USAGE: &str = "usage: secret-filter-fake COMMAND

  value NAME   print a fake secret for a rule or a shape
  text NAME    print it with the text that the rule needs around it
  path NAME    print the path that the rule needs, if it needs one
  list         print the names of all rules and shapes
  seed         print a seed

The same seed makes the same secrets. Each call takes a new one and prints it to
standard error, unless the environment variable FAKE_SEED holds one.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["value" | "text" | "path", name] if !rules().chain(shapes()).any(|n| n == name) => {
            eprintln!("no rule or shape has the name {name:?}, see `secret-filter-fake list`");
            return ExitCode::from(2);
        }
        ["value", name] => println!("{}", fake(name, seed()).value()),
        ["text", name] => println!("{}", fake(name, seed()).text),
        ["path", name] => println!("{}", fake(name, seed()).path.unwrap_or_default()),
        ["list"] => rules().chain(shapes()).for_each(|name| println!("{name}")),
        ["seed"] => println!("{}", seed()),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
