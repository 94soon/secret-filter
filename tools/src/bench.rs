//! Times whole processes, from the start to the end, one at a time.

use std::fs::File;
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use crate::Result;

pub fn run(runs: usize, args: &[&str]) -> Result<ExitCode> {
    let mut groups = args.split(|arg| *arg == "+");
    let inputs = groups.next().unwrap_or_default();
    let programs: Vec<&[&str]> = groups.collect();

    println!("| input | program | median ms | p95 ms |\n|---|---|---|---|");
    for input in inputs {
        let mut times = vec![Vec::with_capacity(runs); programs.len()];
        // The programs take turns, so that a slow moment of the machine hits
        // them alike. The first round only warms up the caches.
        for round in 0..=runs {
            for (program, times) in programs.iter().zip(&mut times) {
                let [_, program, args @ ..] = *program else {
                    return Err("bench: no PROGRAM".into());
                };
                let stdin = File::open(input)?;
                let start = Instant::now();
                let status = Command::new(program)
                    .args(args)
                    .stdin(stdin)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?;
                let time = start.elapsed().as_secs_f64() * 1000.0;
                if !status.success() {
                    return Err(format!("{program} failed on {input}: {status}").into());
                }
                if round > 0 {
                    times.push(time);
                }
            }
        }
        for (program, times) in programs.iter().zip(&mut times) {
            times.sort_by(f64::total_cmp);
            let at =
                |share: f64| times[((times.len() as f64 * share) as usize).min(times.len() - 1)];
            println!("| {input} | {} | {:.1} | {:.1} |", program[0], at(0.5), at(0.95));
        }
    }
    Ok(ExitCode::SUCCESS)
}
