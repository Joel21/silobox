//! Command line of silobox.

use std::process::ExitCode;

use silobox_host::{Host, Verdict, checks};

const USAGE: &str = "\
Containers on Windows without a virtual machine

Usage: silobox <command>

Commands:
  doctor   Check whether this Windows can run containers; changes nothing
  version  Print the version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["doctor"] => doctor(),
        ["version" | "--version" | "-V"] => {
            println!("silobox {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [] | ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("silobox: unknown command: {}\n\n{USAGE}", args.join(" "));
            ExitCode::from(2)
        }
    }
}

fn doctor() -> ExitCode {
    let checks = checks(&Host::probe());
    for check in &checks {
        let mark = match check.verdict {
            Verdict::Ok => "ok",
            Verdict::Warn => "warn",
            Verdict::Fail => "FAIL",
        };
        println!("{mark:<5} {:<19} {}", check.name, check.detail);
    }
    if checks.iter().any(|c| c.verdict == Verdict::Fail) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
