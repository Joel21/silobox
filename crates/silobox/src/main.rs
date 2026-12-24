//! Command line of silobox.

mod container;

use std::process::ExitCode;

use silobox_host::{Host, Verdict, checks};
use silobox_oci::Reference;

use crate::container::Home;

type Failure = Box<dyn std::error::Error>;

const USAGE: &str = "\
Containers on Windows without a virtual machine

Usage: silobox <command>

Commands:
  run [-i] IMAGE [COMMAND [ARGUMENT...]]
           Run a command in a new container and delete it afterwards;
           -i passes input on. Needs administrator rights
  pull IMAGE
           Download an image. Needs administrator rights
  doctor   Check whether this Windows can run containers; changes nothing
  version  Print the version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["doctor"] => doctor(),
        ["pull", image] => report(pull(image)),
        ["run", "-i", image, ..] if !image.starts_with('-') => report(run(image, &args[3..], true)),
        ["run", image, ..] if !image.starts_with('-') => report(run(image, &args[2..], false)),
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

/// Failures of silobox itself end in 125, as in Docker, to tell them from the program's.
fn report(result: Result<ExitCode, Failure>) -> ExitCode {
    result.unwrap_or_else(|error| {
        eprintln!("silobox: {error}");
        ExitCode::from(125)
    })
}

fn pull(image: &str) -> Result<ExitCode, Failure> {
    let reference: Reference = image.parse()?;
    Home::open()?.pull(&reference)?;
    println!("{reference}");
    Ok(ExitCode::SUCCESS)
}

fn run(image: &str, arguments: &[String], interactive: bool) -> Result<ExitCode, Failure> {
    Home::open()?.run(&image.parse()?, arguments, interactive)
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
