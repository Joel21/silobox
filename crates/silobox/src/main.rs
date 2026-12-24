//! Command line of silobox.

mod container;

use std::process::ExitCode;

use silobox_engine_windows::{Folder, Port, Protocol};
use silobox_host::{Host, Verdict, checks};
use silobox_oci::Reference;

use crate::container::{Home, RunOptions};

type Failure = Box<dyn std::error::Error>;

const USAGE: &str = "\
Containers on Windows without a virtual machine

Usage: silobox <command>

Commands:
  run [OPTIONS] IMAGE [COMMAND [ARGUMENT...]]
           Run a command in a new container and delete it afterwards.
           Needs administrator rights
             -i                     Pass input on
             -p HOST:CONTAINER      Publish a TCP port on every address of this
                                    computer; add /udp for UDP
             -u USER                Run as this user of the image, such as
                                    ContainerAdministrator
             -v FOLDER:PATH         Share a folder with the container, which sees
                                    it at PATH; add :ro to make it read-only
             --gpus all             Share the graphics cards with the container
             --network nat|none     Connect it through this computer (default),
                                    or not at all
  pull IMAGE
           Download an image. Needs administrator rights
  doctor   Check whether this Windows can run containers; changes nothing
  version  Print the version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["doctor"] => doctor(),
        ["pull", image] => report(pull(image)),
        // Not for people: `run` leaves the cleaning to it.
        ["discard", id] => report(discard(id)),
        ["run", ..] => match parse_run(&args[1..]) {
            Ok((options, image, arguments)) => report(run(image, arguments, &options)),
            Err(error) => {
                eprintln!("silobox: {error}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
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

fn discard(id: &str) -> Result<ExitCode, Failure> {
    Home::open()?.discard(id)?;
    Ok(ExitCode::SUCCESS)
}

fn run(image: &str, arguments: &[String], options: &RunOptions) -> Result<ExitCode, Failure> {
    Home::open()?.run(&image.parse()?, arguments, options)
}

/// Splits what follows `run` into options, image, and what to run in it.
fn parse_run(args: &[String]) -> Result<(RunOptions, &str, &[String]), String> {
    let mut options = RunOptions::default();
    let mut rest = args;
    while let [first, tail @ ..] = rest {
        let mut value = || match tail {
            [value, tail @ ..] => {
                rest = tail;
                Ok(value.as_str())
            }
            [] => Err(format!("{first} needs a value")),
        };
        match first.as_str() {
            "-i" => {
                options.interactive = true;
                rest = tail;
            }
            "-p" => options.ports.push(parse_port(value()?)?),
            "-u" => options.user = Some(value()?.into()),
            "-v" => options.folders.push(parse_folder(value()?)?),
            "--gpus" => match value()? {
                "all" => options.gpus = true,
                other => return Err(format!("--gpus only takes all, not {other}")),
            },
            "--network" => {
                options.network = match value()? {
                    "nat" => true,
                    "none" => false,
                    other => return Err(format!("unknown network: {other}")),
                }
            }
            option if option.starts_with('-') => return Err(format!("unknown option: {option}")),
            _ if !options.network && !options.ports.is_empty() => {
                return Err("ports cannot be published without a network".into());
            }
            image => return Ok((options, image, tail)),
        }
    }
    Err("run needs an image".into())
}

/// Reads `FOLDER:PATH`, with `:ro` after it to make it read-only.
fn parse_folder(text: &str) -> Result<Folder, String> {
    let (paths, read_only) = match text.strip_suffix(":ro") {
        Some(paths) => (paths, true),
        None => (text.strip_suffix(":rw").unwrap_or(text), false),
    };
    // The container's path starts at the last drive letter, so the colon before it separates.
    let (host, container) = paths
        .rfind(r":\")
        .and_then(|colon| colon.checked_sub(2))
        .filter(|&separator| paths.as_bytes()[separator] == b':')
        .map(|separator| (&paths[..separator], &paths[separator + 1..]))
        .filter(|(host, container)| {
            !host.is_empty() && container.as_bytes()[0].is_ascii_alphabetic() && container.len() > 3
        })
        .ok_or_else(|| format!(r"not FOLDER:C:\PATH: {text}"))?;
    let host = std::path::absolute(host).map_err(|e| format!("{host}: {e}"))?;
    if !host.is_dir() {
        return Err(format!("{}: not a folder", host.display()));
    }
    Ok(Folder {
        host_path: host
            .to_str()
            .ok_or("the folder's name is not valid Unicode")?
            .into(),
        container_path: container.into(),
        read_only,
    })
}

/// Reads `HOST:CONTAINER`, with `/tcp` or `/udp` after it.
fn parse_port(text: &str) -> Result<Port, String> {
    let (ports, protocol) = match text.split_once('/') {
        None => (text, Protocol::Tcp),
        Some((ports, "tcp")) => (ports, Protocol::Tcp),
        Some((ports, "udp")) => (ports, Protocol::Udp),
        Some(_) => return Err(format!("unknown protocol: {text}")),
    };
    let number = |text: &str| text.parse::<u16>().ok().filter(|&n| n != 0);
    ports
        .split_once(':')
        .and_then(|(host, container)| {
            Some(Port {
                host: number(host)?,
                container: number(container)?,
                protocol,
            })
        })
        .ok_or_else(|| format!("not HOST:CONTAINER: {text}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(Into::into).collect()
    }

    #[test]
    fn options_end_at_the_image() {
        let line = args("-i -p 8080:80 -p 53:53/udp -u me image cmd -p x");
        let (options, image, arguments) = parse_run(&line).unwrap();
        assert!(options.interactive && options.network);
        assert_eq!(options.ports.len(), 2);
        assert_eq!(options.user.as_deref(), Some("me"));
        assert_eq!(options.ports[1].protocol, Protocol::Udp);
        assert_eq!((image, arguments), ("image", &line[8..]));
    }

    #[test]
    fn folders_are_split_at_the_right_colon() {
        let folder = parse_folder(r"C:\Windows:C:\data:ro").unwrap();
        assert_eq!(folder.host_path, r"C:\Windows");
        assert_eq!(folder.container_path, r"C:\data");
        assert!(folder.read_only);
        // Relative to the current directory.
        let folder = parse_folder(r"src:D:\a\b").unwrap();
        assert!(folder.host_path.ends_with(r"\src") && !folder.read_only);
        for bad in [
            r"C:\Windows",
            r"C:\Windows:data",
            r"C:\Windows:C:\",
            r":C:\data",
            r"C:\no such folder:C:\data",
            "",
        ] {
            assert!(parse_folder(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn wrong_options_are_refused() {
        for bad in [
            "-i",
            "-p",
            "-x image",
            "-p 80 image",
            "-p 0:80 image",
            "-p 1:70000 image",
            "-p 1:1/x image",
            "--network lan image",
            "--gpus 1 image",
            "--network none -p 1:1 image",
        ] {
            assert!(parse_run(&args(bad)).is_err(), "{bad}");
        }
        assert!(!parse_run(&args("--network none image")).unwrap().0.network);
    }
}
